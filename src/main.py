"""Net Sentry — Main entry point for the device visibility tracker.

Scans for WiFi networks, Bluetooth devices, and local network devices,
then stores results in the database and displays a human-readable table.
"""

import copy
import functools
import ipaddress
import json
import logging
import os
import platform
import signal
import sys
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session as DbSession

from src import connectivity, continuous_radio
from src.alert import AlertManager, PendingDiscoveries
from src.arp_sample import Sample, sampling
from src.bluetooth_scanner import BLE_PLATFORMS, BluetoothDevice, scan_ble_devices, scan_bluetooth_devices
from src.cli_export import _run_cli_export as _run_cli_export
from src.config import AppConfig, load_config
from src.console_report import _best_name as _best_name
from src.console_report import _display_results as _display_results
from src.console_report import _format_signal as _format_signal
from src.console_report import _format_time as _format_time
from src.console_report import _friendly_vendor as _friendly_vendor
from src.console_report import _shorten_vendor_name as _shorten_vendor_name
from src.database import get_session, init_database
from src.device_addresses import record_addresses
from src.device_dedup import (
    fold_made_up_records,
    is_live,
    live_address_owners,
    made_up_macs,
    resolve_unmatched_pings,
)
from src.device_query import devices_with_latest
from src.device_tracker import (
    get_all_devices_with_latest_window as get_all_devices_with_latest_window,
)
from src.device_tracker import (
    track_bluetooth_scan,
    track_wifi_scan,
    update_visibility,
)
from src.events.engine import evaluate_events, wanted_router_parts
from src.events.facts import CycleFacts, PortScanObservation
from src.history.record import recorder
from src.home_assistant import HaDevice, build_ha_lookup, enrich_from_ha, fetch_ha_devices
from src.identity import Evidence
from src.ipv6_scanner import Ipv6Neighbor, scan_ipv6_neighbors
from src.logging_setup import setup_logging
from src.mdns_scanner import MdnsDevice
from src.models import Device
from src.monitor_scanner import MonitorCapture, MonitorModeDevice
from src.network_discovery import (
    MAX_ADDRESSES_ONE_DEVICE,
    NetworkDevice,
    discover_subnets_from_routing_table,
    ping_sweep,
    scan_arp_table,
)
from src.network_latency import measure_network_latency
from src.operations import monitor
from src.oui_lookup import is_randomized_mac, lookup_vendor, normalize_mac
from src.platform_utils import configure_output_streams
from src.port_scanner import scan_host_ports
from src.presence_calendar import as_utc, record_collector_heartbeat
from src.presence_monitor import PresenceMonitor
from src.routers.status import LINE, STATIONS, RouterState, poller
from src.scan_health import collect_failures
from src.scan_plan import _FULL_TCP_PORTS, _PortScanResult, _PortScanTarget, _ScanPlan
from src.scan_storage import _categorize_all_devices as _categorize_all_devices
from src.scan_storage import _process_network_devices, _store_port_results, observe_inserts, save_reachability
from src.scan_storage import _upsert_ipv6_device as _upsert_ipv6_device
from src.scan_storage import _upsert_mdns_device as _upsert_mdns_device
from src.scan_storage import _upsert_network_device as _upsert_network_device
from src.scan_storage import _upsert_ssdp_device as _upsert_ssdp_device
from src.scanner_plugin import ScannerPlugin, ScanResult, load_scanner_plugins
from src.ssdp_scanner import SsdpDevice
from src.tracing import setup_tracing
from src.web_port_scan import web_port_scan
from src.whitelist import WhitelistManager
from src.wifi_metadata import load_metadata, merge_metadata
from src.wifi_scanner import WifiNetwork, scan_wifi_networks
from src.windows_nearby import (
    NearbyCapture,
    scan_windows_nearby,
    store_nearby_capture,
    watch_windows_nearby,
    windows_host,
)

# Configure logging — can be overridden by run_scan() or config at startup
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)

_PLUGIN_TASK_PREFIX = "Plugin "


# Flag for graceful shutdown in continuous mode
_shutdown_requested = False


def _handle_shutdown(signum: int, frame: object) -> None:
    """Handle shutdown signals for graceful exit."""
    global _shutdown_requested  # noqa: PLW0603
    if _shutdown_requested:
        logger.warning("Second shutdown signal (%d). Exiting now.", signum)
        os._exit(128 + signum)
    _shutdown_requested = True
    logger.info("Shutdown requested (signal %d). Finishing current scan; signal again to exit now.", signum)


def _is_shutdown_requested() -> bool:
    """Return True once a shutdown signal has been received."""
    return _shutdown_requested


def run_scan(config: AppConfig | None = None, rescan_ports: bool = False) -> None:
    """Run a complete scan cycle: WiFi, Bluetooth, ARP, mDNS, SSDP.

    When continuous mode is enabled, repeats scans at the configured
    interval until interrupted.

    Args:
        config: Application configuration. If None, loads from file/defaults.
        rescan_ports: Force port re-scan even if cached data exists.
    """
    if config is None:
        config = load_config()

    logger.info("=" * 60)
    logger.info("Net Sentry Device Visibility Tracker \u2014 Starting scan")
    logger.info("=" * 60)

    engine = init_database(config.database.url)

    whitelist = WhitelistManager(config)
    alert_mgr = AlertManager(config.alert)
    presence_monitor = PresenceMonitor(config.presence_watches)

    # Initialize MQTT if enabled
    mqtt_pub = None
    if config.mqtt.enabled:
        from src.mqtt_publisher import MqttPublisher

        mqtt_pub = MqttPublisher(
            broker_host=config.mqtt.broker_host,
            broker_port=config.mqtt.broker_port,
            topic_prefix=config.mqtt.topic_prefix,
            username=config.mqtt.username,
            password=config.mqtt.password,
            client_id=config.mqtt.client_id,
        )
        mqtt_pub.connect()

    try:
        _run_scan_cycles(engine, config, whitelist, alert_mgr, presence_monitor, mqtt_pub, rescan_ports)
    finally:
        alert_mgr.close()
        if mqtt_pub is not None:
            mqtt_pub.disconnect()
        engine.dispose()


def _run_scan_cycles(
    engine: Engine,
    config: AppConfig,
    whitelist: WhitelistManager,
    alert_mgr: AlertManager,
    presence_monitor: PresenceMonitor,
    mqtt_pub: object | None,
    rescan_ports: bool,
) -> None:
    """Run one or more scan cycles using already-initialized resources."""
    if config.scan.continuous:
        save = functools.partial(_save_radio, engine, config, whitelist, alert_mgr)
        with (
            connectivity.watch(engine, config),
            continuous_radio.watch_radio(config, save),
            watch_windows_nearby(
                engine,
                enabled=config.scan.windows_nearby_enabled,
                bluetooth_enabled=config.scan.bluetooth_enabled,
            ),
        ):
            _run_continuous_scan(
                engine, config, whitelist, alert_mgr, presence_monitor, mqtt_pub, rescan_ports=rescan_ports
            )
    else:
        _run_single_scan(engine, config, whitelist, alert_mgr, presence_monitor, mqtt_pub, rescan_ports=rescan_ports)


def _save_radio(
    engine: Engine, config: AppConfig, whitelist: WhitelistManager, alert_mgr: AlertManager, capture: MonitorCapture
) -> None:
    from src.observations import record_observations

    data = _ScanData()
    data.monitor_devices = capture
    pending = PendingDiscoveries(alert_mgr)
    with monitor.track("radio"), continuous_radio.storage_lock, get_session(engine) as session:
        inserted = observe_inserts(session)
        for device in capture:
            _upsert_monitor_device(session, device, whitelist, pending, config.scan.gap_seconds)
        session.add(capture.diagnostics)
        session.flush()
        record_observations(session, data, datetime.now(UTC))
    if config.metrics.enabled:
        from src.metrics import record_new_devices

        record_new_devices(inserted, whitelist)
    pending.deliver()


def _run_continuous_scan(
    engine: Engine,
    config: AppConfig,
    whitelist: WhitelistManager,
    alert_mgr: AlertManager,
    presence_monitor: PresenceMonitor,
    mqtt_publisher: object | None,
    rescan_ports: bool = False,
) -> None:
    """Run scan cycles repeatedly until shutdown is requested."""
    logger.info(
        "Continuous mode enabled. Scan interval: %ds. Press Ctrl+C to stop.",
        config.scan.interval_seconds,
    )
    signal.signal(signal.SIGINT, _handle_shutdown)
    signal.signal(signal.SIGTERM, _handle_shutdown)
    if hasattr(signal, "SIGBREAK"):  # Ctrl+Break on Windows
        signal.signal(signal.SIGBREAK, _handle_shutdown)

    scan_number = 0
    while not _shutdown_requested:
        scan_number += 1
        logger.info("--- Scan cycle #%d ---", scan_number)
        _run_single_scan(
            engine, config, whitelist, alert_mgr, presence_monitor, mqtt_publisher, rescan_ports=rescan_ports
        )
        rescan_ports = False  # Only force-rescan ports on the first cycle

        if _shutdown_requested:
            break

        logger.info("Next scan in %d seconds...", config.scan.interval_seconds)
        _interruptible_sleep(config.scan.interval_seconds)

    logger.info("Continuous scanning stopped after %d cycles.", scan_number)


def _interruptible_sleep(seconds: int) -> None:
    """Sleep in 0.1 s increments so shutdown signals are honoured promptly."""
    for _ in range(seconds * 10):
        if _shutdown_requested:
            break
        time.sleep(0.1)


def _record_heartbeat(engine: Engine, config: AppConfig) -> None:
    """Mark the collector as running; uptime history must never stop a scan."""
    try:
        with get_session(engine) as session:
            record_collector_heartbeat(session, config.scan.interval_seconds)
    except Exception:
        logger.warning("Could not record collector heartbeat.", exc_info=True)


@monitor.scan()
def _run_single_scan(
    engine: Engine,
    config: AppConfig,
    whitelist: WhitelistManager,
    alert_mgr: AlertManager,
    presence_monitor: PresenceMonitor,
    mqtt_publisher: object | None = None,
    rescan_ports: bool = False,
) -> None:
    """Execute one scan cycle across all enabled scanners.

    Args:
        engine: SQLAlchemy engine.
        config: Application configuration.
        whitelist: Whitelist manager.
        alert_mgr: Alert manager.
        presence_monitor: Presence state change monitor.
        mqtt_publisher: Optional MQTT publisher.
        rescan_ports: When True, force port re-scan even if cached data exists.
    """
    before = monitor.worker_totals()
    scan_start = time.time()
    started = time.monotonic()
    timings: dict[str, float] = {}
    with monitor.phase(timings, "heartbeat"):
        _record_heartbeat(engine, config)
    with monitor.phase(timings, "scanners"), sampling(engine, config.scan.arp_enabled) as sample:
        scan_data = _execute_all_scanners(config, force_host_discovery=rescan_ports, engine=engine)
    scan_data.arp_sample = sample
    gap = config.scan.gap_seconds
    with monitor.phase(timings, "routers"):
        _poll_routers(engine, config, scan_data)

    # Fetch Home Assistant device names once per cycle (not per device)
    ha_lookup: dict[str, HaDevice] = {}
    with monitor.phase(timings, "home"):
        if config.home_assistant.enabled and config.home_assistant.url:
            ha_devices = fetch_ha_devices(
                ha_url=config.home_assistant.url,
                token=config.home_assistant.token,
                timeout=config.home_assistant.timeout_seconds,
            )
            ha_lookup = build_ha_lookup(ha_devices)
            logger.info("Home Assistant: enriched lookup with %d entities.", len(ha_lookup))

    # Commit observations before waiting on any remote service. SQLite has one writer,
    # also needed by the independent connectivity, radio, syslog and notification tasks.
    pending = PendingDiscoveries(alert_mgr)
    with (
        monitor.phase(timings, "storage"),
        monitor.track("observations"),
        continuous_radio.storage_lock,
        get_session(engine) as session,
    ):
        record_collector_heartbeat(session, config.scan.interval_seconds)
        inserted = observe_inserts(session)
        plan = _store_scan_results(session, scan_data, whitelist, pending, gap, config, ha_lookup, rescan_ports)

    if config.metrics.enabled:
        from src.metrics import record_new_devices

        record_new_devices(inserted, whitelist)
    with monitor.phase(timings, "webhooks"):
        pending.deliver()
        _alert_new_tracked_devices(plan, set(inserted), whitelist, alert_mgr)
    _enrich_scan(engine, config, scan_data, plan, ha_lookup, whitelist, timings)
    with monitor.phase(timings, "presence"), get_session(engine) as session:
        presence_monitor.check(session, gap, datetime.now(UTC))
        if not config.json_logging and (not config.scan.continuous or sys.stdout.isatty()):
            _display_results(session, whitelist)

    with monitor.phase(timings, "maintenance"):
        recorder.maintain_pings(engine, config.ping_history.days, datetime.now(UTC))
        recorder.maintain_bluetooth(engine, config.bluetooth_merge, datetime.now(UTC))
    with monitor.phase(timings, "alerts"):
        evaluate_events(engine, _cycle_facts(config, scan_data, datetime.fromtimestamp(scan_start, UTC)))
    with monitor.phase(timings, "pending"):
        web_port_scan.retry_pending(engine, config.port_scan, gap_seconds=gap)

    with monitor.phase(timings, "inventory"):
        if config.alert.enabled or config.metrics.enabled:
            _review_inventory(engine, config, alert_mgr)

    scan_duration = time.monotonic() - started
    _record_scan(engine, scan_start, scan_duration, scan_data, timings, before)

    # Record metrics
    if config.metrics.enabled:
        from src.metrics import SCAN_DURATION, SCAN_ERRORS, SCAN_TOTAL, record_scan_results

        for name in scan_data.scanner_failures:
            # Router names are operator-provided and can contain private information.
            SCAN_ERRORS.labels(scanner_type="Router" if name.startswith("Router ") else name).inc()
        SCAN_TOTAL.inc()
        SCAN_DURATION.observe(scan_duration)
        record_scan_results(
            wifi_count=len(scan_data.wifi_networks),
            bluetooth_count=len(scan_data.bt_devices),
            arp_count=len(scan_data.arp_devices),
        )

    # Publish to MQTT
    if mqtt_publisher is not None:
        from src.mqtt_publisher import MqttPublisher

        if isinstance(mqtt_publisher, MqttPublisher) and mqtt_publisher.is_connected:
            mqtt_publisher.publish_scan_summary(
                wifi_count=len(scan_data.wifi_networks),
                bluetooth_count=len(scan_data.bt_devices),
                arp_count=len(scan_data.arp_devices),
            )


def _review_inventory(engine: Engine, config: AppConfig, alert_mgr: AlertManager) -> None:
    """Share one latest observation per device across inventory metrics and absence rules."""
    with get_session(engine) as session:
        query, latest = devices_with_latest(session, include_merged=True)
        rows = query.with_entities(
            Device.mac_address, latest.last_seen, Device.device_type, Device.device_name, Device.merged_into
        ).all()
    current = [(mac, last, kind, name) for mac, last, kind, name, merged in rows if not merged]
    if config.metrics.enabled:
        from src.metrics import record_inventory

        cutoff = datetime.now(UTC) - timedelta(seconds=config.scan.gap_seconds)
        record_inventory([(kind, last is not None and as_utc(last) >= cutoff) for _, last, kind, _ in current])
    if not config.alert.enabled:
        return
    if any(rule.rule_type == "disappearance" for rule in config.alert.rules):
        alert_mgr.check_disappearance({mac: last for mac, last, *_ in rows if last is not None})
    alert_mgr.check_unseen_devices(current)


def _cycle_facts(config: AppConfig, data: "_ScanData", started: datetime) -> CycleFacts:
    """This cycle as the alerts see it."""
    return CycleFacts(
        started=started,
        finished=datetime.now(UTC),
        config=config,
        arp=data.arp_devices,
        arp_sample=data.arp_sample,
        arp_snapshot=data.arp_snapshot,
        pings=data.ping_sweep_devices,
        mdns=data.mdns_devices,
        ssdp=data.ssdp_devices,
        ipv6=data.ipv6_neighbors,
        wifi=data.wifi_networks,
        monitor=data.saved_radio or data.monitor_devices,
        plugins=data.plugin_results,
        nearby=data.nearby_devices,
        port_scans=data.port_scans,
        scanner_results=data.scanner_results,
        scanner_failures=data.scanner_failures,
        routers=data.router_states,
    )


def _record_scan(
    engine: Engine,
    started: float,
    duration: float,
    data: "_ScanData",
    timings: dict[str, float] | None = None,
    before: dict[str, int] | None = None,
) -> None:
    """Keep the cycle for the scanner health charts; never stops a scan."""
    from src.history.pings import record_scan

    counts = {
        "wifi": len(data.wifi_networks),
        "bluetooth": len(data.bt_devices),
        "network": len(data.arp_devices) + len(data.ping_sweep_devices),
    }
    try:
        with monitor.track("history"), get_session(engine) as session:
            record_scan(
                session,
                datetime.fromtimestamp(started, UTC),
                duration,
                counts,
                dict(data.scanner_failures),
                monitor.sample(timings or {}, before),
            )
    except Exception:
        logger.exception("Could not record the scan cycle.")


def _poll_routers(engine: Engine, config: AppConfig, data: "_ScanData") -> None:
    """Ask the routers what the enabled alerts need; a failure counts as that scanner failing."""
    if not config.routers:
        return
    parts = wanted_router_parts(engine)
    if config.router_history.enabled:
        parts |= {LINE, STATIONS}
    if not parts:
        return
    try:
        data.router_states = poller.poll(config.routers, parts)
    except Exception:
        logger.exception("Router polling failed.")
        return
    for state in data.router_states:
        name = f"Router {state.router}"
        if state.error:
            data.scanner_failures[name] = state.error
        else:
            data.scanner_results[name] = 1
    recorder.record(engine, config.router_history, data.router_states, datetime.now(UTC))


class _ScanData:
    """Container for results from all scanner types."""

    __slots__ = (
        "arp_devices",
        "arp_sample",
        "arp_snapshot",
        "bt_devices",
        "dhcp_devices",
        "ipv6_neighbors",
        "mdns_devices",
        "monitor_devices",
        "nearby_devices",
        "netbios_names",
        "ping_sweep_devices",
        "plugin_results",
        "port_scans",
        "router_states",
        "saved_radio",
        "scanner_failures",
        "scanner_results",
        "ssdp_devices",
        "wifi_networks",
    )

    def __init__(self) -> None:
        self.wifi_networks: list[WifiNetwork] = []
        self.bt_devices: list[BluetoothDevice] = []
        self.arp_devices: list[NetworkDevice] = []
        self.arp_sample = Sample()
        self.arp_snapshot: list[NetworkDevice] | None = None
        self.ping_sweep_devices: list[NetworkDevice] = []
        self.mdns_devices: list[MdnsDevice] = []
        self.ssdp_devices: list[SsdpDevice] = []
        self.netbios_names: dict[str, str] = {}
        self.ipv6_neighbors: list[Ipv6Neighbor] = []
        self.monitor_devices: list[MonitorModeDevice] = []
        self.saved_radio: list[MonitorModeDevice] = []
        self.dhcp_devices: list[NetworkDevice] = []
        self.plugin_results: list[ScanResult] = []
        self.nearby_devices: NearbyCapture | None = None
        self.port_scans: list[PortScanObservation] = []
        self.router_states: list[RouterState] = []
        self.scanner_results: dict[str, int] = {}
        self.scanner_failures: dict[str, str] = {}


def _build_scanner_tasks(
    config: AppConfig,
    ping_sweep_subnets: list[str],
) -> dict[str, Callable[[], list[Any]]]:
    """Build the set of enabled scanner tasks to run in parallel."""
    tasks: dict[str, Callable[[], list[Any]]] = {}

    if config.scan.wifi_enabled:
        tasks["WiFi"] = scan_wifi_networks
    if config.scan.bluetooth_enabled:
        tasks["Bluetooth"] = scan_bluetooth_devices
    if config.scan.linux_nearby_enabled and platform.system() == "Linux":
        from src.linux_nearby import scan_linux_nearby

        tasks["Nearby Linux"] = functools.partial(scan_linux_nearby, config.scan.linux_nearby_interface)
    if config.scan.windows_nearby_enabled and not config.scan.continuous and windows_host():
        tasks["Nearby Windows"] = functools.partial(
            scan_windows_nearby, bluetooth_enabled=config.scan.bluetooth_enabled
        )
    if config.scan.ble_enabled and platform.system().lower() in BLE_PLATFORMS:
        tasks["BLE"] = lambda: scan_ble_devices(scanning_mode=config.scan.ble_scanning_mode)
    if config.scan.arp_enabled:
        tasks["ARP"] = scan_arp_table
    if ping_sweep_subnets:
        tasks["Ping Sweep"] = lambda: ping_sweep(
            ping_sweep_subnets,
            max_workers=config.ping_sweep.max_workers,
            timeout=config.ping_sweep.timeout_seconds,
            subnet_labels=config.ping_sweep.subnet_labels or None,
            max_targets=config.ping_sweep.max_targets,
        )
    if config.scan.mdns_enabled:
        allowed = config.mdns.service_types or None
        tasks["mDNS"] = lambda: _import_and_scan_mdns(allowed_types=allowed, should_stop=_is_shutdown_requested)
    if config.scan.ssdp_enabled:
        tasks["SSDP"] = _import_and_scan_ssdp
    if config.scan.ipv6_enabled:
        tasks["IPv6"] = scan_ipv6_neighbors
    if config.scan.monitor_mode_enabled:
        worker = continuous_radio.current.get()
        tasks["Monitor"] = worker.drain if worker else lambda: _import_and_scan_monitor(config)
    if config.scan.dhcp_enabled:
        tasks["DHCP"] = lambda: _import_and_scan_dhcp(config.scan.dhcp_lease_file)
    for plugin in _available_plugins():
        if plugin.is_enabled(config):
            tasks[f"{_PLUGIN_TASK_PREFIX}{plugin.name}"] = functools.partial(plugin.scan, config)
    return tasks


@functools.lru_cache(maxsize=1)
def _available_plugins() -> tuple[ScannerPlugin, ...]:
    """Load the installed scanner plugins once per process."""
    return tuple(load_scanner_plugins())


def _dispatch_scanner_result(name: str, result: list[Any], data: "_ScanData") -> None:
    """Populate *data* with the result returned by a named scanner."""
    if name == "WiFi":
        data.wifi_networks = result
    elif name in ("Bluetooth", "BLE"):
        data.bt_devices = _merge_bluetooth_devices(data.bt_devices, result)
    elif name in ("Nearby Windows", "Nearby Linux") and isinstance(result, NearbyCapture):
        data.nearby_devices = result
    elif name == "ARP":
        data.arp_devices = result
    elif name == "Ping Sweep":
        data.ping_sweep_devices = result
    elif name == "mDNS":
        data.mdns_devices = result
    elif name == "SSDP":
        data.ssdp_devices = result
    elif name == "IPv6":
        data.ipv6_neighbors = result
    elif name == "Monitor" and isinstance(result, continuous_radio.StoredDevices):
        data.saved_radio = result
    elif name == "Monitor":
        data.monitor_devices = result
    elif name == "DHCP":
        data.dhcp_devices = result
    elif name.startswith(_PLUGIN_TASK_PREFIX):
        data.plugin_results.extend(result)


def _execute_all_scanners(
    config: AppConfig, force_host_discovery: bool = False, *, engine: Engine | None = None
) -> _ScanData:
    """Run all enabled scanners and return collected data.

    Independent scanners (WiFi, Bluetooth, ARP, mDNS, SSDP, IPv6, Monitor,
    Ping Sweep) run in parallel via a ThreadPoolExecutor.  NetBIOS resolution
    runs afterwards because it depends on the ARP results.

    Args:
        config: Application configuration.
        force_host_discovery: When True, run a ping sweep over detected local
            subnets even if ping_sweep is not explicitly configured.

    Returns:
        _ScanData with results from each scanner.
    """
    data = _ScanData()

    ping_sweep_subnets: list[str] = []
    if config.ping_sweep.enabled:
        ping_sweep_subnets = list(config.ping_sweep.subnets)
    if force_host_discovery and not ping_sweep_subnets:
        ping_sweep_subnets = _subnets_safe_for_forced_host_discovery(
            discover_subnets_from_routing_table(),
        )

    early: dict[tuple[str, str], NetworkDevice] = {}
    tasks = _build_scanner_tasks(config, ping_sweep_subnets)
    logger.info("Scanner phase started: %s.", ", ".join(tasks) if tasks else "no scanners enabled")

    with ThreadPoolExecutor(max_workers=len(tasks) or 1, thread_name_prefix="scanner") as executor:
        future_to_name = {
            executor.submit(_run_scanner_with_trace_context, name, fn, data.scanner_failures): name
            for name, fn in tasks.items()
        }
        for future in as_completed(future_to_name):
            name = future_to_name[future]
            result = future.result()
            logger.info("%s scanner finished: %d result(s).", name, len(result))
            data.scanner_results[name] = len(result)
            if isinstance(result, NearbyCapture) and not result.protocols_started:
                data.scanner_failures.setdefault(name, result.error or "no discovery protocol started")
            _dispatch_scanner_result(name, result, data)
            if name == "ARP" and config.scan.network_ping_enabled and engine is not None:
                # Deduplicate multiple Windows interface observations for the same device/IP.
                early = {(dev.mac_address, dev.ip_address): copy.copy(dev) for dev in result if is_live(dev)}
                _measure_and_save(list(early.values()), engine, config.scan.gap_seconds)

    # Discovery merges multiple reads and leases. Only the latest successful ARP read
    # can establish simultaneous claims. Preserve it before discovery mutates entries.
    data.arp_snapshot = [copy.copy(dev) for dev in data.arp_devices]
    # A sweep populates the OS ARP cache; refresh it afterwards so LAN hosts
    # are stored and port-scanned under their real MAC instead of pseudo-MACs.
    if data.ping_sweep_devices and config.scan.arp_enabled:
        logger.info("ARP refresh started after ping sweep.")
        refresh_failures: dict[str, str] = {}
        refreshed_arp = _run_scanner("ARP refresh", scan_arp_table, refresh_failures)
        if reason := refresh_failures.get("ARP refresh"):
            data.scanner_failures.setdefault("ARP", reason)
        else:
            data.arp_snapshot = [copy.copy(dev) for dev in refreshed_arp]
        data.arp_devices = _merge_network_devices_by_mac(data.arp_devices, refreshed_arp, keep_replaced=True)
        logger.info("ARP refresh finished: %d total ARP device(s).", len(data.arp_devices))

    elif data.arp_devices:
        data.arp_devices = _merge_network_devices_by_mac([], data.arp_devices, keep_replaced=True)

    # Merge after any ARP refresh, with ARP last so a live address beats the one in a lease.
    if data.dhcp_devices:
        data.arp_devices = _merge_network_devices_by_mac(data.dhcp_devices, data.arp_devices)

    # Keep successful sweep evidence before dropping duplicate pseudo-MACs.
    swept = {d.ip_address for d in data.ping_sweep_devices}
    for dev in data.arp_devices:
        if dev.ip_address in swept:
            dev.needs_confirmation = False
    data.ping_sweep_devices = _drop_ping_sweep_devices_with_arp_match(
        data.arp_devices,
        data.ping_sweep_devices,
    )

    if config.scan.network_ping_enabled:
        remaining = []
        for device in data.arp_devices + data.ping_sweep_devices:
            prior = early.get((device.mac_address, device.ip_address))
            if prior is None:
                remaining.append(device)
            else:
                device.ping_rtt_ms, device.ping_rtt_upper_bound = prior.ping_rtt_ms, prior.ping_rtt_upper_bound
                device.ping_checked_at, device.ping_ttl = prior.ping_checked_at, prior.ping_ttl
                device.ping_attempts, device.ping_replies = prior.ping_attempts, prior.ping_replies
                device.reachability_saved = prior.reachability_saved
        _measure_and_save(remaining, engine, config.scan.gap_seconds)

    # NetBIOS depends on ARP results — must run after
    if config.scan.netbios_enabled and data.arp_devices:
        data.netbios_names = _resolve_netbios(data.arp_devices)

    return data


def _measure_and_save(devices: list[NetworkDevice], engine: Engine | None, gap_seconds: int) -> None:
    measure_network_latency(devices)
    if engine is None or not any(item.ping_replies for item in devices):
        return
    try:
        with get_session(engine) as session:
            saved = save_reachability(session, devices, gap_seconds)
    except OperationalError:
        logger.warning("Early reachability save unavailable. Retrying in the main scan transaction.")
    else:
        for device in saved:
            device.reachability_saved = True


def _collect_identification(config: AppConfig, data: "_ScanData") -> dict[str, list[Evidence]]:
    """Collect remote evidence only for devices confirmed and resolved during storage."""
    from src.identification import Target, get_identifier

    network = {dev.mac_address: dev.ip_address for dev in data.arp_devices + data.ping_sweep_devices if dev.ip_address}
    if not network:
        return {}
    try:
        return get_identifier(config).collect([Target(mac, ip) for mac, ip in network.items()])
    except Exception:
        logger.exception("Device identification failed; keeping earlier evidence.")
        return {}


def _apply_identification(
    session: DbSession,
    collected: dict[str, list[Evidence]],
    data: "_ScanData",
    ha_lookup: dict[str, HaDevice],
) -> None:
    """Apply this cycle's pre-collected evidence without blocking on the network."""
    from src import identity
    from src.device_signatures import dns_evidence, port_evidence, ttl_evidence

    network = {dev.mac_address: dev for dev in data.arp_devices + data.ping_sweep_devices if dev.ip_address}
    if not network:
        return
    devices = session.query(Device).filter(Device.mac_address.in_(list(network))).all()
    now = datetime.now(UTC)
    for device in devices:
        dev = network[device.mac_address]
        if device.ip_address != dev.ip_address or device.merged_into:
            continue
        items: list[identity.Evidence | None] = list(collected.get(device.mac_address, []))
        ha = enrich_from_ha(dev.mac_address, dev.ip_address, ha_lookup)
        if ha and ha.friendly_name:
            items.append(identity.Evidence("ha", name=ha.friendly_name, detail=f"area: {ha.area}" if ha.area else None))
        items.append(dns_evidence("netbios", data.netbios_names.get(dev.ip_address), dev.ip_address))
        # This computer's own resolver, unless the router's DNS answered (now or in an earlier cycle).
        has_dns = any(item and item.source == "dns" for item in items) or "dns" in identity.load(device.identity)
        if dev.hostname and not has_dns:
            items.append(dns_evidence("dns", dev.hostname, dev.ip_address))
        ports = port_evidence(device.open_ports)
        items.append(ports)
        ttl = ttl_evidence(device.ping_ttl)
        if ttl is not None and ttl.os is None and identity.load(device.identity).get("ttl", {}).get("os"):
            ttl = None  # a sleeping device's TTL 32 must not erase the OS family seen while it was awake
        items.append(ttl)
        stale = ("ports",) if ports is None and device.open_ports is not None else ()
        identity.apply(device, [item for item in items if item is not None], now, clear=stale)


def _merge_network_devices_by_mac(
    existing_devices: list[NetworkDevice],
    additional_devices: list[NetworkDevice],
    keep_replaced: bool = False,
) -> list[NetworkDevice]:
    """Merge network device lists, preferring later details for same MAC.

    ``keep_replaced`` is for two reads of the ARP table: both addresses are then current. An address from a
    DHCP lease that ARP contradicts is out of date and not kept.
    """
    merged: dict[str, NetworkDevice] = {}
    ordered: list[NetworkDevice] = []

    for device in existing_devices + additional_devices:
        current = merged.get(device.mac_address)
        if current is None:
            merged[device.mac_address] = device
            ordered.append(device)
            continue
        others = [*current.other_addresses, *device.other_addresses]
        if keep_replaced and current.ip_address:
            others.append(current.ip_address)
        current.ip_address = device.ip_address or current.ip_address
        current.other_addresses = [ip for ip in dict.fromkeys(others) if ip != current.ip_address]
        current.interface = device.interface or current.interface
        current.hostname = device.hostname or current.hostname
        current.vendor = device.vendor or current.vendor
        current.arp_type = device.arp_type or current.arp_type
        current.needs_confirmation = device.needs_confirmation
        current.arp_cache_state = device.arp_cache_state
        current.network_segment = device.network_segment or current.network_segment

    return ordered


def _drop_ping_sweep_devices_with_arp_match(
    arp_devices: list[NetworkDevice],
    ping_sweep_devices: list[NetworkDevice],
) -> list[NetworkDevice]:
    """Drop pseudo-MAC ping sweep rows when ARP has the same IP."""
    arp_ips = {device.ip_address for device in arp_devices if device.ip_address}
    for device in arp_devices:
        if len(device.other_addresses) < MAX_ADDRESSES_ONE_DEVICE:  # more is proxy ARP: those are other hosts
            arp_ips.update(device.other_addresses)
    return [device for device in ping_sweep_devices if device.ip_address not in arp_ips]


def _subnets_safe_for_forced_host_discovery(subnets: list[str], max_hosts: int = 1024) -> list[str]:
    """Return auto-detected subnets that are small enough to sweep implicitly."""
    safe_subnets: list[str] = []
    for cidr in subnets:
        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        if not isinstance(network, ipaddress.IPv4Network):
            continue
        if not network.is_private or network.is_loopback or network.is_multicast:
            continue
        if network.num_addresses < 4:
            continue
        if network.num_addresses > max_hosts + 2:
            logger.warning(
                "Skipping auto-discovered subnet %s for --rescan-ports: too large for implicit sweep.",
                cidr,
            )
            continue
        safe_subnets.append(str(network))
    return safe_subnets


def _run_scanner_with_trace_context[T](
    name: str, scanner_fn: Callable[[], list[T]], failures: dict[str, str] | None = None
) -> list[T]:
    """Run a scanner in a thread pool while preserving the parent trace context.

    Captures the OpenTelemetry context from the calling thread and attaches
    it inside the worker thread so that spans created by the scanner are
    correctly parented.  Falls back transparently when opentelemetry is not
    installed.

    Args:
        name: Scanner name (forwarded to :func:`_run_scanner`).
        scanner_fn: Scanner callable.
        failures: Filled with the reason if the scanner failed.

    Returns:
        Scanner results.
    """
    try:
        from opentelemetry import context as otel_context
        from opentelemetry import trace

        ctx = otel_context.get_current()
        tracer = trace.get_tracer("net_sentry.scanner")
        with tracer.start_as_current_span(f"scanner.{name}", context=ctx):
            return _run_scanner(name, scanner_fn, failures)
    except ImportError:
        return _run_scanner(name, scanner_fn, failures)


def _run_scanner[T](name: str, scanner_fn: Callable[[], list[T]], failures: dict[str, str] | None = None) -> list[T]:
    """Execute a scanner function with error handling and per-scanner metrics.

    Args:
        name: Human-readable scanner name for logging.
        scanner_fn: Callable that returns a list of results.
        failures: Filled with the reason if the scanner raised or reported a failure.

    Returns:
        Scanner results, or empty list on failure.
    """
    start = time.monotonic()
    try:
        with collect_failures() as reasons:
            results = scanner_fn()
        if reasons and failures is not None:
            failures[name] = reasons[0]
        return results
    except Exception as exc:
        logger.exception("%s scan failed", name)
        if failures is not None:
            failures[name] = " ".join(f"{type(exc).__name__}: {exc}".split())[:200]
        return []
    finally:
        elapsed = time.monotonic() - start
        try:
            from src.metrics import SCAN_DURATION_BY_SCANNER

            SCAN_DURATION_BY_SCANNER.labels(scanner=name).observe(elapsed)
        except Exception:  # pragma: no cover
            pass


def _merge_bluetooth_devices(
    existing_devices: list[BluetoothDevice],
    additional_devices: list[BluetoothDevice],
) -> list[BluetoothDevice]:
    """Merge Bluetooth device lists without double-counting the same MAC."""
    merged_devices: dict[str, BluetoothDevice] = {
        device.mac_address: device for device in existing_devices if device.mac_address
    }
    ordered_devices = [device for device in existing_devices if device.mac_address]

    for device in additional_devices:
        if not device.mac_address:
            continue
        existing = merged_devices.get(device.mac_address)
        if existing is None:
            merged_devices[device.mac_address] = device
            ordered_devices.append(device)
            continue
        if not existing.device_name and device.device_name:
            existing.device_name = device.device_name
        if not existing.vendor and device.vendor:
            existing.vendor = device.vendor
        if device.signal_dbm is not None and (existing.signal_dbm is None or device.scan_time >= existing.scan_time):
            existing.signal_dbm = device.signal_dbm
        existing.is_connected = existing.is_connected or device.is_connected
        existing.is_paired = existing.is_paired or device.is_paired
        existing.device_class = existing.device_class or device.device_class
        existing.ble_metadata = device.ble_metadata or existing.ble_metadata

    return ordered_devices


def _import_and_scan_mdns(
    allowed_types: list[str] | None = None,
    should_stop: Callable[[], bool] | None = None,
) -> list[MdnsDevice]:
    """Import and run the mDNS scanner."""
    from src.mdns_scanner import scan_mdns_services

    return scan_mdns_services(allowed_types=allowed_types, should_stop=should_stop)


def _import_and_scan_ssdp() -> list[SsdpDevice]:
    """Import and run the SSDP scanner."""
    from src.ssdp_scanner import scan_ssdp_devices

    return scan_ssdp_devices()


def _import_and_scan_monitor(config: AppConfig) -> list[MonitorModeDevice]:
    """Import and run the monitor mode scanner with the configured settings."""
    from src.monitor_scanner import scan_monitor_mode

    settings = config.monitor_mode
    return scan_monitor_mode(
        interface=settings.interface,
        duration_seconds=settings.capture_duration_seconds,
        channel_hop=settings.channel_hop,
        hop_interval_seconds=settings.hop_interval_seconds,
        should_stop=_is_shutdown_requested,
    )


def _import_and_scan_dhcp(lease_file: str) -> list[NetworkDevice]:
    """Import and run the DHCP lease scanner.

    Args:
        lease_file: Path to the ISC DHCP lease database file.

    Returns:
        List of NetworkDevice records derived from DHCP leases.
    """
    from src.dhcp_scanner import parse_dhcp_leases

    return parse_dhcp_leases(lease_file)


def _resolve_netbios(arp_devices: list[NetworkDevice]) -> dict[str, str]:
    """Resolve NetBIOS names for discovered ARP devices.

    Args:
        arp_devices: List of ARP-discovered devices.

    Returns:
        Map of IP address to NetBIOS name.
    """
    try:
        from src.netbios_scanner import resolve_netbios_names

        ips = [d.ip_address for d in arp_devices]
        nb_infos = resolve_netbios_names(ips)
        return {nb.ip_address: nb.netbios_name for nb in nb_infos}
    except Exception:
        logger.exception("NetBIOS resolution failed")
        return {}


def _store_scan_results(
    session: DbSession,
    data: _ScanData,
    whitelist: WhitelistManager,
    alert_mgr: AlertManager | PendingDiscoveries,
    gap: int,
    config: AppConfig | None = None,
    ha_lookup: dict[str, HaDevice] | None = None,
    rescan_ports: bool = False,
) -> _ScanPlan:
    """Persist observations and plan follow-up work without making network calls."""
    # Only use this cycle's router responses, never cached identification or DNS.
    associated: set[str] = set()
    for state in data.router_states:
        if state.reachable and not state.error:
            associated.update(state.active_lan_macs)
            for station in state.stations or []:
                associated.update(station.macs)
    data.arp_devices = [
        dev
        for dev in data.arp_devices
        if not dev.needs_confirmation
        or dev.ping_replies
        or dev.ping_rtt_ms is not None
        or dev.ip_address in data.netbios_names
        or dev.mac_address in associated
    ]
    wifi_results = track_wifi_scan(session, data.wifi_networks, gap_seconds=gap)
    logger.info("Tracked %d WiFi networks.", len(wifi_results))

    merge = config.bluetooth_merge if config is not None else None
    bt_results = track_bluetooth_scan(session, data.bt_devices, gap_seconds=gap, merge=merge)
    logger.info("Tracked %d Bluetooth devices.", len(bt_results))

    now = datetime.now(UTC)
    owners = live_address_owners(data.arp_devices, data.mdns_devices, data.ssdp_devices)
    data.ping_sweep_devices = resolve_unmatched_pings(session, data.ping_sweep_devices, data.arp_devices, owners, now)
    for result in data.plugin_results:
        ip = result.ip_address or ""
        if ip in owners and result.mac_address.upper() in made_up_macs(ip):
            result.mac_address = owners[ip]
    all_network_devices = data.arp_devices + data.ping_sweep_devices
    port_targets, port_summary = _process_network_devices(
        session, all_network_devices, whitelist, alert_mgr, data.netbios_names, gap, config, ha_lookup, rescan_ports
    )
    for mdns_dev in data.mdns_devices:
        _upsert_mdns_device(session, mdns_dev, whitelist, alert_mgr, gap)

    for ssdp_dev in data.ssdp_devices:
        _upsert_ssdp_device(session, ssdp_dev, whitelist, alert_mgr, gap)

    for ipv6_dev in data.ipv6_neighbors:
        _upsert_ipv6_device(session, ipv6_dev, whitelist, alert_mgr, gap)

    for monitor_dev in data.monitor_devices:
        _upsert_monitor_device(session, monitor_dev, whitelist, alert_mgr, gap)
    if isinstance(data.monitor_devices, MonitorCapture):
        session.add(data.monitor_devices.diagnostics)
    if data.nearby_devices is not None:
        store_nearby_capture(session, data.nearby_devices)

    for plugin_result in data.plugin_results:
        _upsert_plugin_result(session, plugin_result, whitelist, alert_mgr, gap)

    # Router-only confirmation for known clients that have fallen out of the OS cache.
    sightings = _address_sightings(data)
    associated.difference_update(mac for mac, _, _ in sightings)
    if associated:
        for (mac,) in session.query(Device.mac_address).filter(
            Device.mac_address.in_(associated), Device.merged_into.is_(None)
        ):
            update_visibility(session, mac, now, gap_seconds=gap)
    from src.observations import record_observations

    record_observations(session, data, now)
    record_addresses(session, sightings, now)
    fold_made_up_records(session, owners, now)

    return _ScanPlan(wifi_results + bt_results, port_targets, port_summary)


def _enrich_scan(
    engine: Engine,
    config: AppConfig,
    data: _ScanData,
    plan: _ScanPlan,
    ha_lookup: dict[str, HaDevice],
    whitelist: WhitelistManager,
    timings: dict[str, float] | None = None,
) -> None:
    if timings is None:
        timings = {}
    started = datetime.now(UTC)
    with monitor.phase(timings, "ports"):
        results = _scan_port_targets_parallel(plan.targets, config) if plan.targets else []
    with monitor.phase(timings, "identity"):
        evidence = _collect_identification(config, data)
    with monitor.phase(timings, "enrichment"), continuous_radio.storage_lock, get_session(engine) as session:
        if results:
            _store_port_results(session, config, plan, results, started, data.port_scans)
        _apply_identification(session, evidence, data, ha_lookup)
        _categorize_all_devices(session, whitelist)
    if config.port_scan.enabled:
        logger.info(
            "Port scan phase finished: scanned %d host(s), reused cached results for %d, "
            "skipped %d, found %d open port(s).",
            plan.summary.scanned_hosts,
            plan.summary.cached_hosts,
            plan.summary.skipped_hosts,
            plan.summary.total_open_ports,
        )


def _address_sightings(data: "_ScanData") -> list[tuple[str, str | None, str]]:
    """This cycle's (MAC, address, source) evidence, the most reliable source first."""
    found: list[tuple[str, str | None, str]] = []
    for dev in data.arp_devices:
        live = is_live(dev)
        source = "arp" if live else "dhcp" if dev.arp_type == "dhcp" else "stored"
        found.append((dev.mac_address, dev.ip_address, source))
        if live and len(dev.other_addresses) < MAX_ADDRESSES_ONE_DEVICE:
            found.extend((dev.mac_address, ip, source) for ip in dev.other_addresses)
    found.extend((item.mac_address, item.ip_address, "mdns") for item in data.mdns_devices)
    found.extend((item.mac_address, item.ip_address, "ssdp") for item in data.ssdp_devices)
    for neighbour in data.ipv6_neighbors:
        addresses = (neighbour.ipv6_address, *neighbour.other_addresses)
        found.extend((neighbour.mac_address, ip, "ndp") for ip in addresses)
    for result in data.plugin_results:
        try:
            found.append((normalize_mac(result.mac_address), result.ip_address, "plugin"))
        except ValueError:
            continue
    # Only under a made-up MAC: a ping credited to a folded host must not renew that address's confirmation.
    found.extend(
        (dev.mac_address, dev.ip_address, "ping")
        for dev in data.ping_sweep_devices
        if dev.mac_address in made_up_macs(dev.ip_address)
    )
    return found


def _alert_new_tracked_devices(
    plan: _ScanPlan,
    new_macs: set[str],
    whitelist: WhitelistManager,
    alert_mgr: AlertManager,
) -> None:
    """Report actual inserts, not devices whose unchanged fields happen to have equal timestamps."""
    warn_after_days = alert_mgr._config.warn_returning_after_days
    now = datetime.now(UTC)
    for device, _window, previous_last_seen in plan.tracked:
        if device.mac_address in new_macs:
            new_macs.remove(device.mac_address)
            alert_mgr.on_new_device(
                mac_address=device.mac_address,
                device_type=device.device_type,
                vendor=device.vendor,
                device_name=device.device_name,
                is_whitelisted=whitelist.is_known(device.mac_address),
            )
        elif previous_last_seen is not None and warn_after_days > 0:
            # Device already known — check if it was absent for more than warn_after_days
            last_seen_aware = previous_last_seen
            if last_seen_aware.tzinfo is None:
                last_seen_aware = last_seen_aware.replace(tzinfo=UTC)
            days_absent = (now - last_seen_aware).total_seconds() / 86400.0
            if days_absent >= warn_after_days:
                alert_mgr.on_returning_device(
                    mac_address=device.mac_address,
                    device_type=device.device_type,
                    days_absent=days_absent,
                    is_whitelisted=whitelist.is_known(device.mac_address),
                )


def _scan_port_targets_parallel(
    targets: list[_PortScanTarget],
    config: AppConfig,
) -> list[_PortScanResult]:
    """Scan TCP ports for multiple hosts concurrently."""
    if not targets:
        return []

    host_workers = max(1, min(config.port_scan.host_workers, len(targets)))
    logger.info("Scanning ports on %d host(s) with %d host worker(s).", len(targets), host_workers)
    results: list[_PortScanResult] = []

    with ThreadPoolExecutor(max_workers=host_workers, thread_name_prefix="port-scan") as pool:
        futures = {pool.submit(_scan_port_target, target, config): target for target in targets}
        for future in as_completed(futures):
            result = future.result()
            results.append(result)
            if result.open_ports:
                logger.info(
                    "Port scan found %d open port(s) on one host in %.1fs.",
                    len(result.open_ports),
                    result.elapsed_seconds,
                )
                logger.debug(
                    "Open ports found on one host: %s",
                    " ".join(str(port) for port in result.open_ports),
                )
            else:
                logger.debug("Port scan found no open ports on one host in %.1fs.", result.elapsed_seconds)

    return results


def _scan_port_target(target: _PortScanTarget, config: AppConfig) -> _PortScanResult:
    """Scan TCP ports for one host."""
    logger.debug(
        "Port scan started for one host across %d TCP port(s).",
        len(config.port_scan.ports),
    )
    scan_start = time.monotonic()
    open_ports = scan_host_ports(
        target.ip_address,
        ports=config.port_scan.ports,
        timeout=config.port_scan.timeout_seconds,
        max_workers=config.port_scan.max_workers,
    )
    return _PortScanResult(
        mac_address=target.mac_address,
        ip_address=target.ip_address,
        open_ports=open_ports,
        elapsed_seconds=time.monotonic() - scan_start,
    )


def _upsert_monitor_device(
    session: DbSession,
    monitor_dev: MonitorModeDevice,
    whitelist: WhitelistManager,
    alert_mgr: AlertManager | PendingDiscoveries,
    gap_seconds: int,
) -> None:
    """Insert/update a device seen by the WiFi monitor mode scanner.

    Args:
        session: Database session.
        monitor_dev: Device captured in monitor mode.
        whitelist: Whitelist manager.
        alert_mgr: Alert manager.
        gap_seconds: Visibility gap threshold.
    """
    mac = monitor_dev.mac_address
    existing = session.query(Device).filter_by(mac_address=mac).first()
    probes = ", ".join(ssid for ssid in monitor_dev.probed_ssids if ssid)
    extra_info = f"Probed SSIDs: {probes}" if probes else None
    # A client's SSID is one it asked for, not one it belongs to, so only access points store it.
    ssid = monitor_dev.ssid if monitor_dev.is_access_point else None
    signal = monitor_dev.signal_dbm
    probe_signal = signal if signal is not None and -120 <= signal < 0 else None
    captured_at = as_utc(monitor_dev.scan_time).replace(tzinfo=None)

    if existing is None:
        device_type = "wifi_ap" if monitor_dev.is_access_point else "wifi_client"
        vendor = None if is_randomized_mac(mac) else lookup_vendor(mac)
        session.add(
            Device(
                mac_address=mac,
                device_type=device_type,
                vendor=vendor,
                ssid=ssid,
                device_name=ssid or monitor_dev.metadata.get("device_name"),
                channel=monitor_dev.channel,
                extra_info=extra_info,
                wifi_metadata=json.dumps(monitor_dev.metadata) if monitor_dev.metadata else None,
                probe_signal_dbm=probe_signal,
                probe_signal_at=captured_at if probe_signal is not None else None,
            )
        )
        # Clients rotate randomized MACs, so alerting on them would report the same phone repeatedly.
        if not is_randomized_mac(mac):
            alert_mgr.on_new_device(
                mac_address=mac,
                device_type=device_type,
                vendor=vendor,
                device_name=ssid,
                is_whitelisted=whitelist.is_known(mac),
            )
    else:
        if probe_signal is not None and (existing.probe_signal_at is None or captured_at >= existing.probe_signal_at):
            existing.probe_signal_dbm = probe_signal
            existing.probe_signal_at = captured_at
        if existing.device_type == "wifi_client" and monitor_dev.is_access_point:
            existing.device_type = "wifi_ap"
            if existing.category == "unknown":
                existing.category = None
        existing.channel = monitor_dev.channel or existing.channel
        if monitor_dev.metadata:
            metadata = merge_metadata(load_metadata(existing.wifi_metadata), monitor_dev.metadata, accumulate=False)
            existing.wifi_metadata = json.dumps(metadata)
            existing.device_name = existing.device_name or metadata.get("device_name")
        existing.ssid = ssid or existing.ssid
        if extra_info and extra_info not in (existing.extra_info or ""):
            existing.extra_info = f"{existing.extra_info} | {extra_info}" if existing.extra_info else extra_info

    update_visibility(
        session,
        mac_address=mac,
        scan_time=monitor_dev.scan_time,
        signal_dbm=monitor_dev.signal_dbm,
        gap_seconds=gap_seconds,
    )


def _upsert_plugin_result(
    session: DbSession,
    result: ScanResult,
    whitelist: WhitelistManager,
    alert_mgr: AlertManager | PendingDiscoveries,
    gap_seconds: int,
) -> None:
    """Insert/update a device reported by a scanner plugin.

    Args:
        session: Database session.
        result: Observation returned by the plugin.
        whitelist: Whitelist manager.
        alert_mgr: Alert manager.
        gap_seconds: Visibility gap threshold.
    """
    try:
        mac = normalize_mac(result.mac_address)
    except ValueError:
        logger.warning("Scanner plugin %s returned an invalid MAC address; skipping it.", result.source)
        return

    details = ", ".join(f"{key}: {value}" for key, value in result.extra.items() if value)
    extra_info = f"{result.source}: {details}" if details else None
    existing = session.query(Device).filter_by(mac_address=mac).first()

    if existing is None:
        vendor = result.vendor or lookup_vendor(mac)
        session.add(
            Device(
                mac_address=mac,
                device_type=result.device_type,
                vendor=vendor,
                device_name=result.device_name,
                ip_address=result.ip_address,
                extra_info=extra_info,
            )
        )
        alert_mgr.on_new_device(
            mac_address=mac,
            device_type=result.device_type,
            vendor=vendor,
            device_name=result.device_name,
            is_whitelisted=whitelist.is_known(mac),
        )
    else:
        existing.vendor = result.vendor or existing.vendor
        existing.device_name = existing.device_name or result.device_name
        existing.ip_address = result.ip_address or existing.ip_address
        if extra_info and extra_info not in (existing.extra_info or ""):
            existing.extra_info = f"{existing.extra_info} | {extra_info}" if existing.extra_info else extra_info

    update_visibility(
        session,
        mac_address=mac,
        scan_time=result.scan_time,
        signal_dbm=result.signal_dbm,
        gap_seconds=gap_seconds,
    )


def main() -> None:
    """Main entry point.

    Supports the following optional CLI flags:

    - ``--once``: Run a single scan cycle regardless of config.
    - ``--continuous``: Run in continuous loop regardless of config.
    - ``--rescan-ports``: Force a fresh port scan for all devices this cycle.
    - ``--full-port-scan``: Scan all TCP ports (1-65535) instead of the configured shortlist.
    - ``--export <csv|json>``: Dump all devices to stdout and exit.
    - ``--output <path>``: Write export to file instead of stdout.
    """
    configure_output_streams()
    # Pre-parse scan-control flags (ignore unknown so --export still works below)
    import argparse as _ap

    # Top-level parser for --help (add_help=True so -h/--help exits cleanly)
    _top_parser = _ap.ArgumentParser(
        prog="net-sentry",
        description="Net Sentry — Network Device Visibility Tracker",
        formatter_class=_ap.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  net-sentry --once              Run a single scan and exit\n"
            "  net-sentry --continuous        Scan in a loop\n"
            "  net-sentry --export csv        Dump all known devices as CSV\n"
        ),
    )
    _top_parser.add_argument("--once", action="store_true", help="Run a single scan cycle and exit.")
    _top_parser.add_argument("--continuous", action="store_true", help="Run in continuous loop.")
    _top_parser.add_argument(
        "--rescan-ports",
        action="store_true",
        dest="rescan_ports",
        help="Force a fresh TCP port scan for all network devices this cycle.",
    )
    _top_parser.add_argument(
        "--full-port-scan",
        action="store_true",
        dest="full_port_scan",
        help="Scan all TCP ports (1-65535); implies --rescan-ports and can take much longer.",
    )
    _top_parser.add_argument("--export", choices=["csv", "json"], help="Dump all devices and exit.")
    _top_parser.add_argument("--output", default="-", help="Write --export output to file (default: stdout).")
    _top_parser.parse_known_args()  # exits with 0 if --help / -h was passed

    _scan_parser = _ap.ArgumentParser(add_help=False)
    _scan_parser.add_argument(
        "--once",
        action="store_true",
        help="Run a single scan cycle and exit (overrides config.scan.continuous).",
    )
    _scan_parser.add_argument(
        "--continuous",
        action="store_true",
        help="Run in continuous loop (overrides config.scan.continuous).",
    )
    _scan_parser.add_argument(
        "--rescan-ports",
        action="store_true",
        dest="rescan_ports",
        help="Force a fresh TCP port scan for all network devices this cycle.",
    )
    _scan_parser.add_argument(
        "--full-port-scan",
        action="store_true",
        dest="full_port_scan",
        help="Scan all TCP ports (1-65535); implies --rescan-ports and can take much longer.",
    )
    _scan_args, _ = _scan_parser.parse_known_args()

    # --- Export sub-command (handled by its own parser) ---
    if "--export" in sys.argv:
        _run_cli_export()
        return

    try:
        config = load_config()
        setup_logging(json_enabled=config.json_logging)
        setup_tracing(
            enabled=config.tracing.enabled,
            service_name=config.tracing.service_name,
            exporter=config.tracing.exporter,
        )
        if _scan_args.once and _scan_args.continuous:
            logger.warning("Both --once and --continuous given; --continuous takes precedence.")
        if _scan_args.continuous:
            config.scan.continuous = True
        elif _scan_args.once:
            config.scan.continuous = False

        rescan_ports = _scan_args.rescan_ports or _scan_args.full_port_scan

        # --rescan-ports implies port scanning is enabled for this run
        if rescan_ports and not config.port_scan.enabled:
            logger.info("Port rescan requested: enabling port scan for this run.")
            config.port_scan.enabled = True
        if _scan_args.full_port_scan:
            logger.info("--full-port-scan given: scanning all TCP ports 1-65535.")
            config.port_scan.enabled = True
            config.port_scan.ports = _FULL_TCP_PORTS
            config.port_scan.max_workers = max(config.port_scan.max_workers, 200)
            config.port_scan.host_workers = max(config.port_scan.host_workers, 4)

        # Start API server in background thread if enabled
        if config.api.enabled:
            import threading

            from src.api import app, configure_app, set_engine

            configure_app(config)
            engine = init_database(config.database.url)
            set_engine(engine)

            def _run_api() -> None:
                import uvicorn

                uvicorn.run(
                    app,
                    host=config.api.host,
                    port=config.api.port,
                    log_level="warning",
                    proxy_headers=config.api.proxy_headers,
                    forwarded_allow_ips=config.api.forwarded_allow_ips,
                    server_header=False,
                )

            api_thread = threading.Thread(target=_run_api, daemon=True, name="api-server")
            api_thread.start()
            logger.info("API server started on http://%s:%d", config.api.host, config.api.port)

        run_scan(config, rescan_ports=rescan_ports)
    except KeyboardInterrupt:
        logger.info("Scan interrupted by user.")
        sys.exit(0)
    except Exception:
        logger.exception("Fatal error during scan.")
        sys.exit(1)


#

if __name__ == "__main__":
    main()
