"""Persist discoveries and update their visibility windows."""

import logging
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import event
from sqlalchemy.orm import Session as DbSession

from src.alert import AlertManager, PendingDiscoveries
from src.categorizer import categorize_device
from src.config import AppConfig
from src.device_addresses import normalise
from src.device_tracker import (
    update_visibility,
)
from src.events.catalogue import NEW_PORT
from src.events.facts import PortScanObservation
from src.events.store import active_option
from src.home_assistant import HaDevice, enrich_from_ha
from src.ipv6_scanner import Ipv6Neighbor
from src.mdns_scanner import MdnsDevice
from src.models import Device
from src.network_discovery import (
    NetworkDevice,
)
from src.network_latency import PingResult, record_ping
from src.port_scanner import decode_open_ports, encode_open_ports
from src.presence_calendar import as_utc
from src.scan_plan import (
    _FULL_TCP_PORTS,
    _classify_port_scan_target,
    _PortScanResult,
    _PortScanSummary,
    _PortScanTarget,
    _ScanPlan,
)
from src.ssdp_scanner import SsdpDevice
from src.whitelist import WhitelistManager

logger = logging.getLogger(__name__)


def observe_inserts(session: DbSession) -> dict[str, Device]:
    """Collect actual inserts across flushes in a single-use collector session.

    Consume the result only after the transaction commits. The listener belongs to this
    session alone, so unrelated API requests and rolled-back scans contribute nothing.
    """
    inserted: dict[str, Device] = {}

    @event.listens_for(session, "pending_to_persistent")
    def inserted_row(_session: DbSession, row: object) -> None:
        if isinstance(row, Device):
            inserted[row.mac_address] = row

    return inserted


def save_reachability(session: DbSession, results: list[NetworkDevice], gap_seconds: int) -> list[NetworkDevice]:
    """Record replies for existing MAC/IP pairs before discovery waits on slower work."""
    responders = {item.mac_address: item for item in results if item.ping_replies and item.ping_checked_at}
    claims: dict[str, set[str]] = {}
    for item in results:
        claims.setdefault(item.ip_address, set()).add(item.mac_address)
    if not responders:
        return []
    saved = []
    devices = session.query(Device).filter(Device.mac_address.in_(responders), Device.merged_into.is_(None))
    for device in devices:
        item = responders[device.mac_address]
        if device.ip_address != item.ip_address or item.ping_checked_at is None or len(claims[item.ip_address]) != 1:
            continue
        window, _, _ = update_visibility(session, item.mac_address, item.ping_checked_at, gap_seconds=gap_seconds)
        record_ping(
            session,
            device,
            PingResult(item.ping_rtt_ms, item.ping_rtt_upper_bound),
            item.ping_checked_at,
            attempts=item.ping_attempts,
            replies=item.ping_replies,
            window=window,
        )
        saved.append(item)
    return saved


def _upsert_network_device(
    session: DbSession,
    arp_dev: NetworkDevice,
    whitelist: WhitelistManager,
    alert_mgr: AlertManager | PendingDiscoveries,
    netbios_names: dict[str, str],
    gap_seconds: int,
    config: AppConfig | None = None,
    ha_lookup: dict[str, HaDevice] | None = None,
) -> Device:
    """Insert/update a network device from ARP scan.

    Args:
        session: Database session.
        arp_dev: NetworkDevice from ARP scan.
        whitelist: Whitelist manager.
        alert_mgr: Alert manager.
        netbios_names: Map of IP to NetBIOS name.
        gap_seconds: Visibility gap threshold.
        config: Application config (for port scan settings).
        ha_lookup: Pre-fetched Home Assistant entity lookup.

    Returns:
        The inserted or updated Device row.
    """
    existing = session.query(Device).filter_by(mac_address=arp_dev.mac_address).first()
    address_changed = existing is not None and existing.ip_address != arp_dev.ip_address

    # Resolve NetBIOS name
    nb_name = netbios_names.get(arp_dev.ip_address, "")
    hostname = arp_dev.hostname or nb_name or None

    # Check Home Assistant for a friendly name / area
    ha_match = enrich_from_ha(arp_dev.mac_address, arp_dev.ip_address, ha_lookup or {})
    ha_name: str | None = ha_match.friendly_name if ha_match else None
    ha_area: str | None = ha_match.area if ha_match else None

    # Determine extra_info string
    extra_parts: list[str] = [f"IP: {arp_dev.ip_address}"]
    if ha_area:
        extra_parts.append(f"Area: {ha_area}")
    extra_info = " | ".join(extra_parts)

    if existing is None:
        device = Device(
            mac_address=arp_dev.mac_address,
            device_type="network",
            vendor=arp_dev.vendor,
            device_name=ha_name or hostname,
            hostname=hostname,
            ip_address=arp_dev.ip_address,
            extra_info=extra_info,
            network_segment=arp_dev.network_segment,
        )
        session.add(device)
        session.flush()  # populate device.id so we can update open_ports below

        alert_mgr.on_new_device(
            mac_address=arp_dev.mac_address,
            device_type="network",
            vendor=arp_dev.vendor,
            device_name=ha_name or hostname,
            is_whitelisted=whitelist.is_known(arp_dev.mac_address),
        )
    else:
        existing.device_name = ha_name or hostname or existing.device_name
        existing.hostname = hostname or existing.hostname
        existing.vendor = arp_dev.vendor or existing.vendor
        existing.ip_address = arp_dev.ip_address
        existing.extra_info = extra_info
        if arp_dev.network_segment:
            existing.network_segment = arp_dev.network_segment
        device = existing

    window = None
    if not arp_dev.reachability_saved:
        window, _, _ = update_visibility(
            session,
            mac_address=arp_dev.mac_address,
            scan_time=arp_dev.ping_checked_at
            if arp_dev.ping_replies and arp_dev.ping_checked_at
            else arp_dev.scan_time,
            gap_seconds=gap_seconds,
        )
    if address_changed:
        device.ping_rtt_ms = None
        device.ping_rtt_upper_bound = None
        device.ping_checked_at = None
    if arp_dev.ping_ttl is not None:
        device.ping_ttl = arp_dev.ping_ttl
    if arp_dev.ping_checked_at is not None and not arp_dev.reachability_saved:
        record_ping(
            session,
            device,
            PingResult(arp_dev.ping_rtt_ms, arp_dev.ping_rtt_upper_bound),
            arp_dev.ping_checked_at,
            attempts=arp_dev.ping_attempts,
            replies=arp_dev.ping_replies,
            window=window,
        )
    return device


def _upsert_mdns_device(
    session: DbSession,
    mdns_dev: MdnsDevice,
    whitelist: WhitelistManager,
    alert_mgr: AlertManager | PendingDiscoveries,
    gap_seconds: int,
) -> None:
    """Insert/update a device from mDNS discovery.

    Args:
        session: Database session.
        mdns_dev: MdnsDevice from mDNS scan.
        whitelist: Whitelist manager.
        alert_mgr: Alert manager.
        gap_seconds: Visibility gap threshold.
    """
    if not mdns_dev.mac_address:
        return

    existing = session.query(Device).filter_by(mac_address=mdns_dev.mac_address).first()

    if existing is None:
        device = Device(
            mac_address=mdns_dev.mac_address,
            device_type="network",
            vendor=mdns_dev.vendor,
            device_name=mdns_dev.hostname,
            hostname=mdns_dev.hostname,
            ip_address=mdns_dev.ip_address,
            extra_info=f"mDNS: {mdns_dev.service_type} | IP: {mdns_dev.ip_address}",
        )
        session.add(device)

        alert_mgr.on_new_device(
            mac_address=mdns_dev.mac_address,
            device_type="network",
            vendor=mdns_dev.vendor,
            device_name=mdns_dev.hostname,
            is_whitelisted=whitelist.is_known(mdns_dev.mac_address),
        )
    else:
        existing.hostname = mdns_dev.hostname or existing.hostname
        existing.vendor = mdns_dev.vendor or existing.vendor
        existing.ip_address = mdns_dev.ip_address or existing.ip_address
        if mdns_dev.service_type:
            svc = f"mDNS: {mdns_dev.service_type}"
            if existing.extra_info and svc not in existing.extra_info:
                existing.extra_info = f"{existing.extra_info} | {svc}"
            elif not existing.extra_info:
                existing.extra_info = svc

    update_visibility(
        session,
        mac_address=mdns_dev.mac_address,
        scan_time=mdns_dev.scan_time,
        gap_seconds=gap_seconds,
    )


def _upsert_ssdp_device(
    session: DbSession,
    ssdp_dev: SsdpDevice,
    whitelist: WhitelistManager,
    alert_mgr: AlertManager | PendingDiscoveries,
    gap_seconds: int,
) -> None:
    """Insert/update a device from SSDP discovery.

    Args:
        session: Database session.
        ssdp_dev: SsdpDevice from SSDP scan.
        whitelist: Whitelist manager.
        alert_mgr: Alert manager.
        gap_seconds: Visibility gap threshold.
    """
    if not ssdp_dev.mac_address:
        return

    existing = session.query(Device).filter_by(mac_address=ssdp_dev.mac_address).first()

    if existing is None:
        device = Device(
            mac_address=ssdp_dev.mac_address,
            device_type="network",
            vendor=ssdp_dev.vendor,
            device_name=ssdp_dev.server or None,
            ip_address=ssdp_dev.ip_address,
            extra_info=f"SSDP: {ssdp_dev.server} | IP: {ssdp_dev.ip_address}",
        )
        session.add(device)

        alert_mgr.on_new_device(
            mac_address=ssdp_dev.mac_address,
            device_type="network",
            vendor=ssdp_dev.vendor,
            device_name=ssdp_dev.server,
            is_whitelisted=whitelist.is_known(ssdp_dev.mac_address),
        )
    else:
        existing.vendor = ssdp_dev.vendor or existing.vendor
        existing.ip_address = ssdp_dev.ip_address or existing.ip_address
        if ssdp_dev.server:
            svc = f"SSDP: {ssdp_dev.server}"
            if existing.extra_info and svc not in existing.extra_info:
                existing.extra_info = f"{existing.extra_info} | {svc}"
            elif not existing.extra_info:
                existing.extra_info = svc

    update_visibility(
        session,
        mac_address=ssdp_dev.mac_address,
        scan_time=ssdp_dev.scan_time,
        gap_seconds=gap_seconds,
    )


def _upsert_ipv6_device(
    session: DbSession,
    ipv6_dev: Ipv6Neighbor,
    whitelist: WhitelistManager,
    alert_mgr: AlertManager | PendingDiscoveries,
    gap_seconds: int,
) -> None:
    """Insert/update a device from IPv6 neighbor discovery.

    Args:
        session: Database session.
        ipv6_dev: Ipv6Neighbor from IPv6 scan.
        whitelist: Whitelist manager.
        alert_mgr: Alert manager.
        gap_seconds: Visibility gap threshold.
    """
    existing = session.query(Device).filter_by(mac_address=ipv6_dev.mac_address).first()

    if existing is None:
        device = Device(
            mac_address=ipv6_dev.mac_address,
            device_type="network",
            ip_address=normalise(ipv6_dev.ipv6_address),
            extra_info=f"IPv6: {ipv6_dev.ipv6_address} ({ipv6_dev.state})",
        )
        session.add(device)

        alert_mgr.on_new_device(
            mac_address=ipv6_dev.mac_address,
            device_type="network",
            device_name=None,
            is_whitelisted=whitelist.is_known(ipv6_dev.mac_address),
        )
    else:
        # Enrich with IPv6 info if not already present
        ipv6_info = f"IPv6: {ipv6_dev.ipv6_address}"
        if existing.extra_info and ipv6_info not in existing.extra_info:
            existing.extra_info = f"{existing.extra_info} | {ipv6_info}"
        elif not existing.extra_info:
            existing.extra_info = ipv6_info
        # Update IP if not already set (prefer IPv4)
        if not existing.ip_address:
            existing.ip_address = normalise(ipv6_dev.ipv6_address)

    update_visibility(
        session,
        mac_address=ipv6_dev.mac_address,
        scan_time=ipv6_dev.scan_time,
        gap_seconds=gap_seconds,
    )


def _categorize_all_devices(session: DbSession, whitelist: WhitelistManager) -> None:
    """Categorize all devices that don't have a category yet.

    Args:
        session: Database session.
        whitelist: Whitelist manager for custom categories.
    """
    # Unknown devices are looked at again: identification may have found a name or model since.
    devices = session.query(Device).filter(Device.category.is_(None) | (Device.category == "unknown")).all()
    for device in devices:
        entry = whitelist.get_entry(device.mac_address)
        if entry and entry.category:
            device.category = entry.category
            device.is_whitelisted = True
        else:
            device.category = categorize_device(
                vendor=device.vendor,
                hostname=device.hostname or device.device_name,
                device_name=device.device_name,
                ssid=device.ssid,
                mac_address=device.mac_address,
                device_type=device.device_type,
            )
            device.is_whitelisted = whitelist.is_known(device.mac_address)


def _process_network_devices(
    session: DbSession,
    network_devices: list[NetworkDevice],
    whitelist: WhitelistManager,
    alert_mgr: AlertManager | PendingDiscoveries,
    netbios_names: dict[str, str],
    gap: int,
    config: AppConfig | None,
    ha_lookup: dict[str, Any] | None,
    rescan_ports: bool,
) -> tuple[list["_PortScanTarget"], "_PortScanSummary"]:
    """Upsert each network device and collect port scan targets."""
    port_summary = _PortScanSummary()
    port_targets: list[_PortScanTarget] = []
    port_scan_enabled = config is not None and config.port_scan.enabled
    if config is not None and port_scan_enabled:
        mode = "full" if config.port_scan.ports == _FULL_TCP_PORTS else "configured"
        logger.info(
            "Port scan phase started: %d network device(s), %d TCP port(s) per device, mode=%s, host_workers=%d.",
            sum(1 for d in network_devices if d.ip_address),
            len(config.port_scan.ports),
            mode,
            config.port_scan.host_workers,
        )
    refresh_after = None
    if port_scan_enabled and (hours := active_option(session, NEW_PORT, "rescan_hours")):
        refresh_after = timedelta(hours=hours)
    for arp_dev in network_devices:
        device = _upsert_network_device(
            session,
            arp_dev,
            whitelist,
            alert_mgr,
            netbios_names,
            gap,
            config=config,
            ha_lookup=ha_lookup or {},
        )
        if port_scan_enabled:
            _classify_port_scan_target(arp_dev, device, rescan_ports, port_targets, port_summary, refresh_after)
    return port_targets, port_summary


def _store_port_results(
    session: DbSession,
    config: AppConfig,
    plan: _ScanPlan,
    scan_results: list[_PortScanResult],
    started: datetime,
    observations: list[PortScanObservation],
) -> None:
    """Discard stale replies when a device changed address or a newer UI scan finished."""
    port_summary = plan.summary
    probed = frozenset(config.port_scan.ports)
    refreshed = {target.mac_address for target in plan.targets if target.keep_unprobed}
    for scan_result in scan_results:
        port_device = session.query(Device).filter_by(mac_address=scan_result.mac_address).first()
        if port_device is None or port_device.merged_into or port_device.ip_address != scan_result.ip_address:
            port_summary.skipped_hosts += 1
            continue
        stamps = port_device.quick_port_scan_at, port_device.full_port_scan_at
        if any(stamp is not None and as_utc(stamp) >= started for stamp in stamps):
            port_summary.skipped_hosts += 1
            continue
        found, before = scan_result.open_ports, port_device.open_ports
        observations.append(
            PortScanObservation(
                mac=scan_result.mac_address,
                ip=scan_result.ip_address,
                open_ports={port.port: port.service for port in found},
                probed=probed,
                before=before,
                reliable=bool(found) or not before,
            )
        )
        if scan_result.mac_address in refreshed:
            # Nothing answering at all is more likely a sleeping device than every port closed.
            kept = [port for port in decode_open_ports(before) if not found or port.port not in probed]
            found = sorted([*found, *kept], key=lambda port: port.port)
        port_device.open_ports = encode_open_ports(found) if found else ""
        if config.port_scan.ports == _FULL_TCP_PORTS:
            port_device.full_port_scan_at = datetime.now(UTC)
        else:
            port_device.quick_port_scan_at = datetime.now(UTC)
        port_summary.scanned_hosts += 1
        port_summary.total_open_ports += len(scan_result.open_ports)
