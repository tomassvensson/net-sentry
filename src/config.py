"""Application configuration management.

Loads configuration from a YAML file (config.yaml) with environment variable
overrides. Provides sensible defaults for all settings.
"""

import ipaddress
import json
import logging
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

from src.udp_scanner import DEFAULT_UDP_PORTS

logger = logging.getLogger(__name__)

_DEFAULT_CONFIG_PATH = "config.yaml"
# Placeholder secret used in the example config.  If the loaded config still
# contains this value, a process-local random secret is used without writing it to disk.
_PLACEHOLDER_JWT_SECRET = "change-me-in-production-use-env-var"


@dataclass
class ScanConfig:
    """Scan timing and behavior settings."""

    continuous: bool = False
    connectivity_enabled: bool = False
    interval_seconds: int = 60
    gap_seconds: int = 300
    wifi_enabled: bool = True
    bluetooth_enabled: bool = False
    windows_nearby_enabled: bool = False
    linux_nearby_enabled: bool = False
    linux_nearby_interface: str = ""
    ble_enabled: bool = True
    ble_inspection_allowed_by_default: bool = False
    ble_scanning_mode: Literal["active", "passive"] = "passive"
    arp_enabled: bool = True
    network_ping_enabled: bool = True
    mdns_enabled: bool = True
    ssdp_enabled: bool = True
    netbios_enabled: bool = True
    snmp_enabled: bool = False
    monitor_mode_enabled: bool = False
    ipv6_enabled: bool = True
    dhcp_enabled: bool = False
    dhcp_lease_file: str = "/var/lib/dhcp/dhcpd.leases"


@dataclass
class SnmpConfig:
    """SNMP discovery settings."""

    enabled: bool = False
    community: str = "public"
    version: int = 2
    port: int = 161
    timeout_seconds: float = 2.0
    retries: int = 1
    max_hosts: int = 254
    subnet: str = ""
    target_hosts: list[str] = field(default_factory=list)


@dataclass
class PortScanConfig:
    """TCP port scanning settings.

    Port scan results are cached in the Device record and are only
    re-run when ``--rescan-ports`` is passed on the command line or
    when a device has no cached port data.
    """

    enabled: bool = False
    # The second line holds ports that identify device kinds (iPhone sync, Google Cast, AirPlay, printers, …);
    # see src/device_signatures.py.
    ports: list[int] = field(
        default_factory=lambda: (
            [
                21,
                22,
                23,
                25,
                53,
                80,
                443,
                445,
                3389,
                8080,
                8443,
                62078,
                6466,
                7000,
                8008,
                8009,
                5555,
                9100,
                631,
                548,
                554,
                5000,
                1400,
                3689,
            ]
        )
    )
    timeout_seconds: float = 0.5
    max_workers: int = 20  # Concurrent port probes per host.
    host_workers: int = 4  # Concurrent hosts scanned during the port phase.
    full_scan_timeout_seconds: float = 0.4  # Per-port timeout for "full port scan" (all 65,535 ports).
    full_scan_workers: int = 256  # Concurrent probes for a full port scan; keep below the open-file limit.
    # UDP: a shortlist of services that answer a request, probed with that request (see src/udp_scanner.py).
    udp_ports: list[int] = field(default_factory=lambda: list(DEFAULT_UDP_PORTS))
    udp_timeout_seconds: float = 1.0  # How long a silent port is waited for, per attempt.
    udp_retries: int = 1  # Extra attempts for a silent port of the shortlist.
    full_udp_timeout_seconds: float = 0.5  # Per-port timeout of the full UDP scan (all 65,535 ports).
    full_udp_workers: int = 256
    # "Identify services": what answers on each open TCP port (src/service_probe.py).
    probe_timeout_seconds: float = 2.0
    probe_workers: int = 8  # Concurrent ports of one device.


@dataclass
class HomeAssistantConfig:
    """Home Assistant REST API integration for device name enrichment.

    When enabled, Net Sentry queries the HA REST API once per scan cycle
    and uses ``device_tracker.*`` entity names and areas to enrich
    the device names stored in the database.
    """

    enabled: bool = False
    url: str = ""  # e.g. "http://homeassistant.local:8123"
    token: str = ""  # Long-lived access token
    timeout_seconds: float = 5.0


@dataclass
class PingSweepConfig:
    """Ping sweep discovery settings."""

    enabled: bool = False
    subnets: list[str] = field(default_factory=list)
    max_workers: int = 40
    max_targets: int = 4096
    timeout_seconds: float = 1.0
    # Optional human-readable labels for subnets.  Keys are CIDR strings
    # matching entries in ``subnets``; values are short label strings
    # (e.g. "office", "IoT", "guest") stored in Device.network_segment.
    subnet_labels: dict[str, str] = field(default_factory=dict)


@dataclass
class DatabaseConfig:
    """Database configuration."""

    url: str = "sqlite:///net-sentry.db"
    retention_days: int = 0  # 0 = keep forever


@dataclass
class AlertRule:
    """A configurable alert rule.

    rule_type "disappearance": fire when a specific device has not been seen
    for longer than ``threshold_minutes``.

    rule_type "time_window": fire when any new device is first discovered
    during the given hour window (0-23, end_hour exclusive, wraps midnight).
    """

    rule_type: str  # "disappearance" | "time_window"
    # -- disappearance fields --
    mac_address: str | None = None
    threshold_minutes: int = 30
    # -- time_window fields --
    start_hour: int = 0  # 0-23 inclusive
    end_hour: int = 6  # 0-23 exclusive (alert if start_hour <= hour < end_hour)
    device_type_filter: str | None = None  # optional; e.g. "bluetooth"
    # -- common --
    label: str = ""  # operator label; logs identify rules by their configuration position


@dataclass
class AlertConfig:
    """Alert/notification settings."""

    enabled: bool = True
    log_new_devices: bool = True
    log_file: str | None = None
    cooldown_seconds: int = 300  # Minimum seconds between alerts for the same MAC address
    rules: list[AlertRule] = field(default_factory=list)
    # Webhook URL for outbound alert notifications.  Leave empty to disable.
    webhook_url: str = ""
    # Payload format: "slack" (default) or "pagerduty"
    webhook_format: str = "slack"
    # Warn when a device reappears after being absent for at least this many days (0 = disabled)
    warn_returning_after_days: int = 14
    repeat_unseen: bool = False


@dataclass
class WhitelistEntry:
    """A known/trusted device."""

    mac_address: str
    name: str = ""
    category: str = ""
    trusted: bool = True


@dataclass
class PresenceWatchEntry:
    """A device to watch for presence state changes."""

    hostname: str
    name: str = ""
    stable_minutes: int = 180
    notify_on_appear: bool = True
    notify_on_disappear: bool = True


ROUTER_TYPES = ("fritzbox", "asuswrt")


@dataclass
class RouterConfig:
    """One router whose client list names devices (see src/routers/).

    ``type``: "fritzbox" (AVM FRITZ!Box via TR-064) or "asuswrt" (ASUS routers and ZenWiFi/AiMesh).
    The password can come from the environment instead of the file: set ``password_env`` to a variable name.
    """

    type: str
    url: str
    username: str = ""
    password: str = ""
    password_env: str = ""
    verify_tls: bool = False  # Home routers use self-signed certificates.
    timeout_seconds: float = 10.0
    name: str = ""  # Shown in logs and on device pages; defaults to the type.

    @property
    def label(self) -> str:
        """Name for logs and the UI."""
        return self.name or {"fritzbox": "FRITZ!Box", "asuswrt": "ASUS router"}.get(self.type, self.type)

    def resolved_password(self) -> str:
        """The password, read from ``password_env`` when set."""
        if self.password_env:
            return os.environ.get(self.password_env, "")
        return self.password


@dataclass
class IdentificationConfig:
    """Extra ways to identify devices, mainly those with private (randomized) MAC addresses."""

    # Listen for DHCP requests (UDP port 67) to learn hostnames and the OS. Needs root or
    # CAP_NET_BIND_SERVICE, and cannot run on a machine that is itself the DHCP server.
    dhcp_listen: bool = True
    # Reverse DNS (PTR) queries sent straight to these servers; empty = the default gateway(s), since home
    # routers register DHCP hostnames in their own DNS.
    router_dns: bool = True
    dns_servers: list[str] = field(default_factory=list)
    mdns_unicast: bool = True  # Ask each device directly (UDP 5353) for its .local name and model.
    llmnr: bool = True  # Windows name resolution (UDP 5355).
    wsd: bool = True  # WS-Discovery (UDP 3702): Windows PCs, printers, ONVIF cameras.
    timeout_seconds: float = 1.0
    reprobe_minutes: int = 30  # Ask the same device again at most this often.
    max_workers: int = 32


@dataclass
class MdnsConfig:
    """mDNS scanner settings."""

    # If empty, all built-in service types are scanned.
    # Set to a list of service types to scan only those, e.g. ["_http._tcp.local.", "_ssh._tcp.local."]
    service_types: list[str] = field(default_factory=list)


@dataclass
class MonitorModeConfig:
    """Monitor mode (scapy) settings."""

    interface: str = "wlan0mon"
    channel_hop: bool = True
    hop_interval_seconds: float = 0.5
    capture_duration_seconds: int = 30


@dataclass
class ApiConfig:
    """Web API and dashboard settings.

    Auth defaults (auth_enabled=False):
    - All endpoints are public.
    - Set auth_enabled=True and jwt_secret to protect /api/v1/* endpoints.
    - Obtain a token via POST /api/v1/auth/token with {username, password}.
    - Use Authorization: Bearer <token> header on subsequent requests.

    CORS defaults (cors_origins=["http://localhost", "http://127.0.0.1"]):
    - Override with a comma-separated list or a YAML list in config.yaml.
    - Set cors_origins=["*"] only for fully public deployments.
    """

    enabled: bool = True
    host: str = "127.0.0.1"
    port: int = 8000
    auth_enabled: bool = False
    jwt_secret: str = "change-me-in-production-use-env-var"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 60
    cookie_secure: bool = False
    proxy_headers: bool = False
    forwarded_allow_ips: str = "127.0.0.1"
    photo_directory: str = "data/photos"
    allowed_hosts: list[str] = field(default_factory=lambda: ["localhost", "127.0.0.1", "testserver"])
    # username -> bcrypt-hashed password; add entries to protect the API.
    # Generate a hash: python -c "import bcrypt; print(bcrypt.hashpw(b'pass', bcrypt.gensalt()).decode())"
    api_users: dict[str, str] = field(default_factory=dict)
    cors_origins: list[str] = field(default_factory=lambda: ["http://localhost", "http://127.0.0.1"])


@dataclass
class MqttConfig:
    """MQTT publishing settings."""

    enabled: bool = False
    broker_host: str = "localhost"
    broker_port: int = 1883
    topic_prefix: str = "net-sentry"
    username: str | None = None
    password: str | None = None
    client_id: str = "net-sentry-scanner"
    # Home Assistant's MQTT discovery prefix; device groups appear there as sensors.
    discovery_prefix: str = "homeassistant"


@dataclass
class NotificationsConfig:
    """Delivery settings for presence notifications (channels are chosen per device in the UI)."""

    ntfy_server: str = "https://ntfy.sh"
    # Topic used when ntfy is chosen for a device without its own topic (env NET_SENTRY_NTFY_TOPIC).
    ntfy_default_topic: str = ""
    # Access token for protected ntfy topics (env NET_SENTRY_NTFY_TOKEN). Empty = anonymous.
    ntfy_token: str = ""
    # Base URL of this web UI as reachable from your phone, e.g. "http://192.168.1.10:8100".
    # When set, tapping a phone notification opens the device's calendar.
    public_url: str = ""


@dataclass
class RouterHistoryConfig:
    """History from FRITZ!Boxes under ``routers``: line, Wi-Fi and traffic. 0 days = keep forever."""

    enabled: bool = True
    line_days: int = 90
    wifi_days: int = 30
    traffic_days: int = 400


@dataclass
class BluetoothMergeConfig:
    """Keep one record for a Bluetooth device that changes its random address, while scanning and hourly."""

    enabled: bool = True
    # A new address continues a device that stopped being seen at most this long before it appeared.
    handover_seconds: int = 300
    # ... at a signal at most this many dB away from the device's last one.
    signal_db: float = 10.0
    # Old addresses of merged devices are kept this long after they were last seen, then deleted.
    alias_days: int = 7


@dataclass
class PingHistoryConfig:
    """Ping time and packet loss of each device, for the charts on its page. 0 days = keep forever."""

    days: int = 180


@dataclass
class MetricsConfig:
    """Prometheus metrics settings."""

    enabled: bool = True


@dataclass
class TracingConfig:
    """OpenTelemetry tracing settings."""

    enabled: bool = False
    service_name: str = "net-sentry"
    exporter: str = "console"


@dataclass
class AppConfig:
    """Root application configuration."""

    scan: ScanConfig = field(default_factory=ScanConfig)
    ping_sweep: PingSweepConfig = field(default_factory=PingSweepConfig)
    snmp: SnmpConfig = field(default_factory=SnmpConfig)
    database: DatabaseConfig = field(default_factory=DatabaseConfig)
    alert: AlertConfig = field(default_factory=AlertConfig)
    whitelist: list[WhitelistEntry] = field(default_factory=list)
    mdns: MdnsConfig = field(default_factory=MdnsConfig)
    monitor_mode: MonitorModeConfig = field(default_factory=MonitorModeConfig)
    api: ApiConfig = field(default_factory=ApiConfig)
    mqtt: MqttConfig = field(default_factory=MqttConfig)
    notifications: NotificationsConfig = field(default_factory=NotificationsConfig)
    metrics: MetricsConfig = field(default_factory=MetricsConfig)
    port_scan: PortScanConfig = field(default_factory=PortScanConfig)
    home_assistant: HomeAssistantConfig = field(default_factory=HomeAssistantConfig)
    routers: list[RouterConfig] = field(default_factory=list)
    router_history: RouterHistoryConfig = field(default_factory=RouterHistoryConfig)
    ping_history: PingHistoryConfig = field(default_factory=PingHistoryConfig)
    bluetooth_merge: BluetoothMergeConfig = field(default_factory=BluetoothMergeConfig)
    identification: IdentificationConfig = field(default_factory=IdentificationConfig)
    json_logging: bool = False
    tracing: TracingConfig = field(default_factory=TracingConfig)
    presence_watches: list[PresenceWatchEntry] = field(default_factory=list)


def load_config(config_path: str | None = None) -> AppConfig:
    """Load configuration from YAML file with env var overrides.

    Set NET_SENTRY_JWT_SECRET to a private signing key before enabling authentication.
    Loading configuration does not generate or write a signing key.

    Args:
        config_path: Path to YAML config file. Defaults to config.yaml.

    Returns:
        Populated AppConfig instance.
    """
    path = config_path or os.environ.get("NET_SENTRY_CONFIG") or os.environ.get("BTWIFI_CONFIG", _DEFAULT_CONFIG_PATH)
    config = AppConfig()

    if Path(path).exists():
        try:
            import yaml
        except ImportError:
            logger.warning("PyYAML not installed. Using default configuration. Install with: pip install pyyaml")
            config = _apply_env_overrides(config)
            validate_config(config)
            return config

        try:
            with open(path, encoding="utf-8") as f:
                raw = yaml.safe_load(f) or {}
            config = _parse_raw_config(raw)
            logger.info("Configuration loaded from %s", path)
        except Exception as exc:
            # Falling back to defaults would drop auth, the whitelist and the alert rules without anyone noticing.
            # Parser exceptions can contain the entire source line, including credentials.
            logger.error("Failed to load config from %s (%s).", path, type(exc).__name__)
            if isinstance(exc, yaml.MarkedYAMLError) and exc.problem_mark:
                reason = f"invalid YAML at line {exc.problem_mark.line + 1}"
            elif isinstance(exc, ValueError) and str(exc).startswith("routers[") and "unknown keys:" in str(exc):
                reason = str(exc)
            else:
                reason = type(exc).__name__
            raise ValueError(f"Invalid configuration file {path}: {reason}") from None
    else:
        logger.debug("No config file at %s, using defaults.", path)

    config = _apply_env_overrides(config)

    validate_config(config)

    return config


def _parse_routers(raw_routers: list[Any]) -> list[RouterConfig]:
    """Router entries; unknown keys are rejected so typos do not silently disable a router."""
    if not isinstance(raw_routers, list):
        raise ValueError("routers must be a list")
    routers = []
    allowed = set(RouterConfig.__dataclass_fields__)
    for index, entry in enumerate(raw_routers):
        if not isinstance(entry, dict):
            raise ValueError(f"routers[{index}] must be a mapping")
        unknown = set(entry) - allowed
        if unknown:
            raise ValueError(f"routers[{index}] has unknown keys: {', '.join(sorted(unknown))}")
        routers.append(RouterConfig(**entry))
    return routers


def _parse_alert_rules(raw_rules: list[Any]) -> list[AlertRule]:
    """Parse raw alert rule dicts into AlertRule objects."""
    parsed: list[AlertRule] = []
    for r in raw_rules:
        if isinstance(r, dict) and r.get("rule_type"):
            parsed.append(  # noqa: PERF401  # the dict check and the field parsing read better as a loop
                AlertRule(
                    rule_type=r["rule_type"],
                    mac_address=r.get("mac_address"),
                    threshold_minutes=int(r.get("threshold_minutes", 30)),
                    start_hour=int(r.get("start_hour", 0)),
                    end_hour=int(r.get("end_hour", 6)),
                    device_type_filter=r.get("device_type_filter"),
                    label=r.get("label", ""),
                )
            )
    return parsed


def _parse_alert_section(al: dict[str, Any], default: AlertConfig) -> AlertConfig:
    """Parse the 'alert' section of the raw config dict."""
    return AlertConfig(
        enabled=al.get("enabled", default.enabled),
        log_new_devices=al.get("log_new_devices", default.log_new_devices),
        log_file=al.get("log_file", default.log_file),
        cooldown_seconds=al.get("cooldown_seconds", default.cooldown_seconds),
        rules=_parse_alert_rules(al.get("rules", [])),
        webhook_url=al.get("webhook_url", default.webhook_url),
        webhook_format=al.get("webhook_format", default.webhook_format),
        repeat_unseen=al.get("repeat_unseen", default.repeat_unseen),
        warn_returning_after_days=al.get("warn_returning_after_days", default.warn_returning_after_days),
    )


def _parse_whitelist_entries(raw_entries: list[Any]) -> list[WhitelistEntry]:
    """Parse raw whitelist entries into WhitelistEntry objects."""
    return [
        WhitelistEntry(
            mac_address=entry.get("mac_address", ""),
            name=entry.get("name", ""),
            category=entry.get("category", ""),
            trusted=entry.get("trusted", True),
        )
        for entry in raw_entries
        if isinstance(entry, dict) and entry.get("mac_address")
    ]


def _parse_raw_config(raw: dict[str, Any]) -> AppConfig:
    """Parse a raw dictionary into an AppConfig.

    Args:
        raw: Dictionary from YAML parsing.

    Returns:
        Populated AppConfig.
    """
    config = AppConfig()

    if "scan" in raw:
        s = raw["scan"]
        config.scan = ScanConfig(
            continuous=s.get("continuous", config.scan.continuous),
            connectivity_enabled=s.get("connectivity_enabled") is True,
            interval_seconds=s.get("interval_seconds", config.scan.interval_seconds),
            gap_seconds=s.get("gap_seconds", config.scan.gap_seconds),
            wifi_enabled=s.get("wifi_enabled", config.scan.wifi_enabled),
            bluetooth_enabled=s.get("bluetooth_enabled", config.scan.bluetooth_enabled),
            windows_nearby_enabled=s.get("windows_nearby_enabled", config.scan.windows_nearby_enabled),
            linux_nearby_enabled=s.get("linux_nearby_enabled") is True,
            linux_nearby_interface=str(s.get("linux_nearby_interface") or "").strip(),
            ble_enabled=s.get("ble_enabled", config.scan.ble_enabled),
            ble_inspection_allowed_by_default=s.get(
                "ble_inspection_allowed_by_default", config.scan.ble_inspection_allowed_by_default
            )
            is True,
            arp_enabled=s.get("arp_enabled", config.scan.arp_enabled),
            network_ping_enabled=s.get("network_ping_enabled", config.scan.network_ping_enabled),
            mdns_enabled=s.get("mdns_enabled", config.scan.mdns_enabled),
            ssdp_enabled=s.get("ssdp_enabled", config.scan.ssdp_enabled),
            netbios_enabled=s.get("netbios_enabled", config.scan.netbios_enabled),
            snmp_enabled=s.get("snmp_enabled", config.scan.snmp_enabled),
            monitor_mode_enabled=s.get("monitor_mode_enabled", config.scan.monitor_mode_enabled),
            ipv6_enabled=s.get("ipv6_enabled", config.scan.ipv6_enabled),
            dhcp_enabled=s.get("dhcp_enabled", config.scan.dhcp_enabled),
            dhcp_lease_file=s.get("dhcp_lease_file", config.scan.dhcp_lease_file),
        )

    if "ping_sweep" in raw:
        ps = raw["ping_sweep"]
        config.ping_sweep = PingSweepConfig(
            enabled=ps.get("enabled", config.ping_sweep.enabled),
            subnets=ps.get("subnets", config.ping_sweep.subnets),
            max_workers=ps.get("max_workers", config.ping_sweep.max_workers),
            max_targets=ps.get("max_targets", config.ping_sweep.max_targets),
            timeout_seconds=ps.get("timeout_seconds", config.ping_sweep.timeout_seconds),
            subnet_labels=ps.get("subnet_labels", config.ping_sweep.subnet_labels),
        )

    if "port_scan" in raw:
        po = raw["port_scan"]
        config.port_scan = PortScanConfig(
            enabled=po.get("enabled", config.port_scan.enabled),
            ports=po.get("ports", config.port_scan.ports),
            timeout_seconds=po.get("timeout_seconds", config.port_scan.timeout_seconds),
            max_workers=po.get("max_workers", config.port_scan.max_workers),
            host_workers=po.get("host_workers", config.port_scan.host_workers),
            full_scan_timeout_seconds=po.get("full_scan_timeout_seconds", config.port_scan.full_scan_timeout_seconds),
            full_scan_workers=po.get("full_scan_workers", config.port_scan.full_scan_workers),
            udp_ports=po.get("udp_ports", config.port_scan.udp_ports),
            udp_timeout_seconds=po.get("udp_timeout_seconds", config.port_scan.udp_timeout_seconds),
            udp_retries=po.get("udp_retries", config.port_scan.udp_retries),
            full_udp_timeout_seconds=po.get("full_udp_timeout_seconds", config.port_scan.full_udp_timeout_seconds),
            full_udp_workers=po.get("full_udp_workers", config.port_scan.full_udp_workers),
            probe_timeout_seconds=po.get("probe_timeout_seconds", config.port_scan.probe_timeout_seconds),
            probe_workers=po.get("probe_workers", config.port_scan.probe_workers),
        )

    if "home_assistant" in raw:
        ha = raw["home_assistant"]
        config.home_assistant = HomeAssistantConfig(
            enabled=ha.get("enabled", config.home_assistant.enabled),
            url=ha.get("url", config.home_assistant.url),
            token=ha.get("token", config.home_assistant.token),
            timeout_seconds=ha.get("timeout_seconds", config.home_assistant.timeout_seconds),
        )

    if "snmp" in raw:
        sn = raw["snmp"]
        timeout_seconds = sn.get("timeout_seconds", sn.get("timeout", config.snmp.timeout_seconds))
        config.snmp = SnmpConfig(
            enabled=sn.get("enabled", config.snmp.enabled),
            community=sn.get("community", config.snmp.community),
            version=sn.get("version", config.snmp.version),
            port=sn.get("port", config.snmp.port),
            timeout_seconds=timeout_seconds,
            retries=sn.get("retries", config.snmp.retries),
            max_hosts=sn.get("max_hosts", config.snmp.max_hosts),
            subnet=sn.get("subnet", config.snmp.subnet),
            target_hosts=sn.get("target_hosts", config.snmp.target_hosts),
        )

    if "database" in raw:
        db = raw["database"]
        config.database = DatabaseConfig(
            url=db.get("url", config.database.url),
            retention_days=db.get("retention_days", config.database.retention_days),
        )

    if "alert" in raw:
        al = raw["alert"]
        config.alert = _parse_alert_section(al, config.alert)

    if "whitelist" in raw:
        config.whitelist = _parse_whitelist_entries(raw["whitelist"])

    if "routers" in raw:
        config.routers = _parse_routers(raw["routers"] or [])

    if "identification" in raw:
        idf = raw["identification"] or {}
        default_id = config.identification
        config.identification = IdentificationConfig(
            **{name: idf.get(name, getattr(default_id, name)) for name in IdentificationConfig.__dataclass_fields__}
        )

    if "router_history" in raw:
        history = raw["router_history"] or {}
        default_history = config.router_history
        config.router_history = RouterHistoryConfig(
            **{
                name: history.get(name, getattr(default_history, name))
                for name in RouterHistoryConfig.__dataclass_fields__
            }
        )

    if "bluetooth_merge" in raw:
        merge = raw["bluetooth_merge"] or {}
        default_merge = config.bluetooth_merge
        config.bluetooth_merge = BluetoothMergeConfig(
            **{
                name: merge.get(name, getattr(default_merge, name))
                for name in BluetoothMergeConfig.__dataclass_fields__
            }
        )

    if "ping_history" in raw:
        pings = raw["ping_history"] or {}
        config.ping_history = PingHistoryConfig(days=pings.get("days", config.ping_history.days))

    if "mdns" in raw:
        md = raw["mdns"]
        config.mdns = MdnsConfig(
            service_types=md.get("service_types", config.mdns.service_types),
        )

    if "api" in raw:
        ap = raw["api"]
        config.api = ApiConfig(
            enabled=ap.get("enabled", config.api.enabled),
            host=ap.get("host", config.api.host),
            port=ap.get("port", config.api.port),
            auth_enabled=ap.get("auth_enabled", config.api.auth_enabled),
            jwt_secret=ap.get("jwt_secret", config.api.jwt_secret),
            jwt_algorithm=ap.get("jwt_algorithm", config.api.jwt_algorithm),
            jwt_expire_minutes=ap.get("jwt_expire_minutes", config.api.jwt_expire_minutes),
            cookie_secure=ap.get("cookie_secure", config.api.cookie_secure),
            proxy_headers=ap.get("proxy_headers", config.api.proxy_headers),
            forwarded_allow_ips=ap.get("forwarded_allow_ips", config.api.forwarded_allow_ips),
            photo_directory=ap.get("photo_directory", config.api.photo_directory),
            allowed_hosts=ap.get("allowed_hosts", config.api.allowed_hosts),
            api_users=ap.get("api_users", config.api.api_users),
            cors_origins=ap.get("cors_origins", config.api.cors_origins),
        )

    if "mqtt" in raw:
        mq = raw["mqtt"]
        config.mqtt = MqttConfig(
            enabled=mq.get("enabled", config.mqtt.enabled),
            broker_host=mq.get("broker_host", config.mqtt.broker_host),
            broker_port=mq.get("broker_port", config.mqtt.broker_port),
            topic_prefix=mq.get("topic_prefix", config.mqtt.topic_prefix),
            username=mq.get("username", config.mqtt.username),
            password=mq.get("password", config.mqtt.password),
            client_id=mq.get("client_id", config.mqtt.client_id),
            discovery_prefix=mq.get("discovery_prefix", config.mqtt.discovery_prefix),
        )

    if "notifications" in raw:
        nt = raw["notifications"] or {}
        config.notifications = NotificationsConfig(
            ntfy_server=nt.get("ntfy_server", config.notifications.ntfy_server),
            ntfy_default_topic=str(nt.get("ntfy_default_topic", config.notifications.ntfy_default_topic) or ""),
            ntfy_token=nt.get("ntfy_token", config.notifications.ntfy_token),
            public_url=nt.get("public_url", config.notifications.public_url),
        )

    _apply_output_settings(raw, config)

    return config


def _apply_output_settings(raw: dict[str, Any], config: AppConfig) -> None:
    """Apply metrics, logging, tracing, and monitor-mode settings from raw config dict."""
    if "metrics" in raw:
        me = raw["metrics"]
        config.metrics = MetricsConfig(
            enabled=me.get("enabled", config.metrics.enabled),
        )

    if "json_logging" in raw:
        config.json_logging = bool(raw["json_logging"])

    if "tracing" in raw:
        tr = raw["tracing"]
        config.tracing = TracingConfig(
            enabled=tr.get("enabled", config.tracing.enabled),
            service_name=tr.get("service_name", config.tracing.service_name),
            exporter=tr.get("exporter", config.tracing.exporter),
        )

    if "monitor_mode" in raw:
        mm = raw["monitor_mode"]
        config.monitor_mode = MonitorModeConfig(
            interface=mm.get("interface", config.monitor_mode.interface),
            channel_hop=mm.get("channel_hop", config.monitor_mode.channel_hop),
            hop_interval_seconds=mm.get("hop_interval_seconds", config.monitor_mode.hop_interval_seconds),
            capture_duration_seconds=mm.get("capture_duration_seconds", config.monitor_mode.capture_duration_seconds),
        )

    if "presence_watches" in raw:
        config.presence_watches = [
            PresenceWatchEntry(
                hostname=entry.get("hostname", ""),
                name=entry.get("name", ""),
                stable_minutes=entry.get("stable_minutes", 180),
                notify_on_appear=entry.get("notify_on_appear", True),
                notify_on_disappear=entry.get("notify_on_disappear", True),
            )
            for entry in raw["presence_watches"]
            if isinstance(entry, dict) and entry.get("hostname")
        ]


def _env(primary: str, fallback: str) -> str | None:
    """Return the first non-empty value from two environment variable names."""
    return os.environ.get(primary) or os.environ.get(fallback) or None


def _env_int(primary: str, fallback: str) -> int | None:
    """Return an environment variable as int, warning on invalid values."""
    raw = _env(primary, fallback)
    if raw is None:
        return None
    try:
        return int(raw)
    except ValueError:
        logger.warning("Invalid %s environment variable value: %s", primary, raw)
        return None


def _secret_value(
    value_name: str,
    file_name: str,
    *,
    legacy_name: str | None = None,
) -> str | None:
    """Load a secret from one direct environment variable or a referenced file."""
    direct = os.environ.get(value_name)
    if direct is None and legacy_name:
        direct = os.environ.get(legacy_name)
    file_path = os.environ.get(file_name)
    if direct is not None and file_path:
        raise ValueError(f"Set only one of {value_name} or {file_name}")
    if not file_path:
        return direct
    try:
        value = Path(file_path).read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ValueError(f"Could not read {file_name}: {exc}") from exc
    if not value:
        raise ValueError(f"{file_name} points to an empty file")
    return value


def _env_bool(name: str, legacy_name: str | None = None) -> bool | None:
    """Return an environment variable as a boolean."""
    value = os.environ.get(name)
    if value is None and legacy_name:
        value = os.environ.get(legacy_name)
    if value is None:
        return None
    text = value.strip().lower()
    if text in ("1", "true", "yes", "on"):
        return True
    if text in ("0", "false", "no", "off", ""):
        return False
    raise ValueError(f"{name} must be true or false, not {value!r}")


def _apply_env_overrides(config: AppConfig) -> AppConfig:  # noqa: PLR0912  # legacy: split when next touched
    """Apply environment variable overrides to configuration.

    Environment variables follow the pattern NET_SENTRY_<SECTION>_<KEY>.
    The legacy BTWIFI_* names are also accepted for backwards-compatibility.

    Args:
        config: Configuration to override.

    Returns:
        Configuration with env var overrides applied.
    """
    if ntfy_server := os.environ.get("NET_SENTRY_NTFY_SERVER"):
        config.notifications.ntfy_server = ntfy_server
    if ntfy_topic := os.environ.get("NET_SENTRY_NTFY_TOPIC"):
        config.notifications.ntfy_default_topic = ntfy_topic
    if ntfy_token := os.environ.get("NET_SENTRY_NTFY_TOKEN"):
        config.notifications.ntfy_token = ntfy_token
    if public_url := os.environ.get("NET_SENTRY_PUBLIC_URL"):
        config.notifications.public_url = public_url
    if db_url := os.environ.get("DATABASE_URL"):
        config.database.url = db_url
    if inventory := os.environ.get("NET_SENTRY_INVENTORY"):
        if not inventory.isascii() or not inventory.replace("-", "").replace("_", "").isalnum() or len(inventory) > 40:
            raise ValueError("Use a short inventory name with letters, digits, hyphens or underscores.")
        if not config.database.url.startswith("sqlite:///") or "?" in config.database.url:
            raise ValueError("Named inventories require a SQLite file. For PostgreSQL use a separate DATABASE_URL.")
        config.database.url += f".{inventory}.db"

    if jwt_secret := _secret_value(
        "NET_SENTRY_JWT_SECRET",
        "NET_SENTRY_JWT_SECRET_FILE",
        legacy_name="BTWIFI_JWT_SECRET",
    ):
        config.api.jwt_secret = jwt_secret

    if cors := _env("NET_SENTRY_CORS_ORIGINS", "BTWIFI_CORS_ORIGINS"):
        config.api.cors_origins = [o.strip() for o in cors.split(",") if o.strip()]

    if allowed_hosts := os.environ.get("NET_SENTRY_ALLOWED_HOSTS"):
        config.api.allowed_hosts = [host.strip() for host in allowed_hosts.split(",") if host.strip()]

    if (auth_enabled := _env_bool("NET_SENTRY_AUTH_ENABLED", "BTWIFI_AUTH_ENABLED")) is not None:
        config.api.auth_enabled = auth_enabled

    if api_host := os.environ.get("NET_SENTRY_API_HOST"):
        config.api.host = api_host

    if api_port := os.environ.get("NET_SENTRY_API_PORT"):
        try:
            config.api.port = int(api_port)
        except ValueError:
            logger.warning("Invalid NET_SENTRY_API_PORT: %s", api_port)

    if photo_directory := os.environ.get("NET_SENTRY_PHOTO_DIRECTORY"):
        config.api.photo_directory = photo_directory

    if api_users_json := _secret_value(
        "NET_SENTRY_API_USERS_JSON",
        "NET_SENTRY_API_USERS_JSON_FILE",
    ):
        try:
            parsed_users = json.loads(api_users_json)
            if not isinstance(parsed_users, dict) or not all(
                isinstance(username, str) and isinstance(password_hash, str)
                for username, password_hash in parsed_users.items()
            ):
                raise ValueError("expected a JSON object of username-to-hash entries")
            config.api.api_users = parsed_users
        except (json.JSONDecodeError, ValueError) as exc:
            raise ValueError(f"Invalid NET_SENTRY_API_USERS_JSON: {exc}") from exc

    if (interval := _env_int("NET_SENTRY_SCAN_INTERVAL", "BTWIFI_SCAN_INTERVAL")) is not None:
        config.scan.interval_seconds = interval

    if (continuous := _env_bool("NET_SENTRY_CONTINUOUS", "BTWIFI_CONTINUOUS")) is not None:
        config.scan.continuous = continuous

    if (cookie_secure := _env_bool("NET_SENTRY_COOKIE_SECURE")) is not None:
        config.api.cookie_secure = cookie_secure

    if (proxy_headers := _env_bool("NET_SENTRY_PROXY_HEADERS")) is not None:
        config.api.proxy_headers = proxy_headers

    if forwarded_allow_ips := os.environ.get("NET_SENTRY_FORWARDED_ALLOW_IPS"):
        config.api.forwarded_allow_ips = forwarded_allow_ips

    if (bluetooth_enabled := _env_bool("NET_SENTRY_SCAN_BLUETOOTH", "BTWIFI_BLUETOOTH_ENABLED")) is not None:
        config.scan.bluetooth_enabled = bluetooth_enabled

    if (ble_enabled := _env_bool("NET_SENTRY_SCAN_BLE", "BTWIFI_BLE_ENABLED")) is not None:
        config.scan.ble_enabled = ble_enabled

    if (gap := _env_int("NET_SENTRY_GAP_SECONDS", "BTWIFI_GAP_SECONDS")) is not None:
        config.scan.gap_seconds = gap

    return config


def validate_config(config: AppConfig) -> None:  # noqa: PLR0912, PLR0915  # legacy: split when next touched
    """Reject unsafe or unbounded runtime configuration."""
    if not 1 <= config.api.port <= 65535:
        raise ValueError("api.port must be between 1 and 65535")
    if config.api.jwt_algorithm not in {"HS256", "HS384", "HS512"}:
        raise ValueError("api.jwt_algorithm must be one of HS256, HS384, or HS512")
    if not 1 <= config.api.jwt_expire_minutes <= 24 * 60:
        raise ValueError("api.jwt_expire_minutes must be between 1 and 1440")

    if config.api.auth_enabled:
        if not config.api.api_users:
            raise ValueError("api.auth_enabled=true requires at least one bcrypt-hashed api_users entry")
        if config.api.jwt_secret == _PLACEHOLDER_JWT_SECRET or len(config.api.jwt_secret.encode("utf-8")) < 32:
            raise ValueError("api.jwt_secret must contain at least 32 bytes when authentication is enabled")
        invalid_users = []
        for username, password_hash in config.api.api_users.items():
            match = re.fullmatch(r"\$2[aby]\$(\d{2})\$[./A-Za-z0-9]{53}", password_hash)
            if not username or len(username) > 128 or match is None or int(match.group(1)) < 10:
                invalid_users.append(username)
        if invalid_users:
            raise ValueError(
                "api.api_users contains invalid or weak bcrypt hashes for: "
                f"{', '.join(invalid_users)} (cost factor 10+ required)"
            )
        if "*" in config.api.cors_origins:
            raise ValueError("Wildcard CORS origins are not allowed when authentication is enabled")
        if "*" in config.api.allowed_hosts:
            raise ValueError("Wildcard allowed_hosts are not allowed when authentication is enabled")

    if not config.api.allowed_hosts:
        raise ValueError("api.allowed_hosts must contain at least one hostname")
    if config.api.proxy_headers:
        forwarded_peers = [peer.strip() for peer in config.api.forwarded_allow_ips.split(",") if peer.strip()]
        if not forwarded_peers:
            raise ValueError("api.forwarded_allow_ips is required when proxy headers are enabled")
        if "*" in forwarded_peers:
            if forwarded_peers != ["*"]:
                raise ValueError("Wildcard forwarded proxy trust cannot be combined with explicit peers")
            if not config.api.auth_enabled or not config.api.cookie_secure:
                raise ValueError("Trusting forwarded headers from all peers requires authentication and secure cookies")
        else:
            for peer in forwarded_peers:
                try:
                    if "/" in peer:
                        ipaddress.ip_network(peer)
                    else:
                        ipaddress.ip_address(peer)
                except ValueError as exc:
                    raise ValueError(
                        f"Invalid forwarded proxy peer {peer!r}; use an IP address or CIDR network"
                    ) from exc

    for index, router in enumerate(config.routers):
        if router.type not in ROUTER_TYPES:
            raise ValueError(f"routers[{index}].type must be one of {', '.join(ROUTER_TYPES)}")
        parsed = urlparse(router.url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"routers[{index}].url must be an http:// or https:// URL")
        if not 1 <= router.timeout_seconds <= 120:
            raise ValueError(f"routers[{index}].timeout_seconds must be between 1 and 120")
    ident = config.identification
    if not 0.1 <= ident.timeout_seconds <= 10:
        raise ValueError("identification.timeout_seconds must be between 0.1 and 10")
    if not 1 <= ident.max_workers <= 256:
        raise ValueError("identification.max_workers must be between 1 and 256")
    if not 0 <= ident.reprobe_minutes <= 7 * 24 * 60:
        raise ValueError("identification.reprobe_minutes must be between 0 and 10080")
    for server in ident.dns_servers:
        try:
            ipaddress.ip_address(server)
        except ValueError as exc:
            raise ValueError(f"identification.dns_servers: {server!r} is not an IP address") from exc

    if config.ping_sweep.max_workers < 1 or config.ping_sweep.max_workers > 256:
        raise ValueError("ping_sweep.max_workers must be between 1 and 256")
    if config.ping_sweep.max_targets < 1 or config.ping_sweep.max_targets > 65536:
        raise ValueError("ping_sweep.max_targets must be between 1 and 65536")
    if config.snmp.max_hosts < 1 or config.snmp.max_hosts > 65536:
        raise ValueError("snmp.max_hosts must be between 1 and 65536")
    if config.port_scan.max_workers < 1 or config.port_scan.max_workers > 1024:
        raise ValueError("port_scan.max_workers must be between 1 and 1024")
    if config.port_scan.host_workers < 1 or config.port_scan.host_workers > 128:
        raise ValueError("port_scan.host_workers must be between 1 and 128")
    if not 1 <= config.port_scan.full_scan_workers <= 1024:
        raise ValueError("port_scan.full_scan_workers must be between 1 and 1024")
    if not 0 < config.port_scan.udp_timeout_seconds <= 10 or not 0 < config.port_scan.full_udp_timeout_seconds <= 10:
        raise ValueError("port_scan.udp_timeout_seconds and full_udp_timeout_seconds must be above 0 and at most 10")
    if not 0 < config.port_scan.probe_timeout_seconds <= 10:
        raise ValueError("port_scan.probe_timeout_seconds must be above 0 and at most 10")
    if not 1 <= config.port_scan.probe_workers <= 64:
        raise ValueError("port_scan.probe_workers must be between 1 and 64")
    if not 0 <= config.port_scan.udp_retries <= 5:
        raise ValueError("port_scan.udp_retries must be between 0 and 5")
    if not 1 <= config.port_scan.full_udp_workers <= 1024:
        raise ValueError("port_scan.full_udp_workers must be between 1 and 1024")
    if any(type(port) is not int or not 1 <= port <= 65535 for port in config.port_scan.udp_ports):
        raise ValueError("port_scan.udp_ports must be port numbers between 1 and 65535")
    if not 0 < config.port_scan.full_scan_timeout_seconds <= 10:
        raise ValueError("port_scan.full_scan_timeout_seconds must be above 0 and at most 10")
    if any(not isinstance(port, int) or port < 1 or port > 65535 for port in config.port_scan.ports):
        raise ValueError("port_scan.ports must contain integers between 1 and 65535")
    if config.database.retention_days < 0:
        raise ValueError("database.retention_days cannot be negative")
    for name in ("line_days", "wifi_days", "traffic_days"):
        days = getattr(config.router_history, name)
        if type(days) is not int or days < 0:
            raise ValueError(f"router_history.{name} must be a whole number of days, 0 or more")
    merge = config.bluetooth_merge
    if type(merge.enabled) is not bool:
        raise ValueError("bluetooth_merge.enabled must be true or false")
    if type(merge.handover_seconds) is not int or not 30 <= merge.handover_seconds <= 3600:
        raise ValueError("bluetooth_merge.handover_seconds must be a whole number from 30 to 3600")
    if not isinstance(merge.signal_db, int | float) or not 1 <= merge.signal_db <= 40:
        raise ValueError("bluetooth_merge.signal_db must be from 1 to 40")
    if type(merge.alias_days) is not int or merge.alias_days < 1:
        raise ValueError("bluetooth_merge.alias_days must be a whole number of days, 1 or more")
    if type(config.ping_history.days) is not int or config.ping_history.days < 0:
        raise ValueError("ping_history.days must be a whole number of days, 0 or more")

    for field_name, configured_url in (
        ("alert.webhook_url", config.alert.webhook_url),
        ("home_assistant.url", config.home_assistant.url),
    ):
        if not configured_url:
            continue
        parsed = urlparse(configured_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError(f"{field_name} must be an absolute HTTP(S) URL")
