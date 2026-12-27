"""Collector decisions and immutable target identities, independent of I/O and transactions."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from src.models import Device, VisibilityWindow
from src.network_discovery import NetworkDevice
from src.port_scanner import OpenPort
from src.presence_calendar import as_utc

_FULL_TCP_PORTS = list(range(1, 65536))


@dataclass
class _PortScanSummary:
    """Counters for one scan cycle's TCP port scanning."""

    scanned_hosts: int = 0
    cached_hosts: int = 0
    skipped_hosts: int = 0
    total_open_ports: int = 0


@dataclass(frozen=True)
class _PortScanTarget:
    """A host queued for TCP port scanning."""

    mac_address: str
    ip_address: str
    # An automatic rescan: keep stored ports that it does not probe, and all of them if nothing answers.
    keep_unprobed: bool = False


@dataclass
class _PortScanResult:
    """TCP port scan result for one host."""

    mac_address: str
    ip_address: str
    open_ports: list[OpenPort]
    elapsed_seconds: float


@dataclass
class _ScanPlan:
    """Follow-up work derived from the committed observations."""

    tracked: list[tuple[Device, VisibilityWindow, datetime | None]]
    targets: list[_PortScanTarget]
    summary: _PortScanSummary


def _classify_port_scan_target(
    arp_dev: NetworkDevice,
    device: Device,
    rescan_ports: bool,
    port_targets: list["_PortScanTarget"],
    port_summary: "_PortScanSummary",
    refresh_after: timedelta | None = None,
) -> None:
    """Classify a network device as a port-scan target, cached, or skipped."""
    if not arp_dev.ip_address:
        port_summary.skipped_hosts += 1
    elif not rescan_ports and device.open_ports:
        if refresh_after is not None and _port_scan_due(device, refresh_after):
            port_targets.append(_PortScanTarget(device.mac_address, arp_dev.ip_address, keep_unprobed=True))
        else:
            port_summary.cached_hosts += 1
    else:
        port_targets.append(_PortScanTarget(mac_address=device.mac_address, ip_address=arp_dev.ip_address))


def _port_scan_due(device: Device, refresh_after: timedelta) -> bool:
    """Whether the last scan of either kind is long enough ago."""
    stamps = [as_utc(at) for at in (device.quick_port_scan_at, device.full_port_scan_at) if at is not None]
    return not stamps or datetime.now(UTC) - max(stamps) >= refresh_after
