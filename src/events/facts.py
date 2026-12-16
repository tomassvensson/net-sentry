"""What the detectors get to know about one scan cycle."""

from dataclasses import dataclass, field
from datetime import datetime
from functools import cached_property
from typing import Any

from src.config import AppConfig
from src.network_discovery import NetworkDevice, discover_default_gateways


@dataclass(frozen=True)
class PortScanObservation:
    """The outcome of one TCP scan of one device."""

    mac: str
    ip: str
    open_ports: dict[int, str]
    probed: frozenset[int]
    before: str | None  # the device's stored ports before this scan
    reliable: bool = True  # False: nothing answered, so closed ports cannot be inferred


@dataclass
class CycleFacts:
    """One cycle's evidence, after it was stored."""

    started: datetime
    finished: datetime
    config: AppConfig
    arp: list[NetworkDevice] = field(default_factory=list)
    pings: list[NetworkDevice] = field(default_factory=list)
    mdns: list[Any] = field(default_factory=list)
    ssdp: list[Any] = field(default_factory=list)
    ipv6: list[Any] = field(default_factory=list)
    wifi: list[Any] = field(default_factory=list)
    monitor: list[Any] = field(default_factory=list)
    plugins: list[Any] = field(default_factory=list)
    nearby: Any = None
    port_scans: list[PortScanObservation] = field(default_factory=list)
    scanner_results: dict[str, int] = field(default_factory=dict)
    scanner_failures: dict[str, str] = field(default_factory=dict)

    @cached_property
    def gateways(self) -> list[str]:
        """The default gateways now (read once per cycle, only if an alert needs them)."""
        return discover_default_gateways()
