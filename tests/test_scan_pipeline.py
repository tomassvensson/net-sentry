"""Tests that scanner results and settings reach the rest of the application."""

from datetime import UTC, datetime
from unittest.mock import MagicMock, patch

import pytest

from src.config import AppConfig
from src.main import _execute_all_scanners, _run_single_scan, _ScanData
from src.network_discovery import NetworkDevice
from src.presence_monitor import PresenceMonitor


def _only_enabled(config: AppConfig, *names: str) -> AppConfig:
    for name in (
        "wifi_enabled",
        "bluetooth_enabled",
        "ble_enabled",
        "arp_enabled",
        "mdns_enabled",
        "ssdp_enabled",
        "netbios_enabled",
        "ipv6_enabled",
    ):
        setattr(config.scan, name, name in names)
    return config


class TestDhcpResults:
    @staticmethod
    def _device(ip_address: str, hostname: str | None = None) -> NetworkDevice:
        return NetworkDevice(ip_address=ip_address, mac_address="AA:BB:CC:00:00:01", hostname=hostname)

    def test_lease_devices_reach_the_results(self) -> None:
        config = _only_enabled(AppConfig())
        config.scan.dhcp_enabled = True
        lease = self._device("192.168.1.9", "printer")
        with patch("src.dhcp_scanner.parse_dhcp_leases", return_value=[lease]):
            data = _execute_all_scanners(config)
        assert data.arp_devices == [lease]

    def test_live_arp_address_beats_lease_and_lease_adds_hostname(self) -> None:
        config = _only_enabled(AppConfig(), "arp_enabled")
        config.scan.dhcp_enabled = True
        with (
            patch("src.dhcp_scanner.parse_dhcp_leases", return_value=[self._device("192.168.1.9", "printer")]),
            patch("src.main.scan_arp_table", return_value=[self._device("192.168.1.50")]),
        ):
            data = _execute_all_scanners(config)
        assert [(d.ip_address, d.hostname) for d in data.arp_devices] == [("192.168.1.50", "printer")]
