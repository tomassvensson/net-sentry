"""Tests that scanner results and settings reach the rest of the application."""

from datetime import UTC, datetime
from unittest.mock import MagicMock, patch

from src.config import AppConfig
from src.main import _execute_all_scanners, _run_single_scan, _ScanData
from src.network_discovery import NetworkDevice
from src.network_latency import PingResult
from src.presence_monitor import PresenceMonitor


def _only_enabled(config: AppConfig, *names: str) -> AppConfig:
    for name in (
        "wifi_enabled",
        "bluetooth_enabled",
        "ble_enabled",
        "arp_enabled",
        "network_ping_enabled",
        "mdns_enabled",
        "ssdp_enabled",
        "netbios_enabled",
        "ipv6_enabled",
    ):
        setattr(config.scan, name, name in names)
    return config


def test_ping_measurement_is_scheduled_only_when_enabled() -> None:
    device = NetworkDevice(ip_address="192.168.1.50", mac_address="AA:BB:CC:00:00:01")
    config = _only_enabled(AppConfig(), "arp_enabled", "network_ping_enabled")
    with (
        patch("src.main.scan_arp_table", return_value=[device]),
        patch("src.network_latency.ping_latency", return_value=PingResult(2.3)) as ping,
    ):
        data = _execute_all_scanners(config)
        assert data.arp_devices[0].ping_rtt_ms == 2.3
        ping.assert_called_once_with(device.ip_address)
        config.scan.network_ping_enabled = False
        ping.reset_mock()
        _execute_all_scanners(config)
        ping.assert_not_called()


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


class TestPresenceTimezone:
    def test_recent_device_is_present_when_compared_with_the_time_main_passes(self, in_memory_engine) -> None:
        """Windows are stored in UTC, so the check must use UTC too, whatever the local timezone."""
        passed: list[datetime] = []
        monitor = MagicMock(spec=PresenceMonitor)
        monitor.check.side_effect = lambda _session, _gap, now: passed.append(now)
        config = _only_enabled(AppConfig())
        config.metrics.enabled = False
        with patch("src.main._execute_all_scanners", return_value=_ScanData()):
            _run_single_scan(in_memory_engine, config, MagicMock(), MagicMock(), monitor)

        assert passed[0].utcoffset() is not None
        assert abs((passed[0] - datetime.now(UTC)).total_seconds()) < 60


class TestShutdown:
    def test_mdns_stops_before_the_next_service_type(self) -> None:
        from src.mdns_scanner import _query_all_service_types

        with patch("src.mdns_scanner._query_service_type", return_value=[]) as query:
            answers = iter([False, True])
            _query_all_service_types(MagicMock(), ["_a._tcp.local.", "_b._tcp.local."], 1.0, lambda: next(answers))
        assert query.call_count == 1

    def test_first_signal_asks_to_finish_and_second_exits(self, monkeypatch) -> None:
        import src.main as main_module

        monkeypatch.setattr(main_module, "_shutdown_requested", False)
        with patch("src.main.os._exit") as force_exit:
            main_module._handle_shutdown(15, None)
            assert main_module._is_shutdown_requested() is True
            force_exit.assert_not_called()
            main_module._handle_shutdown(15, None)
        force_exit.assert_called_once_with(143)
