"""Tests for monitor mode WiFi scanner."""

from unittest.mock import MagicMock, patch

import pytest

from src.monitor_scanner import MonitorModeDevice, is_scapy_available, scan_monitor_mode


class TestMonitorModeDeviceDataclass:
    """Tests for MonitorModeDevice dataclass."""

    @pytest.mark.timeout(30)
    def test_defaults(self) -> None:
        d = MonitorModeDevice(mac_address="AA:BB:CC:DD:EE:FF")
        assert d.signal_dbm is None
        assert d.frame_type == ""
        assert d.ssid is None
        assert d.vendor is None
        assert d.channel is None
        assert d.scan_time is not None

    @pytest.mark.timeout(30)
    def test_repr(self) -> None:
        d = MonitorModeDevice(
            mac_address="AA:BB:CC:DD:EE:FF",
            signal_dbm=-65.0,
            frame_type="beacon",
        )
        r = repr(d)
        assert "AA:BB:CC:DD:EE:FF" in r
        assert "-65.0" in r
        assert "beacon" in r


class TestIsScapyAvailable:
    """Tests for is_scapy_available."""

    @patch.dict("sys.modules", {"scapy": MagicMock(), "scapy.all": MagicMock()})
    @pytest.mark.timeout(30)
    def test_scapy_installed(self) -> None:
        assert is_scapy_available() is True

    @patch.dict("sys.modules", {"scapy": None, "scapy.all": None})
    @pytest.mark.timeout(30)
    def test_scapy_not_installed(self) -> None:
        # Importing scapy.all when set to None in sys.modules raises ImportError
        assert is_scapy_available() is False


@pytest.fixture
def _usable_interface():
    with patch("src.monitor_scanner._interface_problem", return_value=None):
        yield


@pytest.mark.usefixtures("_usable_interface")
class TestScanMonitorMode:
    """Tests for scan_monitor_mode function."""

    @patch("src.monitor_scanner.is_scapy_available", return_value=False)
    @pytest.mark.timeout(30)
    def test_returns_empty_when_scapy_missing(self, _mock) -> None:
        result = scan_monitor_mode()
        assert result == []

    @patch("src.monitor_scanner._capture_frames")
    @patch("src.monitor_scanner.is_scapy_available", return_value=True)
    @pytest.mark.timeout(30)
    def test_delegates_to_capture(self, _mock_avail, mock_capture) -> None:
        mock_capture.return_value = [MonitorModeDevice(mac_address="AA:BB:CC:DD:EE:FF", frame_type="beacon")]
        result = scan_monitor_mode(interface="wlan0mon", duration_seconds=10)
        assert len(result) == 1
        assert result[0].mac_address == "AA:BB:CC:DD:EE:FF"
        mock_capture.assert_called_once_with("wlan0mon", 10, True, 0.5, None)

    @patch("src.monitor_scanner._capture_frames", side_effect=PermissionError("denied"))
    @patch("src.monitor_scanner.is_scapy_available", return_value=True)
    @pytest.mark.timeout(30)
    def test_handles_permission_error(self, _mock_avail, _mock_capture) -> None:
        result = scan_monitor_mode()
        assert result == []

    @patch("src.monitor_scanner._capture_frames", side_effect=OSError("interface error"))
    @patch("src.monitor_scanner.is_scapy_available", return_value=True)
    @pytest.mark.timeout(30)
    def test_handles_generic_error(self, _mock_avail, _mock_capture) -> None:
        result = scan_monitor_mode()
        assert result == []


class TestCaptureFrames:
    """Tests for _capture_frames with mocked scapy."""

    @patch("src.monitor_scanner.is_scapy_available", return_value=True)
    @pytest.mark.timeout(30)
    def test_capture_with_mocked_sniff(self, _mock_avail) -> None:
        """Test frame processing logic with mocked scapy."""
        mock_sniff = MagicMock()
        mock_dot11 = MagicMock()
        mock_dot11_beacon = MagicMock()
        mock_dot11_probe = MagicMock()
        mock_dot11_elt = MagicMock()
        mock_radiotap = MagicMock()

        with patch.dict(
            "sys.modules",
            {
                "scapy": MagicMock(),
                "scapy.all": MagicMock(
                    sniff=mock_sniff,
                    Dot11=mock_dot11,
                    Dot11Beacon=mock_dot11_beacon,
                    Dot11ProbeReq=mock_dot11_probe,
                    Dot11Elt=mock_dot11_elt,
                    RadioTap=mock_radiotap,
                ),
            },
        ):
            # Mock sniff to call the prn callback with a fake packet
            def call_prn(iface, prn, timeout, store, stop_filter=None, monitor=None):
                pkt = MagicMock()
                pkt.haslayer.return_value = True

                dot11_layer = MagicMock()
                dot11_layer.addr2 = "aa:bb:cc:dd:ee:ff"
                pkt.getlayer.return_value = dot11_layer

                prn(pkt)

            mock_sniff.side_effect = call_prn

            from src.monitor_scanner import _capture_frames

            result = _capture_frames("wlan0mon", 5, False)
            # Since scapy types are mocked, actual behavior depends on import
            # Just verify no exception was raised
            assert isinstance(result, list)


class TestRealFrames:
    """Parse frames built by scapy, since mocks hid bugs in this code."""

    AP = "02:aa:bb:cc:dd:01"
    PHONE = "04:aa:bb:cc:dd:02"

    @staticmethod
    def _process(*frames):
        pytest.importorskip("scapy")
        from datetime import UTC, datetime

        from scapy.all import RadioTap

        from src.monitor_scanner import _process_dot11_packet

        devices: dict[str, MonitorModeDevice] = {}
        for frame in frames:
            _process_dot11_packet(RadioTap(bytes(frame)), devices, datetime.now(UTC))
        return devices

    @staticmethod
    def _beacon(mac, ssid=b"Home", **radiotap):
        from scapy.all import Dot11, Dot11Beacon, Dot11Elt, RadioTap

        return (
            RadioTap(**radiotap)
            / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=mac, addr3=mac)
            / Dot11Beacon()
            / Dot11Elt(ID=0, info=ssid)
        )

    @staticmethod
    def _probe(mac, ssid):
        from scapy.all import Dot11, Dot11Elt, Dot11ProbeReq, RadioTap

        return (
            RadioTap()
            / Dot11(type=0, subtype=4, addr1="ff:ff:ff:ff:ff:ff", addr2=mac, addr3="ff:ff:ff:ff:ff:ff")
            / Dot11ProbeReq()
            / Dot11Elt(ID=0, info=ssid)
        )

    def test_probes_are_counted_separately_from_beacons(self):
        pytest.importorskip("scapy")
        from scapy.all import Dot11, Dot11Elt, Dot11ProbeResp, RadioTap

        response = (
            RadioTap()
            / Dot11(type=0, subtype=5, addr2=self.AP, addr3=self.AP)
            / Dot11ProbeResp()
            / Dot11Elt(ID=0, info=b"Demo")
        )
        frames = self._process(
            self._probe(self.AP, b""), self._probe(self.AP, b"Demo"), response, self._beacon(self.AP)
        )
        meta = frames[self.AP.upper()].metadata
        assert meta["probe_request"]["count"] == 2
        assert meta["probe_request"]["networks"] == ["Any network", "Demo"]
        assert meta["probe_response"]["count"] == 1
        assert meta["probe_response"]["networks"] == ["Demo"]

    def test_beacon_is_an_access_point_with_signal(self) -> None:
        pytest.importorskip("scapy")
        devices = self._process(self._beacon(self.AP, present="dBm_AntSignal", dBm_AntSignal=-42))
        device = devices[self.AP.upper()]
        assert device.is_access_point is True
        assert device.ssid == "Home"
        assert device.signal_dbm == pytest.approx(-42)

    def test_frame_without_signal_field_is_kept(self) -> None:
        pytest.importorskip("scapy")
        assert self._process(self._beacon(self.AP))[self.AP.upper()].signal_dbm is None

    def test_hidden_ssid_is_none(self) -> None:
        pytest.importorskip("scapy")
        assert self._process(self._beacon(self.AP, ssid=b"\x00\x00\x00"))[self.AP.upper()].ssid is None

    def test_corrupted_frame_is_ignored(self) -> None:
        pytest.importorskip("scapy")
        assert self._process(self._beacon(self.AP, present="Flags", Flags="badFCS")) == {}

    def test_control_frame_is_ignored(self) -> None:
        pytest.importorskip("scapy")
        from scapy.all import Dot11, RadioTap

        assert self._process(RadioTap() / Dot11(type=1, subtype=11, addr1=self.AP, addr2=self.PHONE)) == {}

    def test_group_address_transmitter_is_ignored(self) -> None:
        pytest.importorskip("scapy")
        assert self._process(self._beacon("01:00:5e:00:00:01")) == {}

    def test_probes_are_collected_and_stay_clients(self) -> None:
        pytest.importorskip("scapy")
        devices = self._process(self._probe(self.PHONE, b"Cafe"), self._probe(self.PHONE, b"Office"))
        device = devices[self.PHONE.upper()]
        assert device.is_access_point is False
        assert device.probed_ssids == ["Cafe", "Office"]

    def test_malformed_frame_does_not_abort_capture(self) -> None:
        pytest.importorskip("scapy")
        from src.monitor_scanner import _capture_frames

        def fake_sniff(prn, **_kwargs):
            prn(object())
            prn(self._rebuilt(self._beacon(self.AP)))

        with patch("scapy.all.sniff", fake_sniff), patch("src.monitor_scanner._process_dot11_packet") as process:
            process.side_effect = [ValueError("bad frame"), None]
            assert _capture_frames("wlan0mon", 1, channel_hop=False) == []
        assert process.call_count == 2

    @staticmethod
    def _rebuilt(frame):
        from scapy.all import RadioTap

        return RadioTap(bytes(frame))


class TestInterfaceProblem:
    @patch("src.monitor_scanner.platform.system", return_value="Linux")
    def test_missing_interface(self, _system) -> None:
        from src.monitor_scanner import _interface_problem

        assert "does not exist" in _interface_problem("no-such-interface-xyz")

    @patch("src.monitor_scanner.platform.system", return_value="Linux")
    @patch("src.monitor_scanner.Path.read_text", return_value="1\n")
    def test_managed_mode_interface(self, _read, _system) -> None:
        from src.monitor_scanner import _interface_problem

        assert "not in monitor mode" in _interface_problem("wlan0")

    @patch("src.monitor_scanner.platform.system", return_value="Linux")
    @patch("src.monitor_scanner.Path.read_text", return_value="803\n")
    def test_radiotap_interface_is_usable(self, _read, _system) -> None:
        from src.monitor_scanner import _interface_problem

        assert _interface_problem("wlan0mon") is None

    def test_missing_interface_skips_capture(self) -> None:
        with (
            patch("src.monitor_scanner.is_scapy_available", return_value=True),
            patch("src.monitor_scanner._interface_problem", return_value="nope"),
            patch("src.monitor_scanner._capture_frames") as capture,
        ):
            assert scan_monitor_mode() == []
        capture.assert_not_called()


@pytest.fixture
def _linux_monitor_platform():
    with patch("src.monitor_scanner.platform.system", return_value="Linux"):
        yield


@pytest.mark.usefixtures("_linux_monitor_platform")
class TestChannelHopper:
    @staticmethod
    def _run_hopper(run_result):
        from src.monitor_scanner import _ChannelHopper

        with (
            patch("src.monitor_scanner.shutil.which", return_value="/usr/sbin/iw"),
            patch("src.monitor_scanner.subprocess.run", side_effect=run_result) as run,
        ):
            hopper = _ChannelHopper("wlan0mon", 0)
            hopper._run()
        return run

    def test_visits_channels_with_iw(self) -> None:
        from src.monitor_scanner import _ChannelHopper

        seen: list[list[str]] = []
        hopper = _ChannelHopper("wlan0mon", 0)

        def record(command, **_kwargs):
            seen.append(command)
            if len(seen) == 3:
                hopper._stop.set()
            return MagicMock(returncode=0)

        with (
            patch("src.monitor_scanner.shutil.which", return_value="/usr/sbin/iw"),
            patch("src.monitor_scanner.subprocess.run", side_effect=record),
        ):
            hopper._run()
        assert seen[0] == ["/usr/sbin/iw", "dev", "wlan0mon", "set", "channel", "1"]
        assert seen[1][-1] == "2"

    def test_gives_up_when_no_channel_can_be_set(self, caplog) -> None:
        run = self._run_hopper(lambda *_a, **_k: MagicMock(returncode=1))
        assert run.call_count == 21
        assert "Could not change channel" in caplog.text

    def test_without_iw_only_warns(self, caplog) -> None:
        from src.monitor_scanner import _ChannelHopper

        with patch("src.monitor_scanner.shutil.which", return_value=None):
            _ChannelHopper("wlan0mon", 0)._run()
        assert "needs the iw command" in caplog.text

    def test_capture_hops_only_when_enabled(self) -> None:
        pytest.importorskip("scapy")
        from src.monitor_scanner import _capture_frames

        with patch("scapy.all.sniff"), patch("src.monitor_scanner._ChannelHopper") as hopper:
            _capture_frames("wlan0mon", 1, channel_hop=False)
            hopper.assert_not_called()
            _capture_frames("wlan0mon", 1, channel_hop=True, hop_interval_seconds=2.0)
            hopper.assert_called_once_with("wlan0mon", 2.0)


class TestMainIntegration:
    def test_tasks_use_configured_settings(self) -> None:
        from src.config import AppConfig
        from src.main import _build_scanner_tasks, _is_shutdown_requested

        config = AppConfig()
        config.scan.monitor_mode_enabled = True
        config.monitor_mode.interface = "wlan7mon"
        config.monitor_mode.capture_duration_seconds = 5
        config.monitor_mode.channel_hop = False
        config.monitor_mode.hop_interval_seconds = 1.5
        with patch("src.monitor_scanner.scan_monitor_mode", return_value=[]) as scan:
            _build_scanner_tasks(config, [])["Monitor"]()
        scan.assert_called_once_with(
            interface="wlan7mon",
            duration_seconds=5,
            channel_hop=False,
            hop_interval_seconds=1.5,
            should_stop=_is_shutdown_requested,
        )

    def test_results_are_stored(self, db_session) -> None:
        from src.main import _ScanData, _store_scan_results
        from src.models import Device, VisibilityWindow

        data = _ScanData()
        data.monitor_devices = [
            MonitorModeDevice(mac_address="02:AA:BB:CC:DD:01", ssid="Home", signal_dbm=-40.0, is_access_point=True),
            MonitorModeDevice(mac_address="AC:BC:32:CC:DD:02", ssid="Cafe", probed_ssids=["Cafe"]),
        ]
        alerts = MagicMock()
        whitelist = MagicMock()
        whitelist.is_known.return_value = False

        _store_scan_results(db_session, data, whitelist, alerts, 300)
        db_session.flush()

        access_point = db_session.query(Device).filter_by(mac_address="02:AA:BB:CC:DD:01").one()
        client = db_session.query(Device).filter_by(mac_address="AC:BC:32:CC:DD:02").one()
        assert (access_point.device_type, access_point.ssid) == ("wifi_ap", "Home")
        assert (client.device_type, client.ssid) == ("wifi_client", None)
        assert client.extra_info == "Probed SSIDs: Cafe"
        assert db_session.query(VisibilityWindow).count() == 2
        # The access point's randomized-looking address raises no alert; the client's real one does.
        alerted = [call.kwargs["mac_address"] for call in alerts.on_new_device.call_args_list]
        assert alerted == ["AC:BC:32:CC:DD:02"]


@pytest.mark.parametrize("system", ["Darwin", "FreeBSD"])
def test_other_platforms_explain_supported_monitor_backends(system) -> None:
    from src.monitor_scanner import _interface_problem

    with patch("src.monitor_scanner.platform.system", return_value=system):
        assert "Linux and Windows" in _interface_problem("Wi-Fi")


class TestWindowsMonitorMode:
    HELPER = "C:/Windows/System32/Npcap/WlanHelper.exe"

    def test_missing_npcap_explains_required_install_option(self) -> None:
        from src.monitor_scanner import _interface_problem

        with (
            patch("src.monitor_scanner.platform.system", return_value="Windows"),
            patch("src.monitor_scanner._windows_wlan_helper", return_value=None),
        ):
            assert "Support raw 802.11" in _interface_problem("Wi-Fi 2")

    def test_raw_capture_must_be_enabled(self) -> None:
        from src.monitor_scanner import _windows_interface_problem

        with (
            patch("src.monitor_scanner._windows_wlan_helper", return_value=self.HELPER),
            patch("src.monitor_scanner._windows_raw_capture_enabled", return_value=False),
            patch("src.monitor_scanner.subprocess.run") as run,
        ):
            assert "raw 802.11 support is disabled" in _windows_interface_problem("Wi-Fi 2")
        run.assert_not_called()

    @pytest.mark.parametrize(("mode", "expected"), [("monitor\r\n", None), ("managed", "not in monitor mode")])
    def test_checks_prepared_adapter_without_changing_its_mode(self, mode, expected) -> None:
        from src.monitor_scanner import _windows_interface_problem

        with (
            patch("src.monitor_scanner._windows_wlan_helper", return_value=self.HELPER),
            patch("src.monitor_scanner._windows_raw_capture_enabled", return_value=True),
            patch("src.monitor_scanner.subprocess.run", return_value=MagicMock(returncode=0, stdout=mode)) as run,
        ):
            problem = _windows_interface_problem("Wi-Fi 2")
        assert problem is None if expected is None else expected in problem
        assert run.call_args.args[0] == [self.HELPER, "Wi-Fi 2", "mode"]

    @pytest.mark.parametrize("failure", [PermissionError("denied"), OSError("missing")])
    def test_helper_errors_explain_permissions(self, failure) -> None:
        from src.monitor_scanner import _windows_interface_problem

        with (
            patch("src.monitor_scanner._windows_wlan_helper", return_value=self.HELPER),
            patch("src.monitor_scanner._windows_raw_capture_enabled", return_value=True),
            patch("src.monitor_scanner.subprocess.run", side_effect=failure),
        ):
            assert "Administrator" in _windows_interface_problem("Wi-Fi 2")

    def test_unsuccessful_mode_query_does_not_start_capture(self) -> None:
        from src.monitor_scanner import _windows_interface_problem

        with (
            patch("src.monitor_scanner._windows_wlan_helper", return_value=self.HELPER),
            patch("src.monitor_scanner._windows_raw_capture_enabled", return_value=True),
            patch("src.monitor_scanner.subprocess.run", return_value=MagicMock(returncode=1)),
        ):
            assert "adapter name" in _windows_interface_problem("Wi-Fi 2")

    @pytest.mark.parametrize(("system", "monitor"), [("Windows", True), ("Linux", None)])
    def test_requests_raw_monitor_capture_on_windows(self, system, monitor) -> None:
        pytest.importorskip("scapy")
        from src.monitor_scanner import _capture_frames

        with (
            patch("src.monitor_scanner.platform.system", return_value=system),
            patch("scapy.all.sniff") as sniff,
        ):
            _capture_frames("Wi-Fi 2", 1, channel_hop=False)
        assert sniff.call_args.kwargs["monitor"] is monitor
        assert sniff.call_args.kwargs["store"] is False

    def test_channel_hopping_uses_npcap_helper(self) -> None:
        from src.monitor_scanner import _ChannelHopper

        hopper = _ChannelHopper("Wi-Fi 2", 0)

        def finish_after_one_channel(*_args, **_kwargs):
            hopper._stop.set()
            return MagicMock(returncode=0)

        with (
            patch("src.monitor_scanner.platform.system", return_value="Windows"),
            patch("src.monitor_scanner._windows_wlan_helper", return_value=self.HELPER),
            patch("src.monitor_scanner.subprocess.run", side_effect=finish_after_one_channel) as run,
        ):
            hopper._run()
        assert run.call_args.args[0] == [self.HELPER, "Wi-Fi 2", "channel", "1"]

    @pytest.mark.parametrize("enabled", [0, 1])
    def test_reads_raw_capture_install_option(self, enabled) -> None:
        from src.monitor_scanner import _windows_raw_capture_enabled

        registry = MagicMock()
        registry.QueryValueEx.return_value = (enabled, 4)
        with patch.dict("sys.modules", {"winreg": registry}), patch("src.monitor_scanner.sys.platform", "win32"):
            assert _windows_raw_capture_enabled() is bool(enabled)

    def test_missing_registry_option_is_disabled(self) -> None:
        from src.monitor_scanner import _windows_raw_capture_enabled

        registry = MagicMock()
        registry.OpenKey.side_effect = OSError("not installed")
        with patch.dict("sys.modules", {"winreg": registry}), patch("src.monitor_scanner.sys.platform", "win32"):
            assert _windows_raw_capture_enabled() is False
