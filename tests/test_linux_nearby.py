import sys
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from src.config import AppConfig, load_config
from src.linux_nearby import _device, scan_linux_nearby
from src.main import _build_scanner_tasks, _dispatch_scanner_result, _ScanData
from src.models import Device, NearbyDevice
from src.windows_nearby import store_nearby_capture


def test_opt_in_and_linux_only(tmp_path):
    with patch("src.main.platform.system", return_value="Linux"):
        assert "Nearby Linux" not in _build_scanner_tasks(AppConfig(), [])
        path = tmp_path / "config.yaml"
        path.write_text('scan:\n  linux_nearby_enabled: "false"\n')
        assert "Nearby Linux" not in _build_scanner_tasks(load_config(str(path)), [])
        path.write_text("scan:\n  linux_nearby_enabled: true\n  linux_nearby_interface: p2p-test\n")
        config = load_config(str(path))
        with patch("src.linux_nearby.scan_linux_nearby") as scan:
            _build_scanner_tasks(config, [])["Nearby Linux"]()
            scan.assert_called_once_with("p2p-test")
    with patch("src.main.platform.system", return_value="Windows"):
        assert "Nearby Linux" not in _build_scanner_tasks(config, [])


def test_failed_discovery_is_not_empty_success():
    for error in (TimeoutError(), RuntimeError("no device")):
        with patch("src.linux_nearby._round", side_effect=error):
            result = scan_linux_nearby("p2p-test")
            assert result.protocols_started == 0 and result.error


def test_cached_peers_are_not_presence():
    for fields in ({"LastSeen": -1}, {"LastSeen": 100}, {"LastSeen": 123, "HwAddress": ""}):
        assert _device({"HwAddress": "aa", **fields}, 101) is None


@pytest.mark.skipif(sys.platform != "linux", reason="Linux NetworkManager API")
def test_discovery_uses_fresh_peers_only(db_session):
    from dbus_fast import MessageType, Variant

    from src.linux_nearby import DURATION

    def reply(*values):
        return MagicMock(message_type=MessageType.METHOD_RETURN, body=list(values))

    bus = MagicMock()
    fields = {
        "LastSeen": Variant("i", 102),
        "HwAddress": Variant("s", "02:00:00:00:00:01"),
        "Name": Variant("s", " TV "),
    }
    bus.call = AsyncMock(
        side_effect=[
            reply("/device"),
            reply(),
            reply(Variant("ao", ["/peer", "/duplicate", "/gone"])),
            reply(fields),
            reply(fields),
            None,
        ]
    )
    with (
        patch("dbus_fast.aio.MessageBus") as connection,
        patch("src.linux_nearby.asyncio.sleep", new_callable=AsyncMock),
        patch("src.linux_nearby.time.clock_gettime", return_value=101.2),
    ):
        connection.return_value.connect = AsyncMock(return_value=bus)
        result = scan_linux_nearby("p2p-test")
    assert result.error is None
    assert len(result) == 1 and result[0]["name"] == "TV"
    start = bus.call.await_args_list[1].args[0]
    assert start.member == "StartFind" and start.body[0]["timeout"].value == DURATION
    bus.disconnect.assert_called_once()
    data = _ScanData()
    _dispatch_scanner_result("Nearby Linux", result, data)
    store_nearby_capture(db_session, data.nearby_devices)
    assert db_session.query(NearbyDevice).one().source == "Wi-Fi Direct"
    assert db_session.query(Device).count() == 0
