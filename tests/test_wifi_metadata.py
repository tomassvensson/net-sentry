"""Wi-Fi evidence identifies roles and advertised metadata without guessing identity."""

import json
from datetime import UTC, datetime
from unittest.mock import MagicMock, patch

import pytest

from src.database import get_session
from src.models import Device
from src.monitor_scanner import _process_dot11_packet
from src.wifi_metadata import load_metadata, merge_metadata, observe_wifi_packet

scapy = pytest.importorskip("scapy.all")


def test_probe_metadata_and_explicit_wps_fields():
    def field(tag, value):
        data = value.encode()
        return tag.to_bytes(2, "big") + len(data).to_bytes(2, "big") + data

    wps = (
        b"\x00\x50\xf2\x04"
        + field(0x1021, "Example manufacturer")
        + field(0x1023, "Example model")
        + field(0x1011, "My camera")
    )
    packet = (
        scapy.RadioTap(present="Channel", ChannelFrequency=2412)
        / scapy.Dot11(
            type=0, subtype=4, addr1="ff:ff:ff:ff:ff:ff", addr2="02:11:22:33:44:55", addr3="ff:ff:ff:ff:ff:ff"
        )
        / scapy.Dot11ProbeReq()
        / scapy.Dot11Elt(ID=0, info=b"Requested network")
        / scapy.Dot11Elt(ID=45, info=bytes(26))
        / scapy.Dot11Elt(ID=221, info=wps)
    )
    result = observe_wifi_packet(packet)
    assert result["manufacturer"] == "Example manufacturer"
    assert result["model_name"] == "Example model"
    assert result["device_name"] == "My camera"
    assert result["probed_ssids"] == ["Requested network"]
    assert result["capabilities"] == ["HT (802.11n)", "WPS"]
    assert result["bssids"] == []
    assert result["channel"] == 1
    assert not result["ap_evidence"]


@pytest.mark.parametrize(
    ("direction", "is_ap", "bssid"), [(1, False, "00:11:22:33:44:55"), (2, True, "00:22:33:44:55:66")]
)
def test_data_frame_role_and_bssid(direction, is_ap, bssid):
    packet = scapy.RadioTap() / scapy.Dot11(
        type=2, FCfield=direction | 8, addr1="00:11:22:33:44:55", addr2="00:22:33:44:55:66", addr3="00:33:44:55:66:77"
    )
    result = observe_wifi_packet(packet)
    assert result["ap_evidence"] is is_ap
    assert result["bssids"] == [bssid.upper()]
    assert result["retry_frames"] == 1


def test_wildcard_probe_and_malformed_wps():
    packet = (
        scapy.RadioTap()
        / scapy.Dot11(type=0, subtype=4, addr3="ff:ff:ff:ff:ff:ff")
        / scapy.Dot11ProbeReq()
        / scapy.Dot11Elt(ID=0, info=b"")
        / scapy.Dot11Elt(ID=221, info=b"\x00\x50\xf2\x04\x10\x11\xff\xffbad")
    )
    result = observe_wifi_packet(packet)
    assert result["wildcard_probe"]
    assert "device_name" not in result
    assert result["probed_ssids"] == []


def test_metadata_is_bounded_and_capture_counts_are_not_lifetime_counts():
    previous = {"bssids": [str(n) for n in range(20)], "frames": 10}
    result = merge_metadata(previous, {"bssids": ["new"], "frames": 2}, accumulate=False)
    assert len(result["bssids"]) == 16
    assert result["bssids"][-1] == "new"
    assert result["frames"] == 2
    assert load_metadata("broken") == {}


def test_ap_data_corrects_prior_client_classification(in_memory_engine):
    from src.main import _upsert_monitor_device

    mac = "02:11:22:33:44:55"
    packet = scapy.RadioTap() / scapy.Dot11(
        type=2, FCfield=2, addr1="00:22:33:44:55:66", addr2=mac, addr3="00:33:44:55:66:77"
    )
    devices = {}
    _process_dot11_packet(packet, devices, datetime.now(UTC))
    assert devices[mac].is_access_point
    with get_session(in_memory_engine) as session:
        session.add(Device(mac_address=mac, device_type="wifi_client", category="unknown"))
        session.flush()
        _upsert_monitor_device(session, devices[mac], MagicMock(), MagicMock(), 300)
    with get_session(in_memory_engine) as session:
        device = session.query(Device).one()
        assert device.device_type == "wifi_ap"
        assert device.category is None
        assert json.loads(device.wifi_metadata)["ap_evidence"]


def test_local_mac_does_not_trigger_manufacturer_lookup(in_memory_engine):
    from src.main import _upsert_monitor_device
    from src.monitor_scanner import MonitorModeDevice

    with get_session(in_memory_engine) as session, patch("src.main.lookup_vendor") as lookup:
        _upsert_monitor_device(
            session, MonitorModeDevice(mac_address="02:11:22:33:44:55"), MagicMock(), MagicMock(), 300
        )
        lookup.assert_not_called()
