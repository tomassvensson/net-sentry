from datetime import UTC, datetime, timedelta
from xml.etree import ElementTree as ET

import pytest

from src.device_settings import battery_level, policy_context, store_battery, vpn_status
from src.main import _ScanData
from src.models import BatterySample, Device, Notification
from src.observations import record_observations
from src.presence_policy import Preferences, decision
from src.routers.status import RouterState, _lan_macs, _vpn_peers

MAC = "AA:BB:CC:DD:EE:FF"


def test_policy_ranks_and_expires():
    now = datetime.now(UTC)
    stamp = now.timestamp()
    device = Device(
        mac_address=MAC,
        device_type="network",
        observations={
            "signals": {"IPv4 neighbour": stamp, "Ping reply": stamp - 30, "SSDP": stamp + 1},
            "routers": {"Home": {"confirmed": stamp - 100, "measured": stamp - 200, "link": "Wi-Fi"}},
        },
    )
    result = decision(device, now)
    assert "Home" in result["reason"]
    assert {row["reason"] for row in result["rows"]} == {"Current", "Future timestamp", "Expired"}
    assert decision(device, now + timedelta(minutes=6))["label"] == "Unknown"
    device.preferences = {"profile": "phone", "scale": 200}
    assert decision(device, now + timedelta(minutes=6))["label"] == "Present"
    device.observations = {"signals": {"IPv4 neighbour": stamp}}
    assert decision(device, now)["label"] == "Possible"
    device.preferences = {"minimum": 80}
    assert decision(device, now)["label"] == "Unknown"
    device.observations = {
        "signals": {"Ping reply": stamp - 1},
        "offline": stamp,
        "routers": {"home": {"online": False, "checked": stamp}},
    }
    assert decision(device, now)["label"] == "Offline"
    with pytest.raises(ValueError, match="greater than or equal to 10"):
        Preferences(scale=-1)


def test_separate_vpn_snapshot(db_session):
    hosts = list(
        ET.fromstring(
            f"<hosts><item><HostName>Remote</HostName><MACAddress>{MAC}</MACAddress><Active>1</Active><X_AVM-DE_VPN>1</X_AVM-DE_VPN></item></hosts>"
        )
    )
    assert not _lan_macs(hosts, "1")
    data = _ScanData()
    data.router_states = [RouterState("Home", vpn_peers=_vpn_peers(hosts))]
    now = datetime.now(UTC)
    record_observations(db_session, data, now - timedelta(hours=1))
    assert vpn_status(db_session)[0]["peers"] is None
    record_observations(db_session, data, now)
    assert vpn_status(db_session)[0]["peers"] == ["Remote"]


def test_battery_requires_opt_in_and_recovery(db_session):
    device = Device(mac_address=MAC, device_type="bluetooth", ble_metadata={"address_type": "random"})
    db_session.add(device)

    def read(level):
        store_battery(
            db_session, device, [{"uuid": "180f", "characteristics": [{"uuid": "2a19", "value": f"{level}%"}]}]
        )

    read(3)
    assert not db_session.query(BatterySample).count()
    device.preferences = {"battery": True, "threshold": 15}
    for level in [90, 15, 12, 101, 80, 0]:
        read(level)
    assert [row.level for row in policy_context(db_session, device)["samples"]] == [90, 15, 12, 80, 0]
    assert db_session.query(Notification).filter_by(kind="low_battery").count() == 2
    assert battery_level([{"uuid": "180a"}]) is None


def test_paired_list_is_not_a_sighting_and_ble_alias_is_attributed(db_session):
    from src.bluetooth_scanner import BluetoothDevice

    target = Device(mac_address=MAC, device_type="bluetooth")
    alias = Device(mac_address="02:00:00:00:00:01", device_type="bluetooth", merged_into=MAC)
    db_session.add_all([target, alias])
    data = _ScanData()
    now = datetime.now(UTC)
    data.bt_devices = [BluetoothDevice(mac_address=MAC, is_paired=True, scan_time=now)]
    record_observations(db_session, data, now)
    assert target.observations is None
    data.bt_devices = [BluetoothDevice(mac_address=alias.mac_address, device_class="BLE", scan_time=now)]
    record_observations(db_session, data, now)
    assert decision(target, now)["label"] == "Present"
    assert alias.observations is None
