"""Freshness and bounds for the evidence panel."""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from src.bluetooth_scanner import _process_ble_item
from src.device_tracker import upsert_bluetooth_device
from src.main import _ScanData
from src.models import Device, VisibilityWindow
from src.observations import evidence_context, record_observations
from src.routers.stations import latency_from_mesh
from src.routers.status import RouterState

MAC = "02:00:00:00:00:57"
T = datetime(2025, 1, 15, 12, 0, 0, tzinfo=UTC)
STAMP = int(T.timestamp() * 1000)


def mesh(**overrides):
    sample = {"timestamp": STAMP, "status_code": "SUCCESS", "rt_latency": 2500, **overrides}
    return {"nodes": [{"device_mac_address": MAC, "metrics": {"latency_measurement": sample}}]}


@pytest.mark.parametrize(
    "changes", [{"timestamp": 0}, {"rt_latency": -1}, {"status_code": "FAILED"}, {"timestamp": None}]
)
def test_bad_samples(changes):
    assert not latency_from_mesh(mesh(**changes))


def test_cached_router_latency_and_departure(db_session):
    device = Device(mac_address=MAC, device_type="network")
    db_session.add(device)
    data = _ScanData()
    state = RouterState("Home", latency_by_mac=latency_from_mesh(mesh()), offline_lan_macs={MAC})
    data.router_states = [state]
    first = T + timedelta(hours=6)
    record_observations(db_session, data, first)
    record_observations(db_session, data, first + timedelta(minutes=5))
    db_session.flush()
    db_session.refresh(device)
    evidence = evidence_context(device)
    assert evidence["confirmed"] == T
    assert evidence["routers"][0]["raw"] == 2500
    assert evidence["offline"] == first
    assert not db_session.query(VisibilityWindow).count()
    state.active_lan_macs.add(MAC)
    record_observations(db_session, data, first + timedelta(minutes=10))
    assert evidence_context(device)["offline"] is None
    assert evidence_context(device)["confirmed"] == first + timedelta(minutes=10)
    state.active_lan_macs.clear()
    state.error = "Timed out"
    record_observations(db_session, data, first + timedelta(minutes=15))
    assert evidence_context(device)["offline"] is None


def test_future_clock(db_session):
    device = Device(mac_address=MAC, device_type="network")
    db_session.add(device)
    data = _ScanData()
    data.router_states = [RouterState("Home", latency_by_mac=latency_from_mesh(mesh()))]
    record_observations(db_session, data, T - timedelta(minutes=1))
    assert evidence_context(device)["confirmed"] is None


def test_ble_hints_without_payload_or_false_vendor(db_session):
    device = SimpleNamespace(address=MAC, details={"props": {"AddressType": "random"}})
    adv = SimpleNamespace(
        local_name="Personal accessory",
        manufacturer_data={76: b"private"},
        tx_power=0,
        service_data={"0000181d-0000-1000-8000-00805f9b34fb": b"private"},
    )
    bt = _process_ble_item(device, adv, set())
    saved = upsert_bluetooth_device(db_session, bt)
    assert saved.vendor is None
    assert saved.ble_metadata["advertised_name"] is True
    assert "Personal accessory" not in str(saved.ble_metadata)
    assert saved.ble_metadata["address_type"] == "random"
    assert "Apple" in saved.ble_metadata["companies"][0]
    assert "Weight Scale" in saved.ble_metadata["services"][0]
    assert saved.ble_metadata["tx_power"] == 0
    assert "private" not in str(saved.ble_metadata)
