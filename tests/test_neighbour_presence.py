"""Saved addresses and router identity records must not manufacture visits."""

from datetime import UTC, datetime
from unittest.mock import Mock
from xml.etree.ElementTree import Element, SubElement

import pytest

from src.main import _ScanData, _store_scan_results
from src.models import Device, VisibilityWindow
from src.network_discovery import _parse_ip_neigh_output
from src.routers.stations import Station, stations_from_mesh
from src.routers.status import RouterState, _active_lan_macs

MAC = "02:00:00:00:00:10"
IP = "192.0.2.57"


def scan(state):
    data = _ScanData()
    data.arp_devices = _parse_ip_neigh_output(f"{IP} dev wlan0 lladdr {MAC} {state}")
    return data


def store(session, data):
    _store_scan_results(session, data, Mock(), Mock(), 300)
    session.flush()


@pytest.mark.parametrize("state", ["STALE", "DELAY", "PROBE", "PERMANENT", "NOARP"])
def test_failed_ping_does_not_create_or_refresh_presence(db_session, state):
    data = scan(state)
    dev = data.arp_devices[0]
    dev.hostname = "remembered.fritz.box"
    dev.ping_checked_at = datetime.now(UTC)
    dev.ping_attempts = 1
    store(db_session, data)
    assert db_session.query(VisibilityWindow).count() == 0
    store(db_session, scan("REACHABLE"))
    window = db_session.query(VisibilityWindow).one()
    before = window.last_seen
    store(db_session, scan(state))
    assert window.last_seen == before
    assert window.scan_count == 1


def test_ping_confirms_stale_entry(db_session):
    data = scan("STALE")
    data.arp_devices[0].ping_rtt_ms = 1.0
    store(db_session, data)
    assert db_session.query(VisibilityWindow).one().mac_address == MAC


def test_reachable_address_wins_over_stale_alias():
    [dev] = _parse_ip_neigh_output(f"192.0.2.1 dev wlan0 lladdr {MAC} STALE\n{IP} dev wlan0 lladdr {MAC} REACHABLE")
    assert dev.ip_address == IP
    assert not dev.needs_confirmation


@pytest.mark.parametrize(("active", "vpn", "seen"), [("0", "0", False), ("1", "1", False), ("1", "0", True)])
def test_router_requires_active_local_host(db_session, active, vpn, seen):
    item = Element("Item")
    for key, value in [("Active", active), ("X_AVM-DE_VPN", vpn), ("MACAddress", MAC)]:
        SubElement(item, key).text = value
    data = scan("STALE")
    data.router_states = [RouterState("box", active_lan_macs=_active_lan_macs([item]))]
    store(db_session, data)
    assert db_session.query(VisibilityWindow).count() == int(seen)


def test_router_only_sighting_requires_current_association(db_session):
    db_session.add(Device(mac_address=MAC, device_type="network"))
    data = _ScanData()
    node = {"uid": "phone", "device_mac_address": MAC, "node_interfaces": [{"current_channel": 1, "node_links": []}]}
    data.router_states = [RouterState("box", stations=stations_from_mesh({"nodes": [node]}))]
    store(db_session, data)
    assert db_session.query(VisibilityWindow).count() == 0
    data.router_states = [RouterState("box", stations=[Station((MAC,))])]
    store(db_session, data)
    store(db_session, _ScanData())
    assert db_session.query(VisibilityWindow).one().scan_count == 1
