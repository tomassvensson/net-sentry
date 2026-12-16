"""Duplicates from made-up MACs, and all addresses per device."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING
from unittest.mock import MagicMock, patch

import pytest
from alembic import command
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, text

from src import main
from src.api import app, get_db, set_engine
from src.config import AppConfig
from src.database import _alembic_config, get_session
from src.device_addresses import normalise, record_addresses, shown_addresses
from src.device_dedup import made_up_macs, snmp_synthetic_mac
from src.ipv6_scanner import Ipv6Neighbor, deduplicate_privacy_addresses
from src.mdns_scanner import MdnsDevice
from src.models import CollectorRun, Device, DeviceAddress, PresenceWatch, VisibilityWindow
from src.network_discovery import NetworkDevice, _parse_arp_output, _parse_ip_neigh_output, ip_to_pseudo_mac
from src.notifications import evaluate_notifications
from src.presence_calendar import record_collector_heartbeat
from src.scanner_plugin import ScanResult

if TYPE_CHECKING:
    from collections.abc import Generator

    from sqlalchemy import Engine

IP, IP2 = "192.168.1.20", "192.168.1.21"
MAC, OTHER = "3C:22:FB:10:20:30", "3C:22:FB:10:20:31"
FAKE = ip_to_pseudo_mac(IP)
LINK_LOCAL, STABLE = "fe80::3e22:fbff:fe10:2030", "2a02:8109:1:2:3e22:fbff:fe10:2030"
TEMPORARY = "2a02:8109:1:2:a:b:c:d"


@pytest.fixture(autouse=True)
def _offline() -> Generator[None]:
    with (
        patch("src.network_discovery.lookup_vendor", return_value=None),
        patch("src.main.lookup_vendor", return_value=None),
    ):
        yield


@pytest.fixture()
def client(in_memory_engine: Engine) -> Generator[TestClient]:
    def database():
        with get_session(in_memory_engine) as session:
            yield session

    set_engine(in_memory_engine)
    app.dependency_overrides[get_db] = database
    with patch("src.api.is_auth_enabled", return_value=False):
        yield TestClient(app, base_url="http://localhost")
    app.dependency_overrides.clear()
    set_engine(None)


def arp(ip=IP, mac=MAC, **details) -> NetworkDevice:
    return NetworkDevice(ip_address=ip, mac_address=mac, **details)


def ping(ip=IP, **details) -> NetworkDevice:
    return NetworkDevice(ip_address=ip, mac_address=ip_to_pseudo_mac(ip), arp_type="ping", **details)


def scan(engine, arp_list=(), pings=(), v6=(), mdns=(), plugins=()) -> None:
    """One collector cycle as far as storage is concerned."""
    data = main._ScanData()
    data.arp_devices = list(arp_list)
    data.ping_sweep_devices = main._drop_ping_sweep_devices_with_arp_match(data.arp_devices, list(pings))
    data.ipv6_neighbors = deduplicate_privacy_addresses([Ipv6Neighbor(ip, mac) for ip, mac in v6])
    data.mdns_devices, data.plugin_results = list(mdns), list(plugins)
    whitelist = MagicMock()
    whitelist.is_known.return_value = False
    config = AppConfig()
    config.port_scan.enabled = False
    with get_session(engine) as session:
        main._store_scan_results(session, data, whitelist, MagicMock(), 300, config)


def merged(engine) -> dict[str, str | None]:
    with get_session(engine) as session:
        return dict(session.query(Device.mac_address, Device.merged_into).all())


def age(engine, delta: timedelta) -> None:
    """Pretend everything so far happened ``delta`` earlier."""
    with get_session(engine) as session:
        for window in session.query(VisibilityWindow):
            window.first_seen -= delta
            window.last_seen -= delta
        for row in session.query(DeviceAddress):
            row.first_seen -= delta
            row.last_seen -= delta


def test_parsers_keep_every_ip_of_a_mac() -> None:
    linux = _parse_ip_neigh_output(
        f"{IP} dev eth0 lladdr {MAC} REACHABLE\n{IP2} dev eth0 lladdr {MAC} STALE\n{IP2} dev eth1 lladdr {MAC} DELAY\n"
    )
    windows = _parse_arp_output(
        f"Interface: 192.168.1.2 --- 0x4\n  {IP}  3c-22-fb-10-20-30  dynamic\n  {IP2}  3c-22-fb-10-20-30  dynamic\n"
    )
    for devices in (linux, windows):
        assert [(d.ip_address, d.other_addresses) for d in devices] == [(IP, [IP2])]


def test_a_static_entry_does_not_add_to_a_dynamic_one() -> None:
    output = f"{IP} dev eth0 lladdr {MAC} REACHABLE\n{IP2} dev eth0 lladdr {MAC} PERMANENT\n"
    assert _parse_ip_neigh_output(output)[0].other_addresses == []


def test_arp_refresh_keeps_both_addresses_but_a_contradicted_lease_is_dropped() -> None:
    both = main._merge_network_devices_by_mac([arp(IP)], [arp(IP2)], keep_replaced=True)
    assert (both[0].ip_address, both[0].other_addresses) == (IP2, [IP])
    live = main._merge_network_devices_by_mac([arp(IP, arp_type="dhcp")], [arp(IP2)])
    assert (live[0].ip_address, live[0].other_addresses) == (IP2, [])


def test_second_ipv4_is_one_device_showing_both(in_memory_engine, client) -> None:
    scan(in_memory_engine, [arp(other_addresses=[IP2])], [ping(IP), ping(IP2)])
    assert merged(in_memory_engine) == {MAC: None}
    html = client.get("/api/v1/devices-table").text
    assert f">{IP}</span>" in html and f">{IP2}</span>" in html


def test_made_up_record_is_folded_and_hidden_without_losing_history(in_memory_engine, client) -> None:
    scan(in_memory_engine, pings=[ping(hostname="laptop")], v6=[(STABLE, MAC)])
    assert merged(in_memory_engine) == {FAKE: None, MAC: None}  # nothing links the two yet
    scan(in_memory_engine, [arp(hostname="laptop.lan")], v6=[(STABLE, MAC)])
    assert merged(in_memory_engine) == {FAKE: MAC, MAC: None}
    with get_session(in_memory_engine) as session:
        assert session.query(VisibilityWindow).filter_by(mac_address=FAKE).count() == 1
        assert [d.mac_address for d, _ in main.get_all_devices_with_latest_window(session)] == [MAC]
    html = client.get("/api/v1/devices-table").text
    assert MAC in html and FAKE not in html and IP in html and STABLE.replace(":", ":<wbr>") in html
    assert FAKE not in client.get("/api/v1/devices-table?sort=ip").text
    assert client.get("/api/v1/devices").json()["total"] == 1
    assert client.get("/api/v1/summary").json()["total_devices"] == 1
    assert client.get("/api/v1/health").json()["database"]["device_count"] == 1
    assert FAKE in client.get(f"/devices/{MAC}").text
    assert f'href="/devices/{MAC}"' in client.get(f"/devices/{FAKE}").text


def test_mdns_can_identify_the_real_device(in_memory_engine) -> None:
    scan(in_memory_engine, pings=[ping()])
    answer = MdnsDevice(hostname="", ip_address=IP, mac_address=MAC, service_type="http", service_name="x", port=80)
    scan(in_memory_engine, pings=[ping()], mdns=[answer])
    assert merged(in_memory_engine) == {FAKE: MAC, MAC: None}


def test_snmp_stand_in_is_folded_and_not_recreated(in_memory_engine) -> None:
    stand_in = snmp_synthetic_mac(IP)

    def answer() -> ScanResult:
        return ScanResult(
            mac_address=stand_in, device_type="snmp", source="snmp", scan_time=datetime.now(UTC), ip_address=IP
        )

    scan(in_memory_engine, plugins=[answer()])
    scan(in_memory_engine, [arp()], plugins=[answer()])
    assert merged(in_memory_engine) == {stand_in: MAC, MAC: None}


@pytest.mark.parametrize("arp_type", ["static", "statisch", "permanent", "noarp", "dhcp"])
def test_entries_that_are_not_live_do_not_fold(in_memory_engine, arp_type) -> None:
    scan(in_memory_engine, pings=[ping()])
    scan(in_memory_engine, [arp(arp_type=arp_type)])
    assert merged(in_memory_engine)[FAKE] is None


def test_an_old_record_is_not_folded(in_memory_engine) -> None:
    scan(in_memory_engine, pings=[ping()])
    age(in_memory_engine, timedelta(days=2))  # the address may belong to another device by now
    scan(in_memory_engine, [arp()])
    assert merged(in_memory_engine)[FAKE] is None


def test_different_host_names_are_not_folded(in_memory_engine) -> None:
    scan(in_memory_engine, pings=[ping(hostname="printer")])
    scan(in_memory_engine, [arp(hostname="laptop")])
    assert merged(in_memory_engine)[FAKE] is None


def test_two_macs_claiming_one_ip_are_not_folded(in_memory_engine) -> None:
    scan(in_memory_engine, pings=[ping()])
    scan(in_memory_engine, [arp(), arp(mac=OTHER)])
    assert merged(in_memory_engine)[FAKE] is None


def test_proxy_arp_does_not_swallow_the_hosts_behind_it(in_memory_engine) -> None:
    hosts = [f"10.0.0.{i}" for i in range(1, 11)]
    proxy = arp(hosts[0], other_addresses=hosts[1:])
    scan(in_memory_engine, pings=[ping(ip) for ip in hosts])
    scan(in_memory_engine, [proxy], [ping(ip) for ip in hosts])
    state = merged(in_memory_engine)
    assert len(state) == 11 and not any(state.values())


def test_proxy_arp_does_not_stop_hosts_being_recorded(in_memory_engine) -> None:
    hosts = [f"10.0.0.{i}" for i in range(1, 11)]
    scan(in_memory_engine, [arp(hosts[0], other_addresses=hosts[1:])], [ping(ip) for ip in hosts])
    assert len(merged(in_memory_engine)) == 10  # the proxy and the nine others


def test_missing_arp_entry_is_credited_to_the_folded_device_for_an_hour(in_memory_engine) -> None:
    scan(in_memory_engine, pings=[ping()])
    scan(in_memory_engine, [arp()])
    age(in_memory_engine, timedelta(minutes=50))
    scan(in_memory_engine, pings=[ping()])
    assert merged(in_memory_engine) == {FAKE: MAC, MAC: None}
    age(in_memory_engine, timedelta(minutes=20))  # the credit did not renew the confirmation
    scan(in_memory_engine, pings=[ping()])
    assert merged(in_memory_engine) == {FAKE: None, MAC: None}


def test_credit_does_not_use_up_the_confirmation(in_memory_engine) -> None:
    scan(in_memory_engine, pings=[ping()])
    scan(in_memory_engine, [arp()])
    for _ in range(3):
        age(in_memory_engine, timedelta(minutes=10))
        scan(in_memory_engine, pings=[ping()])
        assert merged(in_memory_engine) == {FAKE: MAC, MAC: None}


def test_credit_stops_when_the_address_moved_to_another_device(in_memory_engine) -> None:
    scan(in_memory_engine, pings=[ping()])
    scan(in_memory_engine, [arp()])
    age(in_memory_engine, timedelta(minutes=1))
    scan(in_memory_engine, [arp(IP, OTHER)])  # the first device left; its record still has the address
    scan(in_memory_engine, pings=[ping()])
    assert merged(in_memory_engine)[FAKE] is None


def test_operator_settings_follow_the_device(in_memory_engine) -> None:
    scan(in_memory_engine, pings=[ping()])
    with get_session(in_memory_engine) as session:
        record = session.query(Device).filter_by(mac_address=FAKE).one()
        record.trust_status, record.label, record.notes = "business", "Lab box", "under the desk"
        hours_ago = (datetime.now(UTC) - timedelta(hours=3)).replace(tzinfo=None)
        watch = PresenceWatch(mac_address=FAKE, last_seen_at=hours_ago, leave_notified=False, suppressed_count=0)
        session.add(watch)
        now = datetime.now(UTC).replace(tzinfo=None)
        session.add(CollectorRun(started_at=hours_ago, last_heartbeat_at=now, interval_seconds=30))
    scan(in_memory_engine, [arp()])
    with get_session(in_memory_engine) as session:
        device = session.query(Device).filter_by(mac_address=MAC).one()
        assert (device.trust_status, device.label, device.notes) == ("business", "Lab box", "under the desk")
        assert session.query(PresenceWatch).one().mac_address == MAC
        record_collector_heartbeat(session, 30)
        assert evaluate_notifications(session) == []


def test_the_devices_own_settings_win(in_memory_engine) -> None:
    scan(in_memory_engine, pings=[ping()], v6=[(STABLE, MAC)])
    with get_session(in_memory_engine) as session:
        session.query(Device).filter_by(mac_address=FAKE).one().label = "old"
        session.query(Device).filter_by(mac_address=MAC).one().label = "mine"
    scan(in_memory_engine, [arp()])
    with get_session(in_memory_engine) as session:
        assert session.query(Device).filter_by(mac_address=MAC).one().label == "mine"


@pytest.mark.parametrize("v6_first", [False, True])
def test_ipv4_and_ipv6_are_both_shown_and_survive_arp(in_memory_engine, client, v6_first) -> None:
    neighbours = [(LINK_LOCAL, MAC), (TEMPORARY, MAC), (STABLE, MAC)]
    if v6_first:
        scan(in_memory_engine, v6=neighbours)
        scan(in_memory_engine, [arp()])
    else:
        scan(in_memory_engine, [arp()], v6=neighbours)
        scan(in_memory_engine, [arp()])
    html = client.get("/api/v1/devices-table").text
    wrapped = STABLE.replace(":", ":<wbr>")
    assert f'<span class="ipv4">{IP}</span><span class="ipv6">{wrapped}</span>' in html
    assert "+2 more" in html
    detail = client.get(f"/devices/{MAC}").text
    assert all(ip in detail for ip in (IP, LINK_LOCAL, TEMPORARY, STABLE))
    found = {item["address"] for item in client.get(f"/api/v1/devices/{MAC}").json()["ip_addresses"]}
    assert found == {IP, LINK_LOCAL, TEMPORARY, STABLE}
    assert found <= set(client.get("/api/v1/export/devices.csv").text.replace(",", " ").split())


def test_old_addresses_are_history_not_current() -> None:
    now = datetime(2026, 12, 16, 8)
    rows = [
        DeviceAddress(address=ip, last_seen=when)
        for ip, when in ((IP, now), (IP2, now - timedelta(days=1)), (LINK_LOCAL, now), (TEMPORARY, now - timedelta(1)))
    ]
    shown = shown_addresses(IP, rows)
    assert (shown.ipv4, shown.ipv6, shown.more_ipv6) == ([IP], LINK_LOCAL, [])


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("fe80::1%eth0", "fe80::1"), ("2001:DB8:0::1", "2001:db8::1"), ("ff02::1", None), ("0.0.0.0", None), ("x", None)],
)
def test_normalise(raw, expected) -> None:
    assert normalise(raw) == expected


def test_stored_addresses_are_bounded(db_session) -> None:
    start = datetime.now(UTC)
    for i in range(40):
        record_addresses(db_session, [(MAC, f"2001:db8::{i + 1:x}", "ndp")], start + timedelta(minutes=i))
    kept = {row.address for row in db_session.query(DeviceAddress)}
    assert len(kept) == 32 and "2001:db8::28" in kept and "2001:db8::1" not in kept


def test_made_up_macs_only_for_ipv4() -> None:
    assert made_up_macs(STABLE) == set() and made_up_macs("junk") == set()


def test_upgrade_copies_the_existing_address_and_downgrade_keeps_the_devices(tmp_path) -> None:
    url = f"sqlite:///{tmp_path / 'upgrade.db'}"
    engine = create_engine(url)
    config = _alembic_config(url)
    with engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "019_device_identity")
    with engine.begin() as connection:
        for mac, ip in ((MAC, "fe80::1%eth0"), (OTHER, "not an address")):
            connection.execute(
                text(
                    "INSERT INTO devices (mac_address, device_type, ip_address, ping_attempts, ping_replies, "
                    "is_whitelisted, reconnect_count, trust_status, created_at, updated_at) VALUES "
                    "(:mac, 'network', :ip, 0, 0, 0, 0, 'not_set', '2026-12-01 10:00:00', '2026-12-02 10:00:00')"
                ),
                {"mac": mac, "ip": ip},
            )
    with engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "head")
    with engine.connect() as connection:
        rows = connection.execute(text("SELECT mac_address, address, source FROM device_addresses")).all()
        assert [tuple(row) for row in rows] == [(MAC, "fe80::1", "stored")]
    assert "nearby_watches" in inspect(engine).get_table_names()
    with engine.begin() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, "019_device_identity")
    with engine.connect() as connection:
        assert connection.execute(text("SELECT count(*) FROM devices")).scalar() == 2
    assert "device_addresses" not in inspect(engine).get_table_names()
    engine.dispose()
