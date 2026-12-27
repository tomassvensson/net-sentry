"""The configurable alerts: when each fires and, just as important, when it must not."""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from src import main
from src.api import app, get_db, set_engine
from src.config import AppConfig
from src.database import get_session
from src.events import catalogue
from src.events.engine import DETECTORS, evaluate_events, evaluate_port_scan
from src.events.facts import CycleFacts, PortScanObservation
from src.events.store import safe, save_event, save_general
from src.events.wifi import security_level
from src.ipv6_scanner import Ipv6Neighbor
from src.models import (
    CollectorRun,
    Device,
    DeviceAddress,
    EventState,
    NearbyDevice,
    NearbyWatch,
    Notification,
    PresenceWatch,
    VisibilityWindow,
)
from src.network_discovery import NetworkDevice, ip_to_pseudo_mac
from src.notification_channels import deliver_pending
from src.notifications import _collector_channels
from src.port_scanner import OpenPort
from src.scan_health import collect_failures, report_failure
from src.web_port_scan import WebPortScan
from src.wifi_scanner import WifiNetwork
from src.windows_nearby import NearbyCapture

if TYPE_CHECKING:
    from collections.abc import Generator

T0 = datetime(2026, 12, 16, 8, tzinfo=UTC)
A, B, C = "3C:22:FB:10:20:30", "3C:22:FB:10:20:31", "3C:22:FB:10:20:32"
GW = "192.168.1.1"


@pytest.fixture(autouse=True)
def _offline() -> Generator[None]:
    with (
        patch("src.network_discovery.lookup_vendor", return_value=None),
        patch("src.wifi_scanner.lookup_vendor", return_value=None),
        patch("src.main.lookup_vendor", return_value=None),
        patch("src.arp_sample._listen"),
        patch("src.arp_sample.adapters", return_value=[]),
    ):
        yield


def at(minutes: float) -> datetime:
    return T0 + timedelta(minutes=minutes)


def naive(value: datetime) -> datetime:
    return value.replace(tzinfo=None)


class World:
    """A database plus a way to run scan cycles at chosen times."""

    def __init__(self, engine) -> None:
        self.engine = engine
        self.config = AppConfig()

    def on(self, key: str, **options: Any) -> None:
        with get_session(self.engine) as session:
            save_event(session, key, True, options, None, None)

    def off(self, key: str) -> None:
        with get_session(self.engine) as session:
            save_event(session, key, False, {}, None, None)

    def device(self, mac: str, **fields: Any) -> None:
        with get_session(self.engine) as session:
            device = session.query(Device).filter_by(mac_address=mac).first()
            if device is None:
                device = Device(mac_address=mac, device_type=fields.pop("device_type", "network"))
                session.add(device)
            for name, value in fields.items():
                setattr(device, name, value)

    def seen(self, mac: str, minute: float) -> None:
        with get_session(self.engine) as session:
            when = naive(at(minute))
            session.add(VisibilityWindow(mac_address=mac, first_seen=when, last_seen=when, scan_count=1))

    def collector(self, start: float, end: float) -> None:
        with get_session(self.engine) as session:
            session.query(CollectorRun).delete()
            run = CollectorRun(started_at=naive(at(start)), last_heartbeat_at=naive(at(end)), interval_seconds=60)
            session.add(run)

    def cycle(self, minute: float, gateways: list[str] | None = None, **evidence: Any) -> None:
        facts = CycleFacts(started=at(minute), finished=at(minute), config=self.config, **evidence)
        facts.gateways = gateways or []
        evaluate_events(self.engine, facts)

    def alerts(self) -> list[str]:
        with get_session(self.engine) as session:
            return [item.title for item in session.query(Notification).order_by(Notification.id)]

    def last(self) -> Notification:
        with get_session(self.engine) as session:
            return session.query(Notification).order_by(Notification.id.desc()).first()


@pytest.fixture
def world(in_memory_engine) -> World:
    return World(in_memory_engine)


def arp(mac: str, ip: str, **fields: Any) -> NetworkDevice:
    return NetworkDevice(ip_address=ip, mac_address=mac, **fields)


# -- catalogue and engine --------------------------------------------------------------------------------------
def test_inbound_alert_cooldown_and_pause(world):
    key = catalogue.INBOUND
    incidents = [("scan|192.0.2.1", "Scan", "Seen on ten ports")]
    world.cycle(0, inbound=incidents)
    assert not world.alerts()
    world.on(key)
    world.cycle(1, inbound=incidents)
    world.cycle(2, inbound=[*incidents, ("ping|192.0.2.1", "Pings", "20 requests")])
    assert world.alerts() == ["Scan", "Pings"]
    world.cycle(32, inbound=incidents)
    world.off(key)
    world.cycle(65, inbound=incidents)
    assert world.alerts() == ["Scan", "Pings", "Scan"]


def test_every_alert_has_a_detector_and_fits_the_columns() -> None:
    assert set(DETECTORS) == set(catalogue.BY_KEY) and len(catalogue.SPECS) == 26
    assert {spec.group for spec in catalogue.SPECS} == {group for group, _ in catalogue.GROUPS}
    for spec in catalogue.SPECS:
        assert len(spec.kind) <= 30
        assert spec.clean(spec.defaults(), {}) == spec.defaults()


def test_everything_is_off_until_switched_on(world) -> None:
    world.device(A, trust_status="suspicious")
    world.seen(A, 0)
    world.cycle(0, scanner_results={"ARP": 0}, scanner_failures={"ARP": "broken"})
    assert world.alerts() == []


def test_pausing_stops_all_and_keeps_the_settings(world) -> None:
    world.on(catalogue.SCANNER_FAILING, failures=1)
    with get_session(world.engine) as session:
        save_general(session, False, "toast", None)
    world.cycle(0, scanner_failures={"ARP": "broken"})
    assert world.alerts() == []
    with get_session(world.engine) as session:
        save_general(session, True, "toast", None)
    world.cycle(1, scanner_failures={"ARP": "broken"})
    assert world.alerts() == ["ARP scanner keeps failing"]


def test_a_broken_alert_does_not_stop_the_others(world) -> None:
    world.on(catalogue.SUSPICIOUS_VISIBLE)
    world.on(catalogue.SCANNER_FAILING, failures=1)
    broken = MagicMock(side_effect=RuntimeError("boom"))
    with patch.dict(DETECTORS, {catalogue.SUSPICIOUS_VISIBLE: broken}):
        world.cycle(0, scanner_failures={"ARP": "broken"})
    broken.assert_called_once()
    assert world.alerts() == ["ARP scanner keeps failing"]


def test_settings_that_cannot_be_read_do_not_stop_scanning(world) -> None:
    with patch("src.events.engine.general_setting", side_effect=RuntimeError("locked")):
        world.cycle(0)
    assert world.alerts() == []


def test_priority_and_channels_reach_the_notification(world) -> None:
    with get_session(world.engine) as session:
        save_event(session, catalogue.SCANNER_FAILING, True, {"failures": 1, "priority": 2}, "ntfy:mine", "Asia/Tokyo")
    world.cycle(0, scanner_failures={"ARP": "broken"})
    item = world.last()
    assert (item.priority, item.channels, item.timezone, item.kind) == (
        2,
        "ntfy:mine",
        "Asia/Tokyo",
        "alert_scanner_failing",
    )


def test_collector_messages_go_to_alert_channels_too(world) -> None:
    with get_session(world.engine) as session:
        save_event(session, catalogue.SCANNER_FAILING, True, {}, "ntfy:alerts-topic", None)
        session.flush()
        assert "ntfy:alerts-topic" in _collector_channels(session)[0]


def test_safe_text() -> None:
    assert safe("<!channel> {t:x}\nnext") == "!channel t:x next"


# -- 1 new open port -------------------------------------------------------------------------------------------
def ports(*found: int, before: str | None = None, probed: tuple[int, ...] = (22, 23, 80), **fields: Any):
    opened = {port: {22: "ssh", 23: "telnet", 80: "http"}.get(port, str(port)) for port in found}
    return [PortScanObservation(A, "192.168.1.20", opened, frozenset(probed), before, **fields)]


def test_new_port(world) -> None:
    world.device(A, device_name="NAS")
    world.on(catalogue.NEW_PORT)
    world.cycle(0, port_scans=ports(22, before="22/ssh"))
    assert world.alerts() == []
    world.cycle(1, port_scans=ports(22, 80, before="22/ssh"))
    assert world.alerts() == ["New open port on NAS"]
    assert "80/http" in world.last().message and A in world.last().message
    world.cycle(2, port_scans=ports(22, 80, before="22/ssh,80/http"))
    assert len(world.alerts()) == 1


def test_risky_port_is_high_priority(world) -> None:
    world.on(catalogue.NEW_PORT)
    world.cycle(0, port_scans=ports(22, 23, before="22/ssh"))
    assert world.alerts() == [f"Risky open port on {A}"]
    assert world.last().priority >= 4 and "23/telnet" in world.last().message


@pytest.mark.parametrize(("wanted", "count"), [(True, 1), (False, 0)])
def test_first_scan_only_reports_risky_ports(world, wanted, count) -> None:
    world.on(catalogue.NEW_PORT, first_scan_risky=wanted)
    world.cycle(0, port_scans=ports(22, 23, 80, before=None))
    assert len(world.alerts()) == count
    if count:
        assert "23/telnet" in world.last().message and "22/ssh" not in world.last().message


def test_only_risky(world) -> None:
    world.on(catalogue.NEW_PORT, only_risky=True)
    world.cycle(0, port_scans=ports(22, 80, before="22/ssh"))
    assert world.alerts() == []


@pytest.mark.parametrize(("days", "count"), [(1, 0), (8, 1)])
def test_reopened_port_is_new_after_some_days(world, days, count) -> None:
    world.on(catalogue.NEW_PORT)
    world.cycle(0, port_scans=ports(22, 80, before="22/ssh,80/http"))
    world.cycle(1, port_scans=ports(22, before="22/ssh,80/http"))
    world.cycle(1 + days * 1440, port_scans=ports(22, 80, before="22/ssh"))
    assert len(world.alerts()) == count


def test_unanswered_scan_does_not_close_ports(world) -> None:
    world.on(catalogue.NEW_PORT)
    world.cycle(0, port_scans=ports(22, before="22/ssh"))
    world.cycle(1, port_scans=ports(before="22/ssh", reliable=False))
    world.cycle(9 * 1440, port_scans=ports(22, before="22/ssh"))
    assert world.alerts() == []


def test_port_outside_the_quick_list_is_not_closed_by_a_quick_scan(world) -> None:
    world.on(catalogue.NEW_PORT)
    world.cycle(0, port_scans=ports(22, 9999, before="22/ssh,9999/9999", probed=(22, 9999)))
    world.cycle(1, port_scans=ports(22, before="22/ssh,9999/9999"))
    world.cycle(9 * 1440, port_scans=ports(22, 9999, before="22/ssh", probed=(22, 9999)))
    assert world.alerts() == []


def test_manual_scan_is_checked(world) -> None:
    world.on(catalogue.NEW_PORT)
    evaluate_port_scan(world.engine, ports(22, 23, before="22/ssh")[0], at(0))
    assert len(world.alerts()) == 1


def test_web_port_scan_reports_to_the_alert(world) -> None:
    world.device(A, ip_address="192.168.1.20", open_ports="22/ssh")
    world.on(catalogue.NEW_PORT)
    scanner = WebPortScan()
    scanner.reserve(1)
    found = [OpenPort(22, "ssh"), OpenPort(23, "telnet")]
    with (
        patch.object(WebPortScan, "_reachable", return_value=True),
        patch("src.web_port_scan.scan_host_ports", return_value=found),
    ):
        scanner._scan(world.engine, (A, "192.168.1.20"), AppConfig().port_scan, 300)
    assert len(world.alerts()) == 1


@pytest.mark.parametrize(
    ("enabled", "age_hours", "answers", "stored"),
    [
        (True, 25, [22, 23], "22/ssh,23/telnet,9999/9999"),
        (True, 25, [], "22/ssh,9999/9999"),
        (True, 2, [22, 23], "22/ssh,9999/9999"),
        (False, 25, [22, 23], "22/ssh,9999/9999"),
    ],
)
def test_automatic_rescan_keeps_what_it_did_not_probe(world, enabled, age_hours, answers, stored) -> None:
    stamp = datetime.now(UTC) - timedelta(hours=age_hours)
    world.device(A, ip_address="192.168.1.20", open_ports="22/ssh,9999/9999", full_port_scan_at=stamp)
    if enabled:
        world.on(catalogue.NEW_PORT)
    config = AppConfig()
    config.port_scan.enabled = True
    config.port_scan.ports = [22, 23]
    data = main._ScanData()
    data.arp_devices = [arp(A, "192.168.1.20")]
    found = [OpenPort(port, {22: "ssh", 23: "telnet"}[port]) for port in answers]
    whitelist = MagicMock()
    whitelist.is_known.return_value = False
    whitelist.get_entry.return_value = None
    with get_session(world.engine) as session:
        plan = main._store_scan_results(session, data, whitelist, MagicMock(), 300, config)
    with (
        patch("src.main.scan_host_ports", return_value=found) as probe,
        patch("src.main._collect_identification", return_value={}),
    ):
        main._enrich_scan(world.engine, config, data, plan, {}, whitelist)
    assert probe.called == (enabled and age_hours > 24)
    with get_session(world.engine) as session:
        assert session.query(Device).one().open_ports == stored
    if probe.called:
        assert data.port_scans[0].reliable == bool(answers)


# -- 2 unknown device joins the LAN ----------------------------------------------------------------------------
def test_unknown_join(world) -> None:
    world.device(A, device_name="Router")
    world.device(B, device_name="Mystery", vendor="Acme")
    world.on(catalogue.UNKNOWN_JOINS)
    world.cycle(0, arp=[arp(A, GW)])
    assert world.alerts() == []
    world.cycle(1, arp=[arp(A, GW), arp(B, "192.168.1.50")])
    assert world.alerts() == ["Unknown device joined the LAN: Mystery"]
    assert "Acme" in world.last().message and B in world.last().message
    world.cycle(2, arp=[arp(B, "192.168.1.50")])
    assert len(world.alerts()) == 1


@pytest.mark.parametrize("fields", [{"trust_status": "known"}, {"is_whitelisted": True}, {"merged_into": C}])
def test_recognised_device_may_join(world, fields) -> None:
    world.on(catalogue.UNKNOWN_JOINS)
    world.cycle(0, arp=[arp(A, GW)])
    world.device(B, **fields)
    world.cycle(1, arp=[arp(B, "192.168.1.50")])
    assert world.alerts() == []


def test_devices_from_before_switching_on_are_not_announced(world) -> None:
    world.device(B)
    with get_session(world.engine) as session:
        stamp = naive(at(-99))
        row = DeviceAddress(mac_address=B, address="192.168.1.50", source="arp", first_seen=stamp, last_seen=stamp)
        session.add(row)
    world.on(catalogue.UNKNOWN_JOINS)
    world.cycle(0, arp=[arp(A, GW)])
    world.cycle(1, arp=[arp(B, "192.168.1.50")])
    assert world.alerts() == []


def test_ipv6_only_join_counts_but_lease_and_made_up_mac_do_not(world) -> None:
    fake = ip_to_pseudo_mac("192.168.1.60")
    for mac in (B, C, fake):
        world.device(mac)
    world.on(catalogue.UNKNOWN_JOINS)
    world.cycle(0, arp=[arp(A, GW)])
    world.cycle(1, arp=[arp(B, "192.168.1.50", arp_type="dhcp")], pings=[arp(fake, "192.168.1.60", arp_type="ping")])
    assert world.alerts() == []
    world.cycle(2, ipv6=[Ipv6Neighbor("fe80::32", C)])
    assert len(world.alerts()) == 1


def test_hosts_without_mac_can_be_included(world) -> None:
    fake = ip_to_pseudo_mac("192.168.1.60")
    world.device(fake)
    world.on(catalogue.UNKNOWN_JOINS, without_mac=True)
    world.cycle(0, arp=[arp(A, GW)])
    world.cycle(1, pings=[arp(fake, "192.168.1.60", arp_type="ping")])
    assert len(world.alerts()) == 1


def test_several_joins_share_one_alert(world) -> None:
    world.device(B)
    world.device(C)
    world.on(catalogue.UNKNOWN_JOINS)
    world.cycle(0, arp=[arp(A, GW)])
    world.cycle(1, arp=[arp(B, "192.168.1.50"), arp(C, "192.168.1.51")])
    assert world.alerts() == ["2 unknown devices joined the LAN"]


@pytest.mark.parametrize(("running_until", "count"), [(1600, 1), (10, 0)])
def test_return_counts_only_time_the_collector_ran(world, running_until, count) -> None:
    world.device(B)
    world.on(catalogue.UNKNOWN_JOINS, returning=True)
    world.collector(0, running_until)
    world.cycle(0, arp=[arp(B, "192.168.1.50")])
    world.cycle(1600, arp=[arp(B, "192.168.1.50")])
    assert len(world.alerts()) == count


# -- 3 ARP spoofing --------------------------------------------------------------------------------------------
def test_gateway_change(world) -> None:
    world.on(catalogue.ARP_SPOOFING)
    world.cycle(0, [GW], arp=[arp(A, GW)])
    assert world.alerts() == []
    world.cycle(1, [GW], arp=[arp(B, GW, other_addresses=["192.168.1.66"])])
    assert world.alerts() == [f"Gateway {GW} has a different MAC address"]
    assert "192.168.1.66" in world.last().message and world.last().priority == 3
    assert "Suspicious" in world.last().message


def test_expected_takeover(world) -> None:
    world.on(catalogue.ARP_SPOOFING, expected_macs=["3c-22-fb-10-20-31"])
    world.cycle(0, [GW], arp=[arp(A, GW)])
    world.cycle(1, [GW], arp=[arp(B, GW)])
    assert world.alerts() == []


def test_gateway_memory_survives_switching_off_and_on(world) -> None:
    world.on(catalogue.ARP_SPOOFING)
    world.cycle(0, [GW], arp=[arp(A, GW)])
    world.off(catalogue.ARP_SPOOFING)
    world.on(catalogue.ARP_SPOOFING)
    world.cycle(1, [GW], arp=[arp(B, GW)])
    assert len(world.alerts()) == 1


def test_two_macs_claim_one_ip(world) -> None:
    world.on(catalogue.ARP_SPOOFING)
    world.cycle(0, arp=[arp(A, "192.168.1.20", interface="eth0"), arp(B, "192.168.1.20", interface="eth0")])
    assert world.alerts() == ["Two MAC addresses claim 192.168.1.20"]


def test_same_ip_on_two_networks_is_fine(world) -> None:
    world.on(catalogue.ARP_SPOOFING)
    world.cycle(0, arp=[arp(A, GW, interface="eth0"), arp(B, GW, interface="wlan0")])
    assert world.alerts() == []


@pytest.mark.parametrize(("back_after", "count"), [(2, 1), (30, 0)])
def test_ip_going_back_and_forth(world, back_after, count) -> None:
    world.on(catalogue.ARP_SPOOFING)
    world.cycle(0, arp=[arp(A, "192.168.1.20")])
    world.cycle(1, arp=[arp(B, "192.168.1.20")])
    assert world.alerts() == []  # one change is just DHCP
    world.cycle(1 + back_after, arp=[arp(A, "192.168.1.20")])
    assert len(world.alerts()) == count


def test_proxy_arp_is_not_a_conflict(world) -> None:
    world.on(catalogue.ARP_SPOOFING)
    proxy = arp(A, "10.0.0.1", other_addresses=[f"10.0.0.{i}" for i in range(2, 12)])
    world.cycle(0, arp=[proxy, arp(B, "10.0.0.5")])
    assert world.alerts() == []


# -- 4 evil twin -----------------------------------------------------------------------------------------------
def home(*macs: str) -> list[dict[str, Any]]:
    return [{"ssid": "Home", "aps": list(macs)}]


def network(bssid: str, auth: str = "WPA2-Personal", ssid: str = "Home") -> WifiNetwork:
    cipher = "None" if auth == "Open" else "CCMP"
    return WifiNetwork(ssid, bssid, "Infrastructure", auth, cipher, 80, -60.0, "", 6)


@pytest.mark.parametrize(
    ("auth", "cipher", "level"),
    [
        ("Open", "None", 0),
        ("Offen", "Keine", 0),
        ("Open", "WEP", 1),
        ("WEP", "WEP", 1),
        ("WPA-Personal", "TKIP", 2),
        ("OWE", "CCMP", 2),
        ("WPA1 WPA2", "WPA1 WPA2", 2),
        ("WPA/WPA2", "WPA/WPA2", 2),
        ("WPA2-Personal", "CCMP", 3),
        ("WPA2-Enterprise", "GCMP", 3),
        ("WPA2 WPA3", "WPA2 WPA3", 3),
        ("WPA3-Personal", "CCMP", 4),
        ("", "", None),
        (None, None, None),
    ],
)
def test_security_level(auth, cipher, level) -> None:
    assert security_level(auth, cipher) == level


def test_several_networks_each_with_their_own_access_points(world) -> None:
    world.on(catalogue.EVIL_TWIN, networks=[{"ssid": "Home", "aps": [A]}, {"ssid": "Guests", "aps": [B]}])
    world.cycle(0, wifi=[network(A), network(B, ssid="Guests")])
    assert world.alerts() == []
    world.cycle(1, wifi=[network(A, ssid="Guests")])  # trusted for Home only
    assert world.alerts() == ["Possible evil twin of Guests"]


@pytest.mark.parametrize("reported", ["<Hidden>", "", "\x00\x00\x00", "\\x00\\x00"])
def test_hidden_network_is_recognised_by_its_mac(world, reported) -> None:
    world.on(catalogue.EVIL_TWIN, networks=home(A))
    world.cycle(0, wifi=[network(A, ssid=reported), network(C, ssid=reported)])  # C is someone else's hidden one
    assert world.alerts() == []
    world.cycle(1, wifi=[network(B)])  # the hidden name announced openly by another access point
    assert world.alerts() == ["Possible evil twin of Home"]


def test_hidden_network_with_weaker_encryption(world) -> None:
    world.on(catalogue.EVIL_TWIN, networks=home(A))
    world.cycle(0, wifi=[network(A, ssid="<Hidden>")])
    world.cycle(1, wifi=[network(A, "Open", ssid="<Hidden>")])
    assert world.alerts() == ["Home appeared with weaker encryption"]


def test_emptying_the_mac_list_learns_again(world) -> None:
    world.on(catalogue.EVIL_TWIN, networks=home(A))
    world.cycle(0, wifi=[network(A)])
    world.on(catalogue.EVIL_TWIN, networks=home())
    world.cycle(1, wifi=[network(A), network(B)])
    world.cycle(2, wifi=[network(B)])
    assert world.alerts() == []


def test_same_name_twice_is_combined() -> None:
    option = next(o for o in catalogue.BY_KEY[catalogue.EVIL_TWIN].options if o.name == "networks")
    value = [{"ssid": "Home", "aps": [A.lower().replace(":", "-")]}, {"ssid": "Home", "aps": [A, B]}]
    assert option.clean(value) == [{"ssid": "Home", "aps": [A, B]}]


def test_unknown_access_point_with_my_name(world) -> None:
    world.on(catalogue.EVIL_TWIN, networks=home())
    world.cycle(0, wifi=[network(A)])
    world.cycle(1, wifi=[network(A), network(C, ssid="Neighbour")])
    assert world.alerts() == []
    world.cycle(2, wifi=[network(A), network(B, "Open")])
    assert world.alerts() == ["Possible evil twin of Home"]
    assert "weaker than your usual WPA2" in world.last().message


@pytest.mark.parametrize(("status", "count"), [("known", 0), ("network", 0), ("not_set", 1), ("suspicious", 1)])
def test_status_decides_about_a_second_access_point(world, status, count) -> None:
    world.on(catalogue.EVIL_TWIN, networks=home())
    world.cycle(0, wifi=[network(A)])
    world.device(B, device_type="wifi_ap", trust_status=status)
    world.cycle(1, wifi=[network(B)])
    assert len(world.alerts()) == count


def test_copied_bssid_with_weaker_encryption(world) -> None:
    world.on(catalogue.EVIL_TWIN, networks=home(), cooldown_minutes=0)
    world.cycle(0, wifi=[network(A)])
    world.cycle(1, wifi=[network(A), network(A, "Open")])
    world.cycle(2, wifi=[network(A), network(A, "Open")])
    assert world.alerts() == ["Home appeared with weaker encryption"]


def test_configured_access_points_replace_learning(world) -> None:
    world.on(catalogue.EVIL_TWIN, networks=home(A))
    world.cycle(0, wifi=[network(A), network(B)])
    assert world.alerts() == ["Possible evil twin of Home"]


def test_access_points_known_from_before_are_learned(world) -> None:
    world.device(B, device_type="wifi_ap", ssid="Home", authentication="WPA2-Personal", encryption="CCMP")
    world.seen(B, -600)
    world.on(catalogue.EVIL_TWIN, networks=home())
    world.cycle(0, wifi=[network(A)])
    world.cycle(1, wifi=[network(B)])
    assert world.alerts() == []


def test_network_name_is_required(world) -> None:
    with pytest.raises(ValueError, match="at least one network"):
        world.on(catalogue.EVIL_TWIN)


# -- 5 suspicious device visible -------------------------------------------------------------------------------
def test_suspicious_visible(world) -> None:
    world.device(A, device_name="Odd thing", trust_status="suspicious", ip_address="192.168.1.9")
    world.device(B, trust_status="known")
    world.collector(0, 120)
    world.on(catalogue.SUSPICIOUS_VISIBLE)
    world.seen(A, 0)
    world.seen(B, 0)
    world.cycle(0)
    assert world.alerts() == ["Suspicious device visible: Odd thing"]
    world.seen(A, 10)
    world.cycle(10)
    assert len(world.alerts()) == 1
    world.seen(A, 60)
    world.cycle(60)
    assert len(world.alerts()) == 2 and world.last().priority == 5


def test_suspicious_device_that_is_absent_is_quiet(world) -> None:
    world.device(A, trust_status="suspicious")
    world.seen(A, -30)
    world.on(catalogue.SUSPICIOUS_VISIBLE)
    world.cycle(0)
    assert world.alerts() == []


def test_names_as_in_the_table_with_mac_when_ambiguous(world) -> None:
    world.device(A, device_name="Camera", label="Porch", trust_status="suspicious")
    world.device(B, device_name="Camera")
    world.seen(A, 0)
    world.on(catalogue.SUSPICIOUS_VISIBLE)
    world.cycle(0)
    assert world.alerts() == [f"Suspicious device visible: Camera ({A})"]


# -- 6 and 7 nearby --------------------------------------------------------------------------------------------
def capture(world: World, minute: float, *names: str, protocols: int = 3, known_days: int = 0) -> NearbyCapture:
    found = NearbyCapture()
    found.protocols_started = protocols
    with get_session(world.engine) as session:
        for name in names:
            found.append({"identity": name})
            when = naive(at(minute))
            if row := session.get(NearbyDevice, name):
                row.last_seen = when
            else:
                first = when - timedelta(days=known_days)
                details = {"source": "Bluetooth", "name": name, "scan_count": 1}
                session.add(NearbyDevice(identity=name, first_seen=first, last_seen=when, **details))
    return found


def own_setting(world: World, identity: str, never: bool = False, channels: str = "toast") -> None:
    with get_session(world.engine) as session:
        values = {"notify_new": False, "notify_return": not never, "away_minutes": 5, "cooldown_minutes": 0}
        session.add(NearbyWatch(identity=identity, channels=channels, suppressed_count=0, **values))


def test_lingering(world) -> None:
    world.collector(0, 30)
    world.on(catalogue.NEARBY_LINGERS)
    for minute in range(20):
        world.cycle(minute, nearby=capture(world, minute, "Tag"))
    assert world.alerts() == ["Tag is lingering nearby"]


def test_keeps_coming_back(world) -> None:
    world.collector(0, 30)
    world.on(catalogue.NEARBY_LINGERS, linger_minutes=0)
    for minute in range(16):
        names = ["Tag"] if minute in (0, 6, 12) else []
        world.cycle(minute, nearby=capture(world, minute, *names))
    assert world.alerts() == ["Tag keeps coming back"]


def test_a_short_gap_or_failed_discovery_is_not_a_visit(world) -> None:
    world.collector(0, 30)
    world.on(catalogue.NEARBY_LINGERS, linger_minutes=0)
    for minute in range(16):
        names = ["Tag"] if minute % 2 == 0 else []
        world.cycle(minute, nearby=capture(world, minute, *names))
    for minute in range(16, 28):
        failed = minute % 6 != 0
        found = capture(world, minute, *([] if failed else ["Tag"]), protocols=0 if failed else 3)
        world.cycle(minute, nearby=found)
    assert world.alerts() == []


def test_partial_discovery_is_not_a_gap_between_visits(world) -> None:
    world.collector(0, 30)
    world.on(catalogue.NEARBY_LINGERS, linger_minutes=0)
    for minute in range(16):
        there = minute in (0, 6, 12)
        found = capture(world, minute, *(["Tag"] if there else []), protocols=3 if there else 2)
        world.cycle(minute, nearby=found)
    assert world.alerts() == []


@pytest.mark.parametrize("why", ["familiar", "never", "own", "ignored"])
def test_known_devices_may_linger(world, why) -> None:
    world.collector(0, 30)
    world.on(catalogue.NEARBY_LINGERS, ignore_names=["tag"] if why == "ignored" else [])
    if why in ("never", "own"):
        own_setting(world, "Tag", never=why == "never")
    for minute in range(20):
        found = capture(world, minute, "Tag", known_days=30 if why == "familiar" else 0)
        world.cycle(minute, nearby=found)
    assert world.alerts() == []


def test_watched_nearby_device_leaves_via_its_channels(world) -> None:
    world.collector(0, 40)
    own_setting(world, "Keys", channels="ntfy:keys")
    world.on(catalogue.NEARBY_LEAVES)
    world.cycle(0, nearby=capture(world, 0, "Keys", "Stranger"))
    for minute in range(1, 25):
        world.cycle(minute, nearby=capture(world, minute))
    assert world.alerts() == ["Keys has left"]
    assert world.last().channels == "ntfy:keys"


def test_any_nearby_device_can_be_followed_except_never(world) -> None:
    world.collector(0, 40)
    own_setting(world, "Muted", never=True)
    world.on(catalogue.NEARBY_LEAVES, scope="any")
    world.cycle(0, nearby=capture(world, 0, "Muted", "Stranger"))
    for minute in range(1, 25):
        world.cycle(minute, nearby=capture(world, minute))
    assert world.alerts() == ["Stranger has left"]


@pytest.mark.parametrize("problem", ["failed", "partial", "stopped"])
def test_no_leaving_while_discovery_did_not_look(world, problem) -> None:
    world.collector(0, 600)
    own_setting(world, "Keys")
    world.on(catalogue.NEARBY_LEAVES)
    world.cycle(0, nearby=capture(world, 0, "Keys"))
    if problem == "stopped":
        world.cycle(600, nearby=capture(world, 600))
    else:
        for minute in range(1, 30):
            world.cycle(minute, nearby=capture(world, minute, protocols=0 if problem == "failed" else 2))
    assert world.alerts() == []


# -- 8 scanner keeps failing -----------------------------------------------------------------------------------
def test_scanner_failing_and_recovering(world) -> None:
    world.on(catalogue.SCANNER_FAILING)
    for minute in range(5):
        world.cycle(minute, scanner_results={"ARP": 0}, scanner_failures={"ARP": "arp command not found"})
        assert len(world.alerts()) == (1 if minute >= 2 else 0)
    assert "arp command not found" in world.last().message
    world.cycle(5, scanner_results={"ARP": 4})
    assert world.alerts()[-1] == "ARP scanner works again"


def test_single_failures_and_quiet_networks_are_fine(world) -> None:
    world.on(catalogue.SCANNER_FAILING)
    for minute in range(12):
        failures = {"ARP": "timeout"} if minute % 3 else {}
        world.cycle(minute, scanner_results={"ARP": 0, "mDNS": 0}, scanner_failures=failures)
    assert world.alerts() == []


def test_ignored_scanner(world) -> None:
    world.on(catalogue.SCANNER_FAILING, failures=1, ignore=["wifi", "snmp"])
    world.cycle(0, scanner_failures={"WiFi": "no adapter", "Plugin snmp": "no subnet"})
    assert world.alerts() == []


def test_silent_scanner(world) -> None:
    world.on(catalogue.SCANNER_FAILING, silent_rounds=3)
    world.cycle(0, scanner_results={"mDNS": 5, "SSDP": 0})
    for minute in range(1, 5):
        world.cycle(minute, scanner_results={"mDNS": 0, "SSDP": 0})
    assert world.alerts() == ["mDNS scanner finds nothing"]


def test_failures_are_collected_per_scanner() -> None:
    def scanner() -> list:
        report_failure("no socket")
        return []

    def crashing() -> list:
        raise OSError("adapter gone")

    failures: dict[str, str] = {}
    assert main._run_scanner("mDNS", scanner, failures) == []
    assert main._run_scanner("WiFi", crashing, failures) == []
    assert failures == {"mDNS": "no socket", "WiFi": "OSError: adapter gone"}
    report_failure("nobody is collecting")
    with collect_failures() as reasons:
        pass
    assert reasons == []


@pytest.mark.parametrize("effect", [FileNotFoundError(), MagicMock(returncode=2, stdout="", stderr="")])
def test_arp_reports_failure_instead_of_an_empty_network(effect) -> None:
    from src.network_discovery import scan_arp_table

    kind = "side_effect" if isinstance(effect, Exception) else "return_value"
    with patch("src.network_discovery.subprocess.run", **{kind: effect}), collect_failures() as reasons:
        assert scan_arp_table() == []
    assert len(reasons) == 1


def test_wifi_without_backend_is_a_failure() -> None:
    from src import wifi_scanner

    with (
        patch("src.wifi_scanner._scan_linux_nmcli", side_effect=FileNotFoundError),
        patch("src.wifi_scanner._scan_linux_iw", side_effect=RuntimeError("no WiFi interface found")),
        collect_failures() as reasons,
    ):
        assert wifi_scanner._scan_linux_wifi_networks() == []
    assert "no WiFi interface found" in reasons[0]


def test_empty_iw_scan_is_not_a_failure() -> None:
    from src import wifi_scanner

    results = [
        MagicMock(returncode=0, stdout="Interface wlan0\n", stderr=""),
        MagicMock(returncode=0, stdout="", stderr=""),
    ]
    with (
        patch("src.wifi_scanner.subprocess.run", side_effect=results),
        patch("src.wifi_scanner._parse_iw_interfaces", return_value=["wlan0"]),
    ):
        assert wifi_scanner._scan_linux_iw() == []


# -- 9 ping ----------------------------------------------------------------------------------------------------
def pinged(rtt: float | None, mac: str = A, ip: str = GW) -> NetworkDevice:
    return arp(mac, ip, ping_attempts=1, ping_replies=int(rtt is not None), ping_rtt_ms=rtt)


def ping_series(world: World, values: list[float | None], start: int = 0, **options: Any) -> None:
    for index, rtt in enumerate(values):
        world.cycle(start + index, [GW], arp=[pinged(rtt)], **options)


def test_router_loss_jumps_and_recovers(world) -> None:
    world.on(catalogue.PING_DEGRADED, window=10, cooldown_minutes=0)
    ping_series(world, [5.0] * 20)
    assert world.alerts() == []
    ping_series(world, [None] * 5, start=20)
    assert world.alerts() == [f"Ping got worse: Router {GW}"]
    assert "loss is" in world.last().message
    ping_series(world, [5.0] * 15, start=25)
    assert world.alerts()[-1] == f"Ping is back to normal: Router {GW}"
    assert len(world.alerts()) == 2


def test_latency_jump(world) -> None:
    world.on(catalogue.PING_DEGRADED, window=10)
    ping_series(world, [10.0] * 20 + [200.0] * 5)
    assert len(world.alerts()) == 1 and "latency is 200 ms (usually 10 ms)" in world.last().message


@pytest.mark.parametrize(
    "values",
    [
        [1.0] * 20 + [4.0] * 10,  # several times slower, but only milliseconds
        [100.0] * 20 + [170.0] * 10,  # slower by much, but not several times
        [5.0] * 20 + [None] + [5.0] * 9,  # one lost ping
        [None, 5.0] * 20,  # always lossy
        [None] * 10,  # no history yet
    ],
)
def test_ping_noise_is_ignored(world, values) -> None:
    world.on(catalogue.PING_DEGRADED, window=10)
    ping_series(world, values)
    assert world.alerts() == []


def test_router_missing_from_arp_counts_as_loss_unless_arp_failed(world) -> None:
    world.on(catalogue.PING_DEGRADED, window=10)
    ping_series(world, [5.0] * 20)
    for minute in range(20, 26):
        world.cycle(minute, [GW], scanner_failures={"ARP": "broken"})
    assert world.alerts() == []
    for minute in range(26, 32):
        world.cycle(minute, [GW])
    assert len(world.alerts()) == 1


def test_watched_device_only(world) -> None:
    world.device(B, device_name="Tablet")
    world.device(C, device_name="Other")
    with get_session(world.engine) as session:
        session.add(PresenceWatch(mac_address=B, leave_notified=False, suppressed_count=0))
    world.on(catalogue.PING_DEGRADED, window=10)
    for minute in range(26):
        rtt = 5.0 if minute < 20 else None
        world.cycle(minute, arp=[pinged(rtt, B, "192.168.1.30"), pinged(rtt, C, "192.168.1.31")])
    assert world.alerts() == ["Ping got worse: Tablet"]


# -- end to end ------------------------------------------------------------------------------------------------
def test_scan_and_inbound_alerts_to_a_fake_ntfy_server(world) -> None:
    received: list[dict[str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args: object) -> None:
            pass

    config = AppConfig()
    config.metrics.enabled = False
    config.port_scan.enabled = True
    config.port_scan.ports = [22, 23]
    long_ago = datetime.now(UTC) - timedelta(days=2)
    world.device(B, open_ports="22/ssh", quick_port_scan_at=long_ago, ip_address="192.168.1.20")
    world.device("02:00:00:00:00:EE", device_type="bluetooth", trust_status="suspicious")
    with get_session(world.engine) as session:
        save_general(session, True, "ntfy:test-only", None)
    options: dict[str, dict[str, Any]] = {
        catalogue.EVIL_TWIN: {"networks": home()},
        catalogue.NEARBY_LINGERS: {"linger_minutes": 0, "visits": 1},
        catalogue.NEARBY_LEAVES: {"scope": "any", "leave_minutes": 1},
        catalogue.SCANNER_FAILING: {"failures": 2},
        catalogue.PING_DEGRADED: {"window": 5},
    }
    keys = {
        catalogue.NEW_PORT,
        catalogue.INBOUND,
        catalogue.UNKNOWN_JOINS,
        catalogue.ARP_SPOOFING,
        catalogue.EVIL_TWIN,
        catalogue.SUSPICIOUS_VISIBLE,
        catalogue.NEARBY_LINGERS,
        catalogue.NEARBY_LEAVES,
        catalogue.SCANNER_FAILING,
        catalogue.PING_DEGRADED,
    }
    for key in keys:
        world.on(key, **options.get(key, {}))

    start = datetime.now(UTC)

    def run(step: int, data: main._ScanData) -> None:
        facts = main._cycle_facts

        def cycle_facts(cfg, scan, started):
            made = facts(cfg, scan, started)
            made.finished = start + timedelta(minutes=step)
            made.gateways = [GW]
            return made

        whitelist = MagicMock()
        whitelist.is_known.return_value = False
        whitelist.get_entry.return_value = None
        with (
            patch("src.main._execute_all_scanners", return_value=data),
            patch("src.main._cycle_facts", side_effect=cycle_facts),
            patch("src.main._collect_identification", return_value={}),
            patch("src.main._apply_identification"),
            patch("src.main._display_results"),
            patch("src.main.web_port_scan.retry_pending"),
            patch("src.main.scan_host_ports", return_value=[OpenPort(22, "ssh"), OpenPort(23, "telnet")]),
        ):
            main._run_single_scan(world.engine, config, whitelist, MagicMock(), MagicMock(), None)

    for step in range(16):
        data = main._ScanData()
        router = pinged(5.0 if step < 11 else None, A if step < 15 else "3C:22:FB:10:20:99")
        data.arp_devices = [router]
        if step >= 1:
            data.arp_devices.append(arp(B, "192.168.1.20"))
            data.arp_devices.append(arp(C, "192.168.1.77"))
        data.wifi_networks = [network("3C:22:FB:00:00:01")]
        if step >= 2:
            data.wifi_networks.append(network("3C:22:FB:00:00:02", "Open"))
        if step == 3:
            from src.bluetooth_scanner import BluetoothDevice

            with patch("src.bluetooth_scanner.lookup_vendor", return_value=None):
                # stamped during the cycle, as the real scanner does
                during = datetime.now(UTC) + timedelta(seconds=30)
                tag = BluetoothDevice(mac_address="02:00:00:00:00:EE", device_name="Odd tag", scan_time=during)
                data.bt_devices = [tag]
        found = NearbyCapture()
        found.protocols_started = 3
        if step < 4:
            row = {"identity": "a" * 64, "source": "Bluetooth", "name": "Tag", "address": None}
            found.append({**row, "manufacturer": None, "model": None})
        data.nearby_devices = found
        data.scanner_results = {"mDNS": 0}
        data.scanner_failures = {"mDNS": "no socket"}
        run(step, data)

    facts = CycleFacts(
        start, start, config, inbound=[("scan|192.0.2.1", "Possible port scan", "Ten ports in one minute")]
    )
    evaluate_events(world.engine, facts, only=catalogue.INBOUND)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        config.notifications.ntfy_server = f"http://127.0.0.1:{server.server_port}"
        deliver_pending(world.engine, config)
    finally:
        server.shutdown()
        server.server_close()
    with get_session(world.engine) as session:
        kinds = {row.kind for row in session.query(Notification).filter(Notification.kind.startswith("alert_"))}
        count = session.query(Notification).filter(Notification.kind.startswith("alert_")).count()
    assert kinds == {catalogue.BY_KEY[key].kind for key in keys}
    assert len(received) == count
    assert any("Possible port scan" in item["title"] for item in received)
    assert {item["topic"] for item in received} == {"test-only"}
    assert max(item["priority"] for item in received) == 5


# -- API and page ----------------------------------------------------------------------------------------------
@pytest.fixture
def client(in_memory_engine) -> Generator[TestClient]:
    def database():
        with get_session(in_memory_engine) as session:
            yield session

    set_engine(in_memory_engine)
    app.dependency_overrides[get_db] = database
    with (
        patch("src.api.is_auth_enabled", return_value=False),
        patch("src.api._notification_config", return_value=AppConfig()),
    ):
        client = TestClient(app, base_url="http://localhost")
        client.get("/alerts")
        client.headers["X-CSRFToken"] = client.cookies.get("csrftoken", "")
        yield client
    app.dependency_overrides.clear()
    set_engine(None)


def test_all_alerts_start_off(client) -> None:
    listed = client.get("/api/v1/alerts").json()
    assert listed["enabled"] is True and len(listed["alerts"]) == len(catalogue.SPECS)
    assert not any(item["enabled"] for item in listed["alerts"])
    page = client.get("/alerts").text
    assert all(spec.title in page for spec in catalogue.SPECS)


@pytest.mark.parametrize("key", list(catalogue.BY_KEY))
def test_each_alert_switches_on_and_off(client, key) -> None:
    url = f"/api/v1/alerts/events/{key}"
    options = {"networks": home()} if key == catalogue.EVIL_TWIN else {}
    assert client.put(url, json={"enabled": True, "options": options}).json()["enabled"] is True
    assert client.put(url, json={"enabled": False}).json()["enabled"] is False


def test_options_and_own_channels(client) -> None:
    url = "/api/v1/alerts/events/new_port"
    body = {"options": {"risky_ports": ["23", 3389], "priority": 5}, "channels": ["ntfy"], "ntfy_topic": "ports"}
    saved = client.put(url, json=body).json()
    assert saved["options"]["risky_ports"] == [23, 3389] and saved["options"]["priority"] == 5
    assert saved["own_channels"] == {"channels": ["ntfy"], "ntfy_topic": "ports"}
    assert client.put(url, json={"enabled": True}).json()["own_channels"] == saved["own_channels"]
    assert client.put(url, json={"channels": []}).json()["own_channels"] is None


@pytest.mark.parametrize(
    ("key", "body"),
    [
        ("new_port", {"options": {"rescan_hours": -1}}),
        ("new_port", {"options": {"rescan_hours": "5"}}),
        ("new_port", {"options": {"risky_ports": [70000]}}),
        ("new_port", {"options": {"no_such_option": 1}}),
        ("new_port", {"options": {"priority": 9}}),
        ("new_port", {"options": {"priority": True}}),
        ("new_port", {"options": {"only_risky": "yes"}}),
        ("new_port", {"channels": ["ntfy"]}),
        ("new_port", {"enabled": "maybe"}),
        ("arp_spoofing", {"options": {"expected_macs": ["not a mac"]}}),
        ("unknown_joins", {"options": {"statuses": ["nonsense"]}}),
        ("evil_twin", {"enabled": True}),
        ("evil_twin", {"options": {"networks": [{"ssid": "x" * 33, "aps": []}]}}),
        ("evil_twin", {"options": {"networks": [{"ssid": "", "aps": [A]}]}}),
        ("evil_twin", {"options": {"networks": [{"ssid": "<Hidden>", "aps": [A]}]}}),
        ("evil_twin", {"options": {"networks": [{"ssid": "Home", "aps": ["nonsense"]}]}}),
        ("evil_twin", {"options": {"networks": ["Home"]}}),
    ],
)
def test_invalid_alert_settings(client, key, body) -> None:
    assert client.put(f"/api/v1/alerts/events/{key}", json=body).status_code == 422


def test_access_points_to_choose_from(client, in_memory_engine) -> None:
    world = World(in_memory_engine)
    secured = {"authentication": "WPA2-Personal", "encryption": "CCMP"}
    world.device(A, device_type="wifi_ap", ssid="Home", vendor="AVM", channel=6, **secured)
    world.device(B, device_type="wifi_ap", ssid="<Hidden>")
    world.device(C, device_type="wifi_client", ssid="Home")
    world.seen(A, 0)
    found = client.get("/api/v1/wifi/access-points").json()["access_points"]
    assert [item["mac_address"] for item in found] == [A, B]
    assert (found[0]["ssid"], found[0]["security"], found[0]["hidden"]) == ("Home", "WPA2", False)
    assert found[0]["last_seen"].startswith("2026-12-16T08:00:00")
    assert (found[1]["ssid"], found[1]["hidden"], found[1]["last_seen"]) == (None, True, None)


def test_unknown_alert(client) -> None:
    assert client.put("/api/v1/alerts/events/nothing", json={}).status_code == 404
    assert client.delete("/api/v1/alerts/events/nothing/memory").status_code == 404


def test_master_switch_and_default_channels(client) -> None:
    body = {"enabled": False, "channels": ["toast", "ntfy"], "ntfy_topic": "all-alerts"}
    assert client.put("/api/v1/alerts/settings", json=body).status_code == 200
    listed = client.get("/api/v1/alerts").json()
    assert listed["enabled"] is False and listed["default_channels"]["ntfy_topic"] == "all-alerts"
    assert "Paused" in client.get("/alerts").text


def test_test_alert(client) -> None:
    with patch("src.notification_channels._post_json", return_value=200) as post:
        body = {"channels": ["ntfy"], "ntfy_topic": "try-it"}
        result = client.post("/api/v1/alerts/events/arp_spoofing/test", json=body).json()
    assert result["results"] == {"ntfy:try-it": "sent (HTTP 200)"}
    assert post.call_args.args[1]["priority"] == 5


def test_forget(client, in_memory_engine) -> None:
    world = World(in_memory_engine)
    world.on(catalogue.ARP_SPOOFING)
    world.cycle(0, [GW], arp=[arp(A, GW)])
    assert A in client.get("/alerts").text
    assert client.delete("/api/v1/alerts/events/arp_spoofing/memory").status_code == 200
    with get_session(in_memory_engine) as session:
        assert session.query(EventState).count() == 0


def test_recent_alerts_are_escaped(client, in_memory_engine) -> None:
    with get_session(in_memory_engine) as session:
        fields = {"batch_id": "x", "kind": "alert_new_port", "title": "<b>bad</b>", "channels": "toast"}
        message = "<script>x()</script> at {t:2026-12-16T08:00:00+00:00}"
        session.add(Notification(created_at=datetime(2026, 12, 16, 8), message=message, **fields))
    page = client.get("/alerts").text
    assert "<b>bad</b>" not in page and "<script>x()" not in page
    assert '<time class="local-time" datetime="2026-12-16T08:00:00+00:00"' in page


def test_security_sources(world: World, monkeypatch):
    from collections import deque
    from types import SimpleNamespace

    from src import security_feed as feed
    from src.events.security import dashboard, import_log
    from src.routers.asus_status import client_usage

    options = {"listen_ip": ["10.0.0.2"], "asus_ip": [GW], "nas_ip": ["10.0.0.3"]}
    with pytest.raises(ValueError, match="distinct"):
        feed.settings({**options, "nas_ip": [GW]})
    with pytest.raises(ValueError, match="private"):
        feed.settings({**options, "asus_ip": ["0.0.0.0"]})
    monkeypatch.setattr(feed, "_settings", feed.settings(options))
    for attr in ("_records", "_frames"):
        monkeypatch.setattr(feed, attr, deque())
    monkeypatch.setattr(feed, "_status", {})
    world.on(catalogue.SECURITY, **options)
    monkeypatch.setattr(feed, "_preview", deque(maxlen=200))
    before = feed.status()
    feed.ingest("10.0.0.5", "IPS attack detected")
    assert feed.status() == before
    assert not feed._records and not feed.preview()
    feed.ingest(GW, "private-user PROTO=TCP SRC=192.0.2.1 DST=192.0.2.2 SPT=1234 DPT=5432")
    [entry] = feed.preview()
    assert entry["source"] == "192.0.2.1:1234" and entry["destination"] == "192.0.2.2:5432"
    assert entry["protocol"] == "TCP" and entry["kind"] == "Other" and "private-user" not in str(entry)
    feed.ingest(GW, f"wlceventd: eth4: Deauth_ind {A}, reason: 4, rssi:-72 private-name")
    assert feed.preview()[0]["detail"] == f"eth4 · {A} · -72 dBm · reason 4"
    assert feed.preview()[0]["kind"] == "Wi-Fi deauthentication"
    feed.ingest(GW, "kernel: wl_cfg80211_send_action_frame : Failed to send Action Frame(retry 6)")
    assert feed.preview()[0]["kind"] == "Wi-Fi action frame failed"
    feed.ingest(GW, "DHCPACK private-name")
    assert feed.preview()[0]["kind"] == "DHCP ack"
    assert not feed._records and "private-name" not in str(feed.preview())
    message = "10.0.0.3 Failed login from [10.0.0.4] secret"
    for sender in (GW, "10.0.0.3"):
        for _ in range(2):
            feed.ingest(sender, message)
    world.cycle(0, security_tick=True)
    assert not world.alerts()
    for sender in (GW, "10.0.0.3"):
        feed.ingest(sender, message)
    for i in range(5):
        feed.ingest(GW, f"DROP SRC=10.0.0.4 DST=10.0.1.{i}")
    for _ in range(12):
        feed.observe(SimpleNamespace(type=0, subtype=12, FCfield=0, addr3=A), 100)
    world.cycle(0.5, security_tick=True)
    assert len(world.alerts()) == 5
    assert any("Related security" in title for title in world.alerts())
    assert feed.snapshot()[:2] == ([], [])
    assert client_usage({A: {"rx_bytes": 123, "tx_bytes": 456}})
    with get_session(world.engine) as session:
        for count in (1, 0):
            assert import_log(session, "Synology", message, T0) == count
        assert import_log(session, "AiProtection", "2026-03-04 15:10:30,high,10.0.0.4", T0) == 1
        view = dashboard(session)
        assert len(view["observations"]) == 4
        assert "secret" not in str(view["imports"])
        assert view["imports"][1]["actor"] == "10.0.0.4"


def test_syslog_capacity_and_resume(monkeypatch):
    from collections import deque

    from src import security_feed as feed

    monkeypatch.setattr(feed, "_preview", deque(maxlen=200))
    monkeypatch.setattr(feed, "_settings", ("10.0.0.2", GW, ""))
    monkeypatch.setattr(feed, "_records", deque())
    monkeypatch.setattr(feed, "_status", {})
    feed.resize_preview(20000)
    line = "DROP SRC=192.0.2.1 DST=192.0.2.2 PROTO=TCP SPT=5511 DPT=44340 "
    feed.ingest(GW, line + "SYN")
    [first], limit, resumed = feed.updates("")
    assert first["candidate"] == "yes" and limit == 20000 and not resumed
    feed.ingest(GW, line + "ACK")
    [second], _, resumed = feed.updates(first["id"])
    assert resumed and "candidate" not in second
    feed.resize_preview(1)
    assert feed.updates(first["id"]) == ([second], 1, False)
    assert feed.updates(second["id"]) == ([], 1, True)
    with pytest.raises(ValueError, match="capacity"):
        feed.resize_preview(0)


def test_firewall_digest_across_sources(world, monkeypatch):
    from src import security_feed as feed

    world.on(catalogue.SECURITY, blocks=2)
    records = []
    monkeypatch.setattr(feed, "snapshot", lambda: (records.copy(), [], {}))
    for minute in [0, 60]:
        records[:] = [(1.0, "ASUS", "Firewall block", f"192.0.2.{minute + 1}", GW)] * 2
        world.cycle(minute, security_tick=True)
    assert not world.alerts()
    records[:] = [(2.0, "ASUS", "Failed login", GW, GW)] * 3
    world.cycle(75, security_tick=True)
    assert world.alerts() == ["Failed login · ASUS"]
    records.clear()
    world.cycle(1440, security_tick=True)
    world.cycle(1450, security_tick=True)
    assert world.alerts()[-1] == "Firewall block summary"
    assert len(world.alerts()) == 2
    assert "192.0.2.61" in world.last().message
    world.on(catalogue.SECURITY, block_digest_hours=0)
    records[:] = [(1.0, "ASUS", "Firewall block", GW, GW)] * 2
    world.cycle(1460, security_tick=True)
    assert world.alerts()[-1] == "Firewall block · ASUS"


def test_long_return_only_after_enabling_and_observed_absence(world):
    world.device(A, device_name="Desk radio")
    world.device(B)
    world.seen(A, -50000)
    world.seen(A, -20160)
    world.on(catalogue.LONG_RETURN)
    world.collector(-50000, 0)
    world.cycle(0)
    assert not world.alerts()
    world.seen(A, 0)
    world.seen(B, 0)
    world.cycle(0)
    world.cycle(1)
    assert world.alerts() == ["Desk radio is back after a long absence"]
    with get_session(world.engine) as session:
        assert not session.query(PresenceWatch).count()
        assert session.query(Notification).one().mac_address == A


def test_return_does_not_count_downtime_or_replay_while_paused(world):
    world.device(A)
    world.on(catalogue.LONG_RETURN, away_days=1)
    world.seen(A, -50000)
    world.seen(A, 0)
    world.collector(-100, 0)
    world.cycle(0)
    with get_session(world.engine) as session:
        save_general(session, False, "toast", None)
    world.seen(A, 1500)
    world.collector(-100, 1500)
    with get_session(world.engine) as session:
        save_general(session, True, "toast", None)
    world.cycle(1500)
    assert not world.alerts()


def test_return_creates_real_expiring_watch_for_matching_devices(world):
    from src.notifications import evaluate_notifications

    for mac in (A, B, C):
        world.device(
            mac, device_name="Desk radio" if mac == A else None, trust_status="server" if mac != C else "not_set"
        )
        world.seen(mac, -1440)
    world.on(catalogue.LONG_RETURN, away_days=1, follow=True, statuses=["server"], macs=[A, C])
    world.collector(-1440, 0)
    for mac in (A, B, C):
        world.seen(mac, 0)
    world.cycle(0)
    assert world.alerts() == ["Desk radio is back after a long absence"]
    with get_session(world.engine) as session:
        watch = session.query(PresenceWatch).one()
        assert watch.mac_address == A and watch.automatic_until == naive(at(30 * 1440))
        assert watch.cooldown_minutes == 0 and watch.notify_leave and watch.notify_arrive
        assert not evaluate_notifications(session, at(0))
    world.collector(-1440, 6)
    with get_session(world.engine) as session:
        assert [n.kind for n in evaluate_notifications(session, at(6))] == ["left"]
    world.seen(A, 7)
    world.collector(-1440, 7)
    with get_session(world.engine) as session:
        assert [n.kind for n in evaluate_notifications(session, at(7))] == ["arrived"]
    world.collector(-1440, 30 * 1440)
    with get_session(world.engine) as session:
        assert not evaluate_notifications(session, at(30 * 1440))
        assert not session.query(PresenceWatch).count()


def test_manual_watch_survives_follow_up_and_rule_removal(world):
    world.on(catalogue.LONG_RETURN, away_days=1, follow=True, follow_days=3, change_minutes=8)
    for mac in (A, B):
        world.device(mac)
        world.seen(mac, -1440)
        world.seen(mac, 0)
    world.collector(-1440, 0)
    with get_session(world.engine) as session:
        session.add(PresenceWatch(mac_address=B, notify_arrive=True, channels="toast", cooldown_minutes=17))
    world.cycle(0)
    with get_session(world.engine) as session:
        watch = session.query(PresenceWatch).filter_by(mac_address=A).one()
        assert watch.leave_after_minutes == watch.arrive_after_minutes == 8
        assert watch.automatic_until == naive(at(3 * 1440))
    world.off(catalogue.LONG_RETURN)
    with get_session(world.engine) as session:
        existing = session.query(PresenceWatch).one()
        assert existing.mac_address == B and existing.cooldown_minutes == 17
        assert existing.automatic_until is None


def test_arp_sample_announcement_burst_and_persistent_history(world):
    from types import SimpleNamespace

    from src.arp_sample import Sample
    from src.events.arp import history

    world.on(catalogue.ARP_SPOOFING)
    sample = Sample("Sampled eth0")
    for _ in range(5):
        sample.observe({"ARP": SimpleNamespace(op=1, psrc=GW, pdst=GW, hwsrc=A)}, "eth0")
    world.cycle(0, [GW], arp_sample=sample)
    assert world.last().priority == 5
    assert "announced 5 times" in world.last().message
    with get_session(world.engine) as session:
        row = history(session)["rows"][-1]
        assert row["level"] == "Critical" and row["scope"] == f"eth0@{GW}"
        assert "announcement" in row["evidence"]


def test_arp_stale_does_not_replace_gateway_and_direct_reply_escalates(world):
    from src.arp_sample import Sample

    world.on(catalogue.ARP_SPOOFING)
    world.cycle(0, [GW], arp=[arp(A, GW, interface="eth0")])
    world.cycle(1, [GW], arp=[arp(B, GW, interface="eth0", arp_cache_state="stale")])
    assert not world.alerts()
    sample = Sample()
    sample.replies["eth0", GW, B] = 1
    world.cycle(2, [GW], arp_sample=sample)
    assert world.last().priority == 5 and "ARP reply" in world.last().message
    assert A in world.last().message


def test_arp_trust_scoped_to_interface_and_gateway(world):
    world.on(catalogue.ARP_SPOOFING, gateway_trust=[f"eth0@{GW}={A}", f"eth0@{GW}={B}"])
    for interface in ("eth0", "eth1"):
        world.cycle(0, [GW], arp=[arp(A, GW, interface=interface)])
        world.cycle(1, [GW], arp=[arp(B, GW, interface=interface)])
    assert len(world.alerts()) == 1 and "eth1" in world.last().message
    world.cycle(2, [GW], arp=[arp(C, GW, interface="eth0")])
    assert world.last().priority == 5 and "eth0" in world.last().message
    with pytest.raises(ValueError, match="gateway"):
        world.on(catalogue.ARP_SPOOFING, gateway_trust=["invalid"])


def test_arp_latest_snapshot_and_untrusted_claimant(world):
    world.on(catalogue.ARP_SPOOFING, gateway_trust=[f"eth0@{GW}={A}"])
    combined = [arp(A, GW, interface="eth0"), arp(B, GW, interface="eth0")]
    world.cycle(0, [GW], arp=combined, arp_snapshot=combined[:1])
    assert not world.alerts()
    world.cycle(1, [GW], arp=combined, arp_snapshot=combined)
    assert world.last().priority == 5 and B in world.last().message
    assert "Untrusted gateway" in world.last().title


def test_arp_mesh_node_and_reboot_use_recorded_router_context(world):
    from src.config import RouterConfig
    from src.models import ConnectivityPeriod, LineSample

    world.config.routers = [RouterConfig(type="asuswrt", url=f"https://{GW}", name="Demo")]
    world.on(catalogue.ARP_SPOOFING)
    world.cycle(0, [GW], arp=[arp(A, GW)])
    with get_session(world.engine) as session:
        session.add(
            LineSample(at=naive(at(1)), router="Demo", uptime=15, ethernet_ports={f"{B}/LAN 1": {"node": "Kitchen"}})
        )
        session.add(
            ConnectivityPeriod(started_at=naive(at(0)), checked_at=naive(at(1)), readings={"Router": None}, checks=2)
        )
    world.cycle(2, [GW], arp=[arp(B, GW)])
    assert world.last().priority == 1 and "AiMesh Kitchen" in world.last().message
    assert "reboot" in world.last().message and "reachability loss" in world.last().message
    world.cycle(3, [GW], arp=[arp(C, GW)])
    assert world.last().priority == 3


def test_arp_sample_only_when_enabled(world):
    from src.arp_sample import sampling

    with patch("src.arp_sample._listen") as listen:
        with sampling(world.engine, True):
            pass
        listen.assert_not_called()
        world.on(catalogue.ARP_SPOOFING)
        with sampling(world.engine, True):
            pass
        listen.assert_called_once()
        world.on(catalogue.ARP_SPOOFING, sample=False)
        with sampling(world.engine, True):
            pass
        listen.assert_called_once()


def test_adapter_scope_after_renewal_and_two_interfaces(world):
    from src.adapters import windows_adapter
    from src.arp_sample import Sample
    from src.network_discovery import _parse_arp_output

    def link(ip, ident):
        return windows_adapter(
            {
                "address": ip,
                "id": ident,
                "name": ident,
                "mask": "255.255.255.0",
                "mac": "001122334455",
                "gateways": [GW],
            }
        )

    old = link("192.168.1.2", "nic")
    renewed = link("192.168.1.3", "nic")
    second = link("192.168.1.4", "other")
    assert old["scope"] == renewed["scope"] != second["scope"]
    world.on(catalogue.ARP_SPOOFING, gateway_trust=[f"{old['scope']}@{GW}={A}"])
    links = {i["address"]: i for i in [renewed, second]}
    entries = _parse_arp_output("".join(f"Interface: {ip} --- 0x4\n {GW} {B} dynamic\n" for ip in links))
    assert len(entries) == 2
    world.cycle(0, [GW], arp=entries, arp_sample=Sample(links=links))
    assert len(world.alerts()) == 1 and world.last().priority == 5
    assert "nic" in world.last().message


def test_internet_quality_alert_and_recovery(world):
    from src.link_quality import save_quality

    world.on(catalogue.LINK_QUALITY, minutes=1)
    for minute, values in enumerate(([None, 200, 300, None, 200, 300], [5] * 6), 1):
        with get_session(world.engine) as session:
            for i, ms in enumerate(values):
                save_quality(
                    session, naive(at(minute)) - timedelta(seconds=50 - i * 10), {"Google": 10}, {"Google": ms}
                )
        world.cycle(minute)
        if minute == 1:
            assert all(s in world.last().message for s in ("loss", "mean", "jitter"))
    assert world.alerts() == ["Internet quality degraded · Google", "Internet quality recovered · Google"]
