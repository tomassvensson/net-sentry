"""The collector's identifier: what is asked when, and how evidence reaches the device rows."""

from __future__ import annotations

import json
from unittest.mock import patch

import pytest

from src.config import AppConfig, IdentificationConfig, RouterConfig
from src.dns_probe import MdnsIdentity
from src.identification import Identifier, Target
from src.identity import Evidence
from src.models import Device
from src.network_discovery import NetworkDevice
from src.routers import RouterClient, RouterError

PHONE = Target("02:AA:BB:CC:DD:01", "192.168.178.30")
LAPTOP = Target("02:AA:BB:CC:DD:02", "192.168.178.31")


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def _config(**ident) -> AppConfig:
    config = AppConfig()
    defaults = {"dhcp_listen": False, "wsd": False, "dns_servers": ["192.168.178.1"]}
    config.identification = IdentificationConfig(**{**defaults, **ident})
    return config


@pytest.fixture
def probes():
    with (
        patch("src.identification.router_dns_name", return_value="pixel-7.fritz.box") as dns,
        patch("src.identification.mdns_identity", return_value=MdnsIdentity(hostname="Toms-iPhone")) as mdns,
        patch("src.identification.llmnr_name", return_value=None) as llmnr,
    ):
        yield dns, mdns, llmnr


def test_each_device_is_asked_once_per_reprobe_interval(probes):
    dns, mdns, llmnr = probes
    clock = Clock()
    identifier = Identifier(_config(reprobe_minutes=30), clock)
    evidence = identifier.collect([PHONE, LAPTOP])
    assert {item.source for item in evidence[PHONE.mac]} == {"dns", "mdns"}
    assert evidence[PHONE.mac][0].name in {"pixel-7", "Toms-iPhone"}
    assert dns.call_count == mdns.call_count == llmnr.call_count == 2
    clock.now += 29 * 60
    assert identifier.collect([PHONE, LAPTOP]) == {}
    clock.now += 2 * 60
    identifier.collect([PHONE])
    assert dns.call_count == 3


def test_disabled_lookups_and_non_local_addresses_are_skipped(probes):
    dns, mdns, llmnr = probes
    identifier = Identifier(_config(router_dns=False, llmnr=False), Clock())
    identifier.collect([Target("02:AA:BB:CC:DD:09", "8.8.8.8"), PHONE])
    assert dns.call_count == llmnr.call_count == 0
    assert mdns.call_count == 1


def test_router_dns_is_not_asked_about_itself(probes):
    dns, _, _ = probes
    Identifier(_config(), Clock()).collect([Target("02:AA:BB:CC:DD:0A", "192.168.178.1")])
    assert dns.call_count == 0


def test_default_gateway_is_the_dns_server_when_none_configured(probes):
    with patch("src.identification.discover_default_gateways", return_value=["192.168.50.1"]) as gateways:
        identifier = Identifier(_config(dns_servers=[]), Clock())
        assert identifier.dns_servers() == ["192.168.50.1"]
        assert identifier.dns_servers() == ["192.168.50.1"]
    assert gateways.call_count == 1


def test_routers_are_polled_every_ten_minutes_and_errors_are_contained(probes):
    config = _config(router_dns=False, mdns_unicast=False, llmnr=False)
    config.routers = [
        RouterConfig(type="fritzbox", url="http://192.168.178.1:49000"),
        RouterConfig(type="asuswrt", url="https://192.168.50.1:8443"),
    ]
    client = RouterClient(PHONE.mac, PHONE.ip, "Annas Handy", True, "Wi-Fi", None, "FRITZ!Box")
    clock = Clock()
    with patch("src.routers.fetch_router_clients", side_effect=[[client], RouterError("login failed")] * 2) as fetch:
        identifier = Identifier(config, clock)
        first = identifier.collect([PHONE])
        assert first[PHONE.mac][0].source == "router"
        assert first[PHONE.mac][0].name == "Annas Handy"
        clock.now += 5 * 60
        assert identifier.collect([PHONE])[PHONE.mac][0].name == "Annas Handy"  # cached between polls
        assert fetch.call_count == 2
        clock.now += 6 * 60
        identifier.collect([PHONE])
        assert fetch.call_count == 4


def test_dhcp_and_wsd_evidence_are_collected():
    config = _config(router_dns=False, mdns_unicast=False, llmnr=False, wsd=True)
    identifier = Identifier(config, Clock())

    class FakeListener:
        error = None

        def snapshot(self):
            from src.dhcp_listener import DhcpObservation

            return {LAPTOP.mac: DhcpObservation(LAPTOP.mac, hostname="anna-laptop", vendor_class="MSFT 5.0")}

    identifier._dhcp = FakeListener()
    wsd = {PHONE.ip: Evidence("wsd", name="PRINTER-1", category="printer"), "10.9.9.9": Evidence("wsd", name="x")}
    with patch("src.wsd_scanner.discover_wsd_evidence", return_value=wsd):
        evidence = identifier.collect([PHONE, LAPTOP])
    assert evidence[LAPTOP.mac][0].source == "dhcp"
    assert evidence[LAPTOP.mac][0].os == "Windows"
    assert evidence[PHONE.mac][0].name == "PRINTER-1"
    assert len(evidence) == 2  # the unknown IP is ignored


def test_collector_applies_evidence_to_devices(db_session):
    from src.main import _apply_identification, _collect_identification, _ScanData

    db_session.add(
        Device(mac_address=PHONE.mac, device_type="network", ip_address=PHONE.ip, open_ports="62078/62078", ping_ttl=64)
    )
    db_session.add(Device(mac_address=LAPTOP.mac, device_type="network", ip_address=LAPTOP.ip, category="computer"))
    db_session.flush()
    data = _ScanData()
    data.arp_devices = [
        NetworkDevice(PHONE.ip, PHONE.mac),
        NetworkDevice(LAPTOP.ip, LAPTOP.mac, hostname="anna-pc.lan"),
    ]
    data.netbios_names = {LAPTOP.ip: "ANNA-PC"}

    class FakeIdentifier:
        def collect(self, targets):
            assert {t.mac for t in targets} == {PHONE.mac, LAPTOP.mac}
            return {PHONE.mac: [Evidence("mdns", name="Anna’s iPhone", model="iPhone (iPhone15,2)", os="iOS")]}

    with patch("src.identification.get_identifier", return_value=FakeIdentifier()):
        _apply_identification(db_session, _collect_identification(AppConfig(), data), data, {})
    phone = db_session.query(Device).filter_by(mac_address=PHONE.mac).one()
    assert (phone.device_name, phone.os_guess, phone.vendor, phone.category) == (
        "Anna’s iPhone",
        "iOS",
        "Apple",
        "mobile",
    )
    assert set(json.loads(phone.identity)) == {"mdns", "ports", "ttl"}
    laptop = db_session.query(Device).filter_by(mac_address=LAPTOP.mac).one()
    assert laptop.device_name == "ANNA-PC"  # NetBIOS beats this computer's DNS
    assert set(json.loads(laptop.identity)) == {"netbios", "dns"}
    assert laptop.category == "computer"


def test_collector_survives_identifier_failure(db_session):
    from src.main import _apply_identification, _collect_identification, _ScanData

    db_session.add(Device(mac_address=PHONE.mac, device_type="network", ip_address=PHONE.ip, ping_ttl=128))
    db_session.flush()
    data = _ScanData()
    data.arp_devices = [NetworkDevice(PHONE.ip, PHONE.mac)]
    with patch("src.identification.get_identifier", side_effect=RuntimeError("boom")):
        _apply_identification(db_session, _collect_identification(AppConfig(), data), data, {})
    assert db_session.query(Device).one().os_guess == "Windows (TTL 128 family)"


def test_ttl_32_while_asleep_keeps_the_os_seen_while_awake(db_session):
    from src.main import _apply_identification, _collect_identification, _ScanData

    device = Device(mac_address=PHONE.mac, device_type="network", ip_address=PHONE.ip, ping_ttl=64)
    db_session.add(device)
    db_session.flush()
    data = _ScanData()
    data.arp_devices = [NetworkDevice(PHONE.ip, PHONE.mac)]
    with patch("src.identification.get_identifier", side_effect=RuntimeError("off")):
        _apply_identification(db_session, _collect_identification(AppConfig(), data), data, {})
        assert device.os_guess.startswith("Linux/Android/Apple")
        device.ping_ttl = 32
        _apply_identification(db_session, _collect_identification(AppConfig(), data), data, {})
    assert device.os_guess.startswith("Linux/Android/Apple")
    assert json.loads(device.identity)["ttl"]["detail"] == "ping reply TTL 64"


def test_port_evidence_is_cleared_when_ports_no_longer_match(db_session):
    from src.main import _apply_identification, _collect_identification, _ScanData

    device = Device(mac_address=PHONE.mac, device_type="network", ip_address=PHONE.ip, open_ports="62078/62078")
    db_session.add(device)
    db_session.flush()
    data = _ScanData()
    data.arp_devices = [NetworkDevice(PHONE.ip, PHONE.mac)]
    with patch("src.identification.get_identifier", side_effect=RuntimeError("off")):
        _apply_identification(db_session, _collect_identification(AppConfig(), data), data, {})
        assert "ports" in json.loads(device.identity)
        device.open_ports = "22/ssh"
        _apply_identification(db_session, _collect_identification(AppConfig(), data), data, {})
    assert device.identity is None


def test_web_port_scan_result_is_used_for_identification_at_once():
    from src.web_port_scan import _apply_port_evidence

    device = Device(mac_address=PHONE.mac, device_type="network", category="unknown", open_ports="8009/8009")
    _apply_port_evidence(device)
    assert device.category == "tv"
    device.open_ports = ""
    _apply_port_evidence(device)
    assert device.identity is None


def test_router_names_shared_by_different_makers_are_not_used():
    from src.routers import RouterClient, router_evidence_by_mac

    def client(mac, name, vendor):
        return RouterClient(mac, None, name, True, "Wi-Fi 5 GHz", vendor, "ZenWiFi")

    clients = [
        client("58:B5:68:44:86:39", "cu2-273W3FBR", "SECURITAS DIRECT ESPAÑA, SAU"),
        client("AE:C6:9F:53:64:AF", "cu2-273W3FBR", None),
        client("36:15:10:29:7E:D7", "cu2-273W3FBR", "Apple, Inc."),
        client("6E:24:3B:0F:89:71", "iPhone", "Apple, Inc."),
        client("C6:AF:72:C7:16:C1", "iPhone", "Apple, Inc."),
    ]
    evidence = router_evidence_by_mac(clients)
    assert evidence["AE:C6:9F:53:64:AF"].name is None
    assert "name 'cu2-273W3FBR' not used" in evidence["AE:C6:9F:53:64:AF"].detail
    assert evidence["58:B5:68:44:86:39"].vendor == "SECURITAS DIRECT ESPAÑA, SAU"
    assert evidence["6E:24:3B:0F:89:71"].name == "iPhone"  # same maker: kept
