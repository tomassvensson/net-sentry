"""Evidence rules: open ports, ping TTL, Apple model identifiers, mDNS services and name filtering."""

from __future__ import annotations

import pytest

from src.config import PortScanConfig
from src.device_signatures import (
    IDENTIFYING_PORTS,
    apple_model,
    dns_evidence,
    mdns_evidence,
    port_evidence,
    ttl_evidence,
)
from src.dns_probe import MdnsIdentity


def test_iphone_sync_port_identifies_ios():
    evidence = port_evidence("22/ssh,62078/62078")
    assert (evidence.os, evidence.vendor, evidence.category) == ("iOS/iPadOS", "Apple", "mobile")
    assert evidence.detail == "open 62078 (iPhone/iPad sync)"


def test_strongest_port_rule_wins_and_all_are_listed():
    evidence = port_evidence("631/ipp,9100/jetdirect,8009/8009")
    assert evidence.category == "tv"  # Google Cast is listed before the printer ports
    assert evidence.detail == "open 8009 (Google Cast), 9100 (raw printing (JetDirect)), 631 (IPP printing)"


@pytest.mark.parametrize("ports", [None, "", "80/http,443/https"])
def test_no_port_evidence_without_a_matching_rule(ports):
    assert port_evidence(ports) is None


def test_default_quick_scan_includes_identifying_ports():
    assert set(IDENTIFYING_PORTS) <= set(PortScanConfig().ports)


@pytest.mark.parametrize(
    ("ttl", "family", "detail"),
    [
        (64, "Linux/Android/Apple", "ping reply TTL 64"),
        (63, "Linux/Android/Apple", "ping reply TTL 63, 1 router hop away"),
        (128, "Windows", "ping reply TTL 128"),
        (125, "Windows", "ping reply TTL 125, 3 router hops away"),
        (255, "Network", "ping reply TTL 255"),
    ],
)
def test_ttl_families_and_router_hops(ttl, family, detail):
    evidence = ttl_evidence(ttl)
    assert evidence.os.startswith(family)
    assert evidence.detail == detail


def test_ttl_32_is_not_counted_as_64_minus_32_hops():
    evidence = ttl_evidence(32)
    assert evidence.os is None
    assert "sleeping device's Wi-Fi chip" in evidence.detail
    low = ttl_evidence(20)
    assert low.os is None
    assert "unusual" in low.detail


@pytest.mark.parametrize("ttl", [None, 0, 256])
def test_invalid_ttl(ttl):
    assert ttl_evidence(ttl) is None


@pytest.mark.parametrize(
    ("model", "expected"),
    [
        ("iPhone15,2", ("iPhone", "iOS", "mobile")),
        ("iPad13,4", ("iPad", "iPadOS", "tablet")),
        ("MacBookPro18,3", ("MacBook Pro", "macOS", "computer")),
        ("Mac14,2", ("Mac", "macOS", "computer")),
        ("AudioAccessory5,1", ("HomePod", "audioOS", "speaker")),
        ("AppleTV11,1", ("Apple TV", "tvOS", "tv")),
        ("Watch6,1", ("Apple Watch", "watchOS", "wearable")),
        ("DS920+", None),
        ("", None),
        (None, None),
    ],
)
def test_apple_models(model, expected):
    assert apple_model(model) == expected


def test_mdns_evidence_from_an_iphone():
    info = MdnsIdentity(
        hostname="Toms-iPhone", instance="Tom’s iPhone", model="iPhone15,2", services=["_companion-link._tcp"]
    )
    evidence = mdns_evidence(info)
    assert evidence.name == "Tom’s iPhone"
    assert (evidence.os, evidence.vendor, evidence.category) == ("iOS", "Apple", "mobile")
    assert evidence.model == "iPhone (iPhone15,2)"
    assert evidence.detail == "Toms-iPhone.local; services: Apple Continuity"


def test_mdns_evidence_from_services_only():
    evidence = mdns_evidence(MdnsIdentity(hostname="living-room", services=["_googlecast._tcp", "_unknown._tcp"]))
    assert (evidence.name, evidence.category, evidence.vendor) == ("living-room", "tv", None)
    apple = mdns_evidence(MdnsIdentity(services=["_companion-link._tcp"]))
    assert (apple.vendor, apple.os, apple.name) == ("Apple", "Apple (iOS/iPadOS/macOS)", None)


@pytest.mark.parametrize(
    ("fqdn", "expected_name", "expected_detail"),
    [
        ("pixel-7.fritz.box.", "pixel-7", "pixel-7.fritz.box"),
        ("DESKTOP-4KQ2", "DESKTOP-4KQ2", None),
        ("192-168-178-20.example.net", None, None),
        ("localhost", None, None),
        ("a1b2c3d4e5f6", None, None),
        ("02:11:22:33:44:55", None, None),
        (None, None, None),
    ],
)
def test_dns_names_skip_placeholders(fqdn, expected_name, expected_detail):
    evidence = dns_evidence("dns", fqdn, "192.168.178.20")
    if expected_name is None:
        assert evidence is None
    else:
        assert (evidence.source, evidence.name, evidence.detail) == ("dns", expected_name, expected_detail)


def test_android_tv_remote_ports_identify_google_tv():
    evidence = port_evidence("6466/6466,6467/6467,8008/8008,8009/8009,8443/https-alt")
    assert (evidence.os, evidence.category) == ("Android TV / Google TV", "tv")
    assert evidence.vendor == "Google"  # from the Google Cast rule
    assert evidence.detail.startswith("open 6466 (Android TV remote), 6467 (Android TV remote pairing), 8009")
