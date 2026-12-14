"""Combining identification evidence into a device's name, OS, model, vendor and category."""

from __future__ import annotations

import json
from datetime import UTC, datetime

from src.identity import Evidence, apply, combine, describe, load, merge
from src.models import Device

T1 = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
T2 = datetime(2026, 12, 2, 10, 0, tzinfo=UTC)


def _device(**kwargs) -> Device:
    return Device(mac_address="02:11:22:33:44:55", device_type="network", **kwargs)


def test_merge_replaces_reporting_sources_and_keeps_others():
    stored = merge({}, [Evidence("dhcp", name="Pixel-7", os="Android 14"), Evidence("ttl", os="Linux")], T1)
    merged = merge(stored, [Evidence("dhcp", name="Pixel-7a")], T2)
    assert merged["dhcp"] == {"name": "Pixel-7a", "seen": "2026-12-02T10:00:00+00:00"}
    assert merged["ttl"]["os"] == "Linux"
    assert merged["ttl"]["seen"] == "2026-12-01T10:00:00+00:00"


def test_merge_cleans_untrusted_text_and_ignores_unknown_or_empty_evidence():
    merged = merge({}, [Evidence("mdns", name=" Tom\x07’s iPhone\n" + "x" * 300), Evidence("bogus", name="x")], T1)
    assert merged["mdns"]["name"].startswith("Tom’s iPhone")
    assert len(merged["mdns"]["name"]) == 200
    assert "bogus" not in merged
    assert merge({}, [Evidence("dns", name="  ")], T1) == {}


def test_combine_follows_trust_order():
    sources = merge(
        {},
        [
            Evidence("dns", name="android-3f2a"),
            Evidence("dhcp", name="Pixel-7", os="Android 14", category="mobile"),
            Evidence("router", name="Anna's phone", vendor="Google"),
            Evidence("ttl", os="Linux/Android/Apple (TTL 64 family)"),
            Evidence("ports", category="tv"),
        ],
        T1,
    )
    result = combine(sources)
    assert result.name == "Anna's phone"
    assert result.os == "Android 14"
    assert result.vendor == "Google"
    assert result.category == "tv"  # open ports beat the DHCP guess


def test_apply_updates_device_but_respects_vendor_and_known_category():
    device = _device(device_name="192.0.2.9", vendor=None, category="unknown")
    apply(device, [Evidence("mdns", name="Tom’s iPhone", model="iPhone (iPhone15,2)", vendor="Apple", os="iOS")], T1)
    assert (device.device_name, device.vendor, device.model, device.os_guess) == (
        "Tom’s iPhone",
        "Apple",
        "iPhone (iPhone15,2)",
        "iOS",
    )
    assert device.category == "unknown"  # mDNS gave no category
    apply(device, [Evidence("ports", category="mobile")], T2)
    assert device.category == "mobile"
    apply(device, [Evidence("wsd", category="printer", vendor="HP")], T2)
    assert device.category == "mobile"  # never overwrite a known category
    assert device.vendor == "Apple"  # nor a vendor
    assert set(json.loads(device.identity)) == {"mdns", "ports", "wsd"}


def test_apply_keeps_name_when_no_source_has_one():
    device = _device(device_name="printer.example")
    apply(device, [Evidence("ttl", os="Windows (TTL 128 family)")], T1)
    assert device.device_name == "printer.example"
    assert device.os_guess == "Windows (TTL 128 family)"


def test_load_tolerates_bad_json_and_describe_orders_by_trust():
    assert load("not json") == {}
    assert load("[1, 2]") == {}
    assert load(json.dumps({"dns": {"name": "a"}, "nope": {"name": "b"}, "ttl": "x"})) == {"dns": {"name": "a"}}
    raw = json.dumps(merge({}, [Evidence("ttl", os="Windows"), Evidence("router", name="Desk PC")], T1))
    rows = describe(raw)
    assert [row["source"] for row in rows] == ["router", "ttl"]
    assert rows[0]["label"] == "Router client list"
    assert rows[1]["seen"] == "2026-12-01T10:00:00+00:00"
    assert describe(None) == []


def test_apply_can_clear_a_source():
    device = _device()
    apply(device, [Evidence("ports", category="tv", detail="open 8009"), Evidence("ttl", os="Windows")], T1)
    apply(device, [], T2, clear=("ports",))
    assert set(json.loads(device.identity)) == {"ttl"}
    apply(device, [], T2, clear=("ttl",))
    assert device.identity is None
    assert device.os_guess is None
