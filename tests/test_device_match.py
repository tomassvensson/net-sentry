"""Suggestions for device records that may be one device under different (randomized) MAC addresses."""

from __future__ import annotations

from datetime import datetime, timedelta

from src.device_match import find_similar_devices
from src.models import Device, VisibilityWindow

T0 = datetime(2026, 12, 14, 8, 0)
OLD = "AE:C6:9F:53:64:AF"  # randomized
NEW = "A2:11:22:33:44:55"  # randomized


def _add(session, mac, start_h, end_h, **fields):
    session.add(Device(mac_address=mac, device_type="network", **fields))
    session.add(
        VisibilityWindow(
            mac_address=mac, first_seen=T0 + timedelta(hours=start_h), last_seen=T0 + timedelta(hours=end_h)
        )
    )


def _common(session, count, **fields):
    """Background devices sharing a common value (e.g. TTL 64), seen all the time."""
    for i in range(count):
        _add(session, f"02:00:00:00:00:{i:02X}", -100, 100, **fields)


def _suggest(session, mac):
    session.flush()
    return find_similar_devices(session, session.query(Device).filter_by(mac_address=mac).one())


def test_rare_traits_and_a_handover_make_a_likely_match(db_session):
    _common(db_session, 20, ping_ttl=64)
    _add(db_session, OLD, 0, 4, ping_ttl=32, open_ports="49152/49152", ip_address="192.168.50.90")
    _add(db_session, NEW, 4.5, 8, ping_ttl=32, open_ports="49152/49152", ip_address="192.168.50.90")
    (match,) = _suggest(db_session, NEW)
    assert match.mac_address == OLD
    assert match.label == "likely"
    assert "same ping TTL (32)" in match.reasons
    assert "same open TCP ports (49152)" in match.reasons
    assert any("stopped being seen 30 min before" in reason for reason in match.reasons)


def test_common_values_count_for_almost_nothing(db_session):
    _common(db_session, 30, ping_ttl=64, os_guess="Linux/Android/Apple (TTL 64 family)")
    _add(db_session, OLD, 0, 1, ping_ttl=64, os_guess="Linux/Android/Apple (TTL 64 family)")
    _add(db_session, NEW, 30, 31, ping_ttl=64, os_guess="Linux/Android/Apple (TTL 64 family)")
    assert _suggest(db_session, NEW) == []


def test_devices_online_at_the_same_time_are_never_suggested(db_session):
    _add(db_session, OLD, 0, 5, ping_ttl=32, open_ports="49152/49152", device_name="Mac")
    _add(db_session, NEW, 4, 8, ping_ttl=32, open_ports="49152/49152", device_name="Mac")
    assert _suggest(db_session, NEW) == []


def test_two_hardware_macs_are_not_compared(db_session):
    _add(db_session, "DC:E5:5B:45:86:54", 0, 1, device_name="Living room TV", ping_ttl=64)
    _add(db_session, "DC:E5:5B:45:86:55", 2, 3, device_name="Living room TV", ping_ttl=64)
    assert _suggest(db_session, "DC:E5:5B:45:86:55") == []


def test_names_and_dhcp_fingerprints_from_identification_count(db_session):
    dhcp = '{"dhcp": {"os": "Android 14", "detail": "DHCP vendor class \'android-dhcp-14\'", "seen": "x"}}'
    _common(db_session, 5)
    _add(db_session, OLD, 0, 1, device_name="Pixel-8", identity=dhcp)
    _add(db_session, NEW, 30, 31, device_name="Pixel-8", identity=dhcp)
    (match,) = _suggest(db_session, NEW)
    assert match.reasons[:2] == ["same DHCP fingerprint", "same name (pixel-8)"]
    assert match.reasons[-1] == "never online at the same time"
    assert match.label == "likely"


def test_nothing_to_compare(db_session):
    _add(db_session, NEW, 0, 1)
    assert _suggest(db_session, NEW) == []
