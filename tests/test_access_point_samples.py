"""What is kept of an access point's radio: read from `iw`, `netsh` and the router, stored only when it changes."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import TYPE_CHECKING

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from src.ap_samples import ApReading, security_label, store_readings
from src.models import AccessPointSample, Base
from src.routers.stations import radios_from_mesh
from src.wifi_scanner import _parse_iw_output, _parse_netsh_output

if TYPE_CHECKING:
    from collections.abc import Generator

NOW = datetime(2030, 3, 4, 12, 0)
IW = """BSS 02:00:5e:00:00:21(on wlan0)
\tfreq: 5500
\tsignal: -61.00 dBm
\tSSID: invented
\tHT capabilities:
\t\tCapabilities: 0x19ef
\tHT operation:
\t\t * primary channel: 100
\t\t * secondary channel offset: above
\tVHT capabilities:
\tVHT operation:
\t\t * channel width: 1 (80 MHz)
\tHE capabilities:
\tBSS Load:
\t\t * station count: 3
\t\t * channel utilisation: 51/255
\tRSN:\t * Version: 1
\t\t * Authentication suites: PSK SAE
\t\t * Capabilities: 16-PTKSA-RC 1-GTKSA-RC MFP-capable (0x008c)
"""
NETSH = """SSID 1 : invented
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : 02:00:5e:00:00:22
         Signal             : 70%
         Radio type         : 802.11ax
         Channel            : 36
         BSS Load:
             Connected Stations:      4
             Channel Utilization:     64 (25 %)
"""


@pytest.fixture
def session() -> Generator[Session]:
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with sessionmaker(bind=engine)() as db:
        yield db


def test_iw_tells_standards_width_load_and_protected_frames() -> None:
    [found] = _parse_iw_output(IW)
    assert (found.standards, found.width_mhz, found.stations, found.utilization_percent) == ("n/ac/ax", 80, 3, 20)
    assert (found.features, found.frequency_mhz, found.channel) == ("PMF", 5500, 100)
    assert "WPA3" in found.authentication


def test_netsh_tells_the_radio_type_and_load() -> None:
    [found] = _parse_netsh_output(NETSH)
    assert (found.standards, found.stations, found.utilization_percent) == ("ax", 4, 25)


@pytest.mark.parametrize(
    ("auth", "expected"),
    [("WPA2-Personal", "WPA2"), ("WPA2/WPA3", "WPA2/WPA3"), ("WPA3-SAE", "WPA3"), ("Open", "Open"), ("", None)],
)
def test_security_label(auth: str, expected: str | None) -> None:
    assert security_label(auth, "CCMP" if auth.startswith("WPA2-") else None) == expected


def count(session: Session) -> int:
    return session.query(AccessPointSample).count()


def test_an_unchanged_radio_is_stored_again_only_after_ten_minutes(session: Session) -> None:
    reading = ApReading("02:00:5E:00:00:21", "5", 100, 80, "ax", utilization_percent=20)
    assert store_readings(session, [reading], "scan", NOW) == 1
    assert store_readings(session, [reading], "scan", NOW + timedelta(minutes=5)) == 0
    assert store_readings(session, [reading], "scan", NOW + timedelta(minutes=11)) == 1


def test_a_changed_channel_or_a_busy_jump_is_stored_at_once(session: Session) -> None:
    reading = ApReading("02:00:5E:00:00:21", "5", 100, 80, "ax", utilization_percent=20)
    store_readings(session, [reading], "scan", NOW)
    small = ApReading("02:00:5E:00:00:21", "5", 100, 80, "ax", utilization_percent=22)
    assert store_readings(session, [small], "scan", NOW + timedelta(minutes=1)) == 0
    moved = ApReading("02:00:5E:00:00:21", "5", 104, 80, "ax", utilization_percent=22)
    assert store_readings(session, [moved], "scan", NOW + timedelta(minutes=2)) == 1
    busy = ApReading("02:00:5E:00:00:21", "5", 104, 80, "ax", utilization_percent=40)
    assert store_readings(session, [busy], "scan", NOW + timedelta(minutes=3)) == 1
    assert count(session) == 3


def test_the_router_and_the_scan_keep_their_own_history(session: Session) -> None:
    reading = ApReading("02:00:5E:00:00:21", "5", 100)
    store_readings(session, [reading], "scan", NOW)
    assert store_readings(session, [reading], "router", NOW) == 1


def test_the_radios_of_the_boxes_access_points_are_read_from_the_mesh() -> None:
    radio = {
        "type": "WLAN",
        "opmode": "AP",
        "current_channel": 100,
        "current_channel_info": {"primary_freq": 5500000, "channel_width": "160 MHz"},
        "phymodes": ["a", "n", "ac", "ax", "be"],
        "security": "WPA2_WPA3_MIXED",
        "channel_utilization": 7,
        "anpi": -98,
        "supported_streams_tx": [["x", 4]],
        "mlo_modes": ["STR"],
        "node_links": [{"state": "CONNECTED", "type": "WLAN"}, {"state": "DISCONNECTED", "type": "WLAN"}],
    }
    station = radio | {"opmode": "STATION"}
    topology = {"nodes": [{"uid": "m", "device_mac_address": "02:00:5E:00:00:10", "node_interfaces": [radio, station]}]}
    [found] = radios_from_mesh(topology)
    assert found.reading == ApReading(
        "02:00:5E:00:00:10", "5", 100, 160, "a/n/ac/ax/be", "WPA2/WPA3", "MLO", 4, None, -98, 7, 1
    )
