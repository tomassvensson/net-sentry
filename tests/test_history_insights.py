"""Statistics across devices. All devices and values are invented."""

from collections.abc import Generator
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from src.api import app, get_db, set_engine
from src.database import get_session
from src.history import insights, pings
from src.history.record import TOTAL
from src.models import (
    AccessPointSample,
    Base,
    CollectorRun,
    Device,
    PingSample,
    ScanSample,
    TrafficCounter,
    TrafficHour,
    VisibilityWindow,
    WifiSample,
)

NOW = datetime(2030, 3, 4, 12, 0)  # a Monday, 13:00 in Berlin
NOW_UTC = NOW.replace(tzinfo=UTC)
BERLIN = ZoneInfo("Europe/Berlin")
LAN, PHONE, BUDS, AP, OLD = (f"02:00:5E:00:02:{i:02X}" for i in range(1, 6))


@pytest.fixture
def engine():
    made = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(made)
    yield made
    made.dispose()


@pytest.fixture
def session(engine) -> Generator[Session]:
    with Session(engine) as opened:
        for mac, kind, name in (
            (LAN, "network", "Desk PC"),
            (PHONE, "wifi_client", "Phone"),
            (BUDS, "bluetooth", "Buds"),
            (AP, "wifi_ap", "Neighbour AP"),
        ):
            opened.add(Device(mac_address=mac, device_type=kind, device_name=name))
        opened.add(Device(mac_address=OLD, device_type="network", merged_into=LAN))
        opened.add(CollectorRun(started_at=NOW - timedelta(days=20), last_heartbeat_at=NOW, interval_seconds=60))
        opened.flush()
        yield opened


def window(session: Session, mac: str, since: timedelta, until: timedelta = timedelta(0)) -> None:
    session.add(VisibilityWindow(mac_address=mac, first_seen=NOW - since, last_seen=NOW - until))
    session.flush()


def test_kinds_and_time_zone() -> None:
    assert [insights.kind_of(k) for k in ("wifi_ap", "wifi", "wifi_client", "bluetooth", "network", "mdns")] == [
        "ap",
        "wifi",
        "wifi",
        "bluetooth",
        "lan",
        "lan",
    ]
    assert insights.zone("Europe/Berlin") == BERLIN
    assert insights.zone("Not/AZone") is UTC and insights.zone(None) is UTC


def test_devices_seen_bluetooth_per_day_and_heatmap(session) -> None:
    window(session, LAN, timedelta(hours=3))
    window(session, OLD, timedelta(hours=3))  # merged: counted with nobody
    window(session, PHONE, timedelta(hours=2), timedelta(hours=1))
    window(session, BUDS, timedelta(hours=26), timedelta(hours=25))  # yesterday
    window(session, BUDS, timedelta(minutes=30))
    window(session, AP, timedelta(hours=5))
    data = insights.presence(session, 6, NOW_UTC, BERLIN)
    last = len(data["times"]) - 1
    assert {kind: data["series"][kind][last] for kind in insights.KINDS} == {
        "lan": 1,
        "wifi": 0,
        "ap": 1,
        "bluetooth": 1,
    }
    assert max(value or 0 for value in data["series"]["wifi"]) == 1
    assert not any(data["offline"])
    week = insights.presence(session, 48, NOW_UTC, BERLIN)
    assert week["bluetooth_days"] == {"days": ["2030-03-02", "2030-03-03", "2030-03-04"], "devices": [0, 1, 1]}
    heat = data["heatmap"]
    assert heat["days"] == 7
    monday = heat["values"]["all"][0]
    # 11:00 UTC is 12:00 in Berlin: 4 devices; 12:00 UTC (13:00): 3 now and 0 a week ago
    assert (monday[12], monday[13]) == (4.0, 1.5)
    assert heat["values"]["bluetooth"][6][12] == 1  # Sunday 11:00 UTC, seen for the whole hour


def test_hours_without_the_collector_are_offline_not_zero(session) -> None:
    session.query(CollectorRun).delete()
    session.add(CollectorRun(started_at=NOW - timedelta(hours=2), last_heartbeat_at=NOW, interval_seconds=60))
    session.flush()
    data = insights.presence(session, 6, NOW_UTC, UTC)
    assert data["offline"][0] and not data["offline"][-1]
    assert data["series"]["lan"][0] is None and data["series"]["lan"][-1] == 0
    assert data["heatmap"]["values"]["all"][0][3] is None  # never watched at that hour: no average


def test_signal_against_ping(session) -> None:
    for minutes, signal, rtt, replies in ((0, -45, 3.0, 1), (5, -46, 5.0, 1), (10, -80, 40.0, 0), (60, -50, 9.0, 1)):
        at = NOW - timedelta(minutes=minutes)
        session.add(WifiSample(mac_address=PHONE, router="box", at=at, signal_dbm=signal))
        if minutes != 60:  # no ping in that 5 minutes: no point
            pings.add_ping(session, PHONE, at, 1, replies, rtt if replies else None)
    session.add(WifiSample(mac_address=PHONE, router="box", at=NOW - timedelta(minutes=20), signal_dbm=None))
    session.flush()
    everyone = insights.signal_vs_ping(session, 24, NOW_UTC, None)
    assert everyone["devices"] == [{"mac_address": PHONE, "name": "Phone"}]
    assert [(p["signal"], p["rtt"], p["loss"], p["count"]) for p in everyone["points"]] == [
        (-79, None, 100.0, 1),
        (-45, 4.0, 0.0, 2),  # -45 and -46 share the 2 dB bin from -46
    ]
    one = insights.signal_vs_ping(session, 24, NOW_UTC, PHONE)
    assert sorted((p["signal"], p["rtt"]) for p in one["points"]) == [(-80, None), (-46, 5.0), (-45, 3.0)]
    assert insights.signal_vs_ping(session, 2160, NOW_UTC, None)["hours"] == 168


def test_signal_against_link_rate(session) -> None:
    for mac, days, signal, speed in (
        (PHONE, 0, -45, 800_000),
        (PHONE, 0, -46, 600_000),
        (PHONE, 20, -70, 100_000),  # older than the ping charts reach
        (BUDS, 0, -60, 300_000),
        (BUDS, 0, -60, 0),  # no rate reported
    ):
        at = NOW - timedelta(days=days, minutes=1)
        session.add(WifiSample(mac_address=mac, router="box", at=at, signal_dbm=signal, speed_down_kbit=speed))
    session.flush()
    everyone = insights.signal_vs_ping(session, 720, NOW_UTC, None)
    phone = [(p["signal"], p["speed_kbit"], p["count"]) for p in everyone["speeds"] if p["name"] == "Phone"]
    assert phone == [(-69, 100_000, 1), (-45, 700_000, 2)]
    one = insights.signal_vs_ping(session, 720, NOW_UTC, PHONE)
    assert [(p["signal"], p["speed_kbit"]) for p in one["speeds"]] == [(-70, 100_000), (-46, 600_000), (-45, 800_000)]
    assert one["devices"] == everyone["devices"]  # choosing a device does not shorten the list
    assert len(one["devices"]) == 2


def test_signal_density(session) -> None:
    session.query(VisibilityWindow).delete()
    for mac, signal, scans in ((PHONE, -60, 1), (PHONE, -64, 3), (BUDS, -62, 1), (LAN, None, 1)):
        session.add(
            VisibilityWindow(
                mac_address=mac, first_seen=NOW, last_seen=NOW, signal_strength_dbm=signal, scan_count=scans
            )
        )
    session.flush()
    data = insights.signal_density(session, 24, NOW_UTC)
    everyone = data["series"][0]
    assert everyone["devices"] == 2  # one device counts once, and one has no signal
    # -63 (the phone, weighted by scans) and -62 add up to one peak between them
    assert data["signals"][everyone["values"].index(max(everyone["values"]))] in (-63, -62)
    assert sum(everyone["values"]) / data["per_db"] == pytest.approx(2, abs=0.02)  # the area is the device count
    plain = insights.signal_density(session, 24, NOW_UTC, smoothing_db=0, per_db=5)
    assert plain["signals"] == list(range(-65, -60))  # one 5 dB bin holds -63 and -62
    assert plain["series"][0]["values"] == [2, 2, 2, 2, 2]
    session.query(VisibilityWindow).delete()
    assert insights.signal_density(session, 24, NOW_UTC)["series"] == []


def test_worst_connections(session) -> None:
    for mac, attempts, replies, total in (
        (LAN, 100, 99, 99.0),
        (PHONE, 100, 80, 800.0),
        (BUDS, 5, 0, 0.0),
        (OLD, 100, 0, 0.0),
    ):
        session.add(
            PingSample(
                mac_address=mac,
                at=NOW - timedelta(hours=1),
                seconds=300,
                attempts=attempts,
                replies=replies,
                rtt_count=replies,
                rtt_sum_ms=total,
                rtt_max_ms=total / replies if replies else None,
            )
        )
    session.flush()
    data = insights.connections(session, 24, NOW_UTC)
    assert [(d["name"], d["loss_percent"]) for d in data["loss"]] == [("Phone", 20.0), ("Desk PC", 1.0)]
    assert [(d["name"], d["rtt_ms"]) for d in data["slow"]] == [("Phone", 10.0), ("Desk PC", 1.0)]
    assert data["measured"] == 2  # too few pings, and merged records, are left out


def test_roaming_spans_and_clients_per_access_point(session) -> None:
    for minutes, via, band in (
        (60, "Hall", "5 GHz"),
        (55, "Hall", "5 GHz"),
        (50, "Loft", "2.4 GHz"),
        (20, "Loft", "2.4 GHz"),
    ):
        session.add(
            WifiSample(mac_address=PHONE, router="box", at=NOW - timedelta(minutes=minutes), via=via, band=band)
        )
    session.add(
        WifiSample(mac_address=LAN, router="box", at=NOW - timedelta(minutes=10), via=None, band="6 GHz, 5 GHz")
    )
    session.flush()
    data = insights.roaming(session, 6, NOW_UTC)
    assert data["nodes"] == ["Hall", "Loft", "Unknown access point"] and data["bands"] == ["2.4 GHz", "5 GHz", "6 GHz"]
    phone = data["devices"][0]
    assert (phone["name"], phone["switches"]) == ("Phone", 1)
    # The 30-minute silence ends the Loft span: a new one starts.
    assert [(node, band) for _, _, node, band in phone["spans"]] == [
        ("Hall", "5 GHz"),
        ("Loft", "2.4 GHz"),
        ("Loft", "2.4 GHz"),
    ]
    assert sum(data["per_node"]["Loft"]) == 2 and sum(data["per_band"]["6 GHz"]) == 1


def test_radio_environment_busy_bands_and_networks_nearby(session) -> None:
    def add(mac: str, source: str, band: str, channel: int, **fields) -> None:
        session.add(
            AccessPointSample(
                mac_address=mac, source=source, at=NOW - timedelta(minutes=5), band=band, channel=channel, **fields
            )
        )

    add("02:00:5E:00:00:10", "router", "5", 100, utilization_percent=30)
    add("02:00:5E:00:00:10", "router", "5", 100, utilization_percent=50)
    add("02:00:5E:00:00:21", "scan", "5", 100, standards="n/ac/ax", width_mhz=80)
    add("02:00:5E:00:00:22", "scan", "2.4", 6, standards="g/n")
    add("02:00:5E:00:00:23", "scan", "2.4", 6)
    session.flush()
    result = insights.radios(session, 24, NOW)
    assert [value for value in result["busy"]["5"] if value is not None] == [40]
    near = result["nearby"]
    assert (near["total"], near["bands"], near["channels"]) == (3, ["2.4", "5"], [6, 100])
    assert near["counts"] == {"2.4:6": 2, "5:100": 1}
    assert near["mine"] == ["5:100"]
    assert near["generations"] == {"Wi-Fi 4": 1, "Wi-Fi 6": 1, "older or unknown": 1}


def test_traffic_busiest_devices_and_heatmap(session) -> None:
    hour = (NOW - timedelta(hours=2)).replace(minute=0)
    for subject, amount in ((LAN, 600), (PHONE, 300), ("02:00:5E:00:02:99", 50)):
        session.add(TrafficHour(router="box", subject=subject, hour=hour, down_bytes=amount, up_bytes=0))
    session.add(TrafficHour(router="box", subject=TOTAL, hour=hour, down_bytes=1000, up_bytes=0))
    session.add(TrafficHour(router="box", subject=LAN, hour=hour - timedelta(hours=1), down_bytes=70, up_bytes=0))
    session.add(
        TrafficCounter(router="box", subject="02:00:5E:00:02:99", name="Router-named", down_bytes=0, up_bytes=0, at=NOW)
    )
    session.flush()
    data = insights.traffic(session, 6, NOW_UTC, UTC)
    hourly = data["hourly"]
    index = hourly["times"].index(hour.replace(tzinfo=UTC).isoformat())
    assert [(d["name"], d["bytes"][index]) for d in hourly["devices"]] == [
        ("Desk PC", 600),
        ("Phone", 300),
        ("Router-named", 50),
    ]
    assert hourly["other"][index] == 50  # the router counted 1000
    assert hourly["other"][index - 1] == 0  # no router total that hour: the devices are the total
    assert data["heatmap"]["values"][0][hour.hour] == 1000


def test_scanner_health(session, engine) -> None:
    for minutes, duration, failures in (
        (50, 10.0, None),
        (40, 30.0, {"Bluetooth": "no adapter"}),
        (5, 12.0, {"Bluetooth": "gone", "Wi-Fi": "offline"}),
    ):
        pings.record_scan(
            session, NOW_UTC - timedelta(minutes=minutes), duration, {"wifi": 3, "network": 9}, failures or {}
        )
    session.flush()
    data = insights.scanner(session, 1, NOW_UTC)
    assert data["scans"] == 3 and data["coverage_percent"] == 100.0
    assert max(v for v in data["duration"]["max"] if v is not None) == 30.0
    assert [f for f in data["found"]["network"] if f is not None] == [9.0] * len(
        [f for f in data["found"]["network"] if f is not None]
    )
    assert data["failed_scanners"][0]["scanner"] == "Bluetooth" and data["failed_scanners"][0]["count"] == 2
    assert data["failed_scanners"][0]["reason"] == "gone"
    assert data["failed_cycles"] == 2
    pings.record_scan(session, NOW_UTC - timedelta(days=91), 5.0, {}, {})
    session.flush()
    pings.purge_scans(session, NOW_UTC)
    assert session.query(ScanSample).count() == 3


def test_collector_records_each_scan(engine) -> None:
    from src import main

    data = main._ScanData()
    data.scanner_failures["mDNS"] = "x" * 500
    main._record_scan(engine, NOW_UTC.timestamp(), 4.25, data)
    with Session(engine) as check:
        row = check.query(ScanSample).one()
        assert (row.at, row.duration_seconds, row.network, len(row.failures["mDNS"])) == (NOW, 4.25, 0, 200)


@pytest.fixture
def client(engine) -> Generator[TestClient]:
    def _override_get_db() -> Generator[Session]:
        with get_session(engine) as opened:
            yield opened

    set_engine(engine)
    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app, base_url="http://localhost") as made:
        yield made
    app.dependency_overrides.clear()
    set_engine(None)


@pytest.mark.parametrize("part", ["presence", "signal", "connections", "roaming", "radios", "traffic", "scanner"])
def test_statistics_api_and_page(client, part) -> None:
    response = client.get(f"/api/v1/statistics/{part}?hours=24&tz=Europe/Berlin&mac_address={PHONE}")
    assert response.status_code == 200
    assert client.get("/api/v1/statistics/nonsense").status_code == 422
    page = client.get("/statistics")
    assert page.status_code == 200 and "/static/js/statistics.js" in page.text
    assert 'href="/statistics"' in client.get("/").text


def test_roaming_resolves_mesh_alias_and_excludes_unknown_switches(session):
    import json

    from src.models import EventState

    mac = "02:00:00:00:00:01"
    session.add(
        EventState(key="mesh_offline", subject="mesh|box|" + mac, data=json.dumps({"name": "Kitchen"}), updated_at=NOW)
    )
    for n, name in enumerate(["Kitchen", mac, None, "Hall"]):
        session.add(
            WifiSample(mac_address=PHONE, router="box", at=NOW - timedelta(minutes=20 - 5 * n), via=name, band="5 GHz")
        )
    session.flush()
    result = insights.roaming(session, 6, NOW_UTC)
    assert result["nodes"] == ["Hall", "Kitchen", "Unknown access point"]
    assert result["devices"][0]["switches"] == 0
