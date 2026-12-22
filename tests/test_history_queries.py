"""Router history as the charts get it. All values are invented."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from src.history import queries
from src.history.record import TOTAL, store_state
from src.models import AccessPointSample, Base, LineSample, PingSample, PriorityPeriod, TrafficHour, WifiSample
from src.routers.status import RouterState
from tests.test_events_router import BOX

if TYPE_CHECKING:
    from collections.abc import Generator

NOW = datetime(2030, 3, 4, 12, 0)
MASTER, CLIENT, LINK_MAC, REPEATER = "02:00:5E:00:00:10", "02:00:5E:00:00:11", "02:00:5E:00:00:12", "02:00:5E:00:00:13"


@pytest.fixture
def engine():
    made = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(made)
    yield made
    made.dispose()


@pytest.fixture
def session(engine) -> Generator[Session]:
    with Session(engine) as opened:
        yield opened


# -- querying ----------------------------------------------------------------------------------------------------
def sample(session, minutes_ago: float, **fields: Any) -> None:
    session.add(LineSample(router=BOX, at=NOW - timedelta(minutes=minutes_ago), **fields))
    session.flush()


def test_asus_chart_five_minute_poll_drift(session):
    sample(session, 20.25, online=True, cpu_percent=7, memory_percent=79, used_down_bps=100)
    sample(session, 14.6, online=True, cpu_percent=8, memory_percent=80, used_down_bps=0)
    result = queries.line_history(session, BOX, 24, NOW)
    readings = result["readings"]
    assert [time[11:19] for time in readings["times"]] == ["11:39:45", "11:45:24"]
    assert readings["series"]["used_down_bps"] == [100, 0]
    assert readings["series"]["cpu_percent"] == [7, 8]
    assert readings["series"]["memory_percent"] == [79, 80]
    assert readings["gapMs"] == 600000


def test_dips_show_and_errors_are_deltas(session) -> None:
    for ago, rate, crc in ((14, 100, 1000), (13, 40, 1010), (8, 90, 3), (7, 95, 5)):
        sample(session, ago, online=True, rate_down_kbit=rate, crc_errors=crc)
    result = queries.line_history(session, BOX, 6, NOW)
    assert [value for value in result["series"]["rate_down_kbit"] if value is not None] == [40, 90]
    assert result["totals"]["crc_errors"] == 12  # the restart of the counter is not minus 1007
    assert result["totals"]["fec_errors"] is None
    assert result["availability_percent"] == 100


def test_outage_reconnect_resync_and_restart(session) -> None:
    history = [
        (30, True, 9000, 1, 90000),
        (29, False, None, 1, 90060),
        (27, False, None, 1, 90180),
        (25, True, 20, 1, 90300),
        (20, True, 10, 2, 90600),
        (15, True, 300, 2, 100),
    ]
    for ago, up, connected, retrains, uptime in history:
        sample(session, ago, online=up, connection_uptime=connected, retrains=retrains, uptime=uptime)
    events = queries.line_history(session, BOX, 6, NOW)["events"]
    assert sorted(event["kind"] for event in events) == ["outage", "reconnect", "restart", "resync"]
    [outage] = [event for event in events if event["kind"] == "outage"]
    assert (outage["start"][11:16], outage["end"][11:16], outage["end_unknown"]) == ("11:31", "11:35", False)


def test_nobody_watching_is_not_an_outage(session) -> None:
    sample(session, 300, online=False)
    sample(session, 298, online=False)
    sample(session, 5, online=True)
    [outage] = queries.line_history(session, BOX, 6, NOW)["events"]
    assert outage["end_unknown"] is True
    assert outage["end"][11:16] == "07:02"


def test_missing_is_none_and_not_zero(session) -> None:
    assert queries.line_history(session, BOX, 6, NOW)["current"] is None
    found = queries.device_history(session, CLIENT, 6, NOW)
    assert set(found["series"]["signal_dbm"]) == {None}
    assert found["traffic"]["down_bytes"] is None
    assert queries.traffic_history(session, BOX, 6, NOW)["check"]["router_counters"] is None


def test_old_reading_is_not_current(session) -> None:
    session.add(WifiSample(router=BOX, mac_address=CLIENT, at=NOW - timedelta(minutes=16), signal_dbm=-60))
    session.flush()
    assert queries.current_wifi(session, [CLIENT], NOW) == {}
    assert queries.device_history(session, CLIENT, 6, NOW)["current"] is None


def test_the_three_ways_of_counting(session) -> None:
    hour = NOW - timedelta(hours=1)
    session.add(TrafficHour(router=BOX, subject=TOTAL, hour=hour, down_bytes=1000, up_bytes=800))
    session.add(TrafficHour(router=BOX, subject=CLIENT, hour=hour, down_bytes=900, up_bytes=100))
    for ago in (3, 2, 1):
        sample(session, ago, online=True, used_down_bps=80, used_up_bps=8)
    result = queries.traffic_history(session, BOX, 6, NOW)
    assert result["check"] == {
        "router_counters": {"down_bytes": 1000, "up_bytes": 800},
        "devices_sum": {"down_bytes": 900, "up_bytes": 100},
        "measured": {"down_bytes": 1200, "up_bytes": 120},
    }
    assert [value for value in result["hourly"]["down_bytes"] if value is not None] == [1000]


@pytest.mark.parametrize("hours", [1, 6, 24, 168, 720, 2160])
def test_charts_stay_small(hours) -> None:
    span = timedelta(hours=hours)
    assert span.total_seconds() / queries.step_seconds(span) <= 361


def test_history_counts_overlaps_once_and_shares_add_up(session):
    for start, end in ((4, 2), (3, 1)):
        session.add(
            PriorityPeriod(
                router=BOX,
                mac_address=CLIENT,
                kind="active",
                start=NOW - timedelta(hours=start),
                end=NOW - timedelta(hours=end),
            )
        )
    classes = {"prio_realtime_bps": 100, "prio_high_bps": 0, "prio_default_bps": 250, "prio_low_bps": 50}
    store_state(session, RouterState(router=BOX, connection="Connected", **classes), NOW - timedelta(minutes=10))
    session.flush()
    result = queries.priority_history(session, BOX, 6, NOW)
    assert [lane["seconds"] for lane in result["devices"]] == [3 * 3600]
    assert result["share_percent"] == {
        "prio_realtime_bps": 25,
        "prio_high_bps": 0,
        "prio_default_bps": 62.5,
        "prio_low_bps": 12.5,
    }


def test_device_ping_time_and_loss(session) -> None:
    from src.history.pings import add_ping

    for ago, attempts, replies, rtt in ((50, 1, 1, 2.0), (49, 1, 1, 4.0), (48, 1, 0, None), (20, 4, 3, 9.5)):
        add_ping(session, CLIENT, NOW - timedelta(minutes=ago), attempts, replies, rtt)
    add_ping(session, MASTER, NOW - timedelta(minutes=5), 1, 0, None)
    add_ping(session, CLIENT, NOW - timedelta(hours=7), 1, 0, None)  # before the period
    session.flush()
    assert queries.has_device_history(session, CLIENT)
    ping = queries.device_history(session, CLIENT, 6, NOW)["ping"]
    rtt = [value for value in ping["series"]["rtt_ms"] if value is not None]
    highest = [value for value in ping["series"]["rtt_max_ms"] if value is not None]
    loss = [value for value in ping["series"]["loss_percent"] if value is not None]
    assert (rtt, highest, loss) == ([3.0, 9.5], [4.0, 9.5], [33.3, 25.0])
    totals = (ping["attempts"], ping["replies"], ping["rtt_ms"], ping["rtt_max_ms"], ping["loss_percent"])
    assert totals == (7, 5, 5.17, 9.5, 28.6)
    nothing = queries.device_history(session, REPEATER, 6, NOW)["ping"]
    assert (nothing["attempts"], nothing["rtt_ms"], nothing["loss_percent"]) == (0, None, None)
    assert set(nothing["series"]["rtt_ms"]) == {None}


def test_hourly_ping_rows_on_short_and_long_charts(session) -> None:
    hour = NOW - timedelta(hours=3)  # 09:00 to 10:00
    session.add(
        PingSample(
            mac_address=CLIENT,
            seconds=3600,
            at=hour,
            attempts=60,
            replies=57,
            rtt_count=57,
            rtt_sum_ms=114.0,
            rtt_max_ms=30.0,
        )
    )
    session.flush()
    short = queries.device_history(session, CLIENT, 6, NOW)  # 15-minute intervals: in the one at 09:30
    index = short["times"].index((hour + timedelta(minutes=30)).replace(tzinfo=UTC).isoformat())
    assert short["ping"]["series"]["rtt_ms"][index] == 2.0
    assert [value for value in short["ping"]["series"]["loss_percent"] if value is not None] == [5.0]
    long = queries.device_history(session, CLIENT, 720, NOW)  # 2-hour intervals: in the one at 08:00
    index = long["times"].index((hour - timedelta(hours=1)).replace(tzinfo=UTC).isoformat())
    assert long["ping"]["series"]["rtt_max_ms"][index] == 30.0


def test_router_latency_and_how_it_compares_with_ping(session) -> None:
    from src.history.pings import add_ping
    from src.models import RouterLatencySample

    for ago, raw, rtt in ((50, 2000, 2.0), (49, 4000, 4.0), (20, 10_000, 5.0)):
        session.add(RouterLatencySample(mac_address=CLIENT, at=NOW - timedelta(minutes=ago), router=BOX, raw=raw))
        add_ping(session, CLIENT, NOW - timedelta(minutes=ago), 1, 1, rtt)
    session.add(RouterLatencySample(mac_address=CLIENT, at=NOW - timedelta(minutes=5), router=BOX, raw=7000))  # no ping
    session.flush()
    assert queries.has_device_history(session, CLIENT)
    latency = queries.device_history(session, CLIENT, 6, NOW)["router_latency"]
    assert [v for v in latency["series"]["raw"] if v is not None] == [3000.0, 10_000.0, 7000.0]
    assert [v for v in latency["series"]["raw_max"] if v is not None] == [4000, 10_000, 7000]
    assert latency["current"]["raw"] == 7000
    assert (latency["ratio_to_ping"], latency["compared"]) == (2000.0, 2)  # 3000 / 3 ms and 10000 / 5 ms
    nothing = queries.device_history(session, REPEATER, 6, NOW)["router_latency"]
    assert (nothing["current"], nothing["ratio_to_ping"]) == (None, None)


def test_every_error_counter_is_charted_as_deltas(session) -> None:
    counters = ("crc_errors", "crc_exchange", "fec_errors", "fec_exchange", "errored_seconds", "severe_seconds")
    for ago, base in ((14, 100), (13, 130)):
        sample(session, ago, online=True, **{name: base + index for index, name in enumerate(counters)})
    result = queries.line_history(session, BOX, 6, NOW)
    assert {name: result["totals"][name] for name in counters} == dict.fromkeys(counters, 30)
    assert all(sum(v for v in result["series"][name] if v is not None) == 30 for name in counters)


def test_an_access_points_radios_are_charted_per_band(session) -> None:
    def add(minutes_ago: int, band: str, channel: int, busy: int) -> None:
        session.add(
            AccessPointSample(
                mac_address=MASTER,
                source="router",
                at=NOW - timedelta(minutes=minutes_ago),
                band=band,
                channel=channel,
                width_mhz=80,
                standards="a/n/ac/ax",
                utilization_percent=busy,
                stations=2,
            )
        )

    add(50, "5", 36, 10)
    add(10, "5", 100, 30)
    add(10, "2.4", 6, 55)
    session.flush()
    result = queries.device_history(session, MASTER, 1, NOW)
    five = next(radio for radio in result["radios"] if radio["band"] == "5")
    assert [radio["band"] for radio in result["radios"]] == ["2.4", "5"]
    assert five["current"]["channel"] == 100
    assert five["current"]["generation"] == 6
    assert [value for value in five["series"]["channel"] if value is not None] == [36, 100]
    assert [value for value in five["series"]["utilization_percent"] if value is not None] == [10, 30]
    assert queries.has_device_history(session, MASTER)


def test_a_radio_not_seen_for_a_while_has_no_current_reading(session) -> None:
    session.add(AccessPointSample(mac_address=MASTER, source="scan", at=NOW - timedelta(hours=5), band="5", channel=36))
    session.flush()
    [radio] = queries.device_history(session, MASTER, 24, NOW)["radios"]
    assert radio["current"] is None
    assert radio["last"]["channel"] == 36
