"""Router history as the charts get it. All values are invented."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from src.history import queries
from src.history.record import TOTAL, store_state
from src.models import Base, LineSample, PriorityPeriod, TrafficHour, WifiSample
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
