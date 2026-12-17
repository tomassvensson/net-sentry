"""Ping history in 5-minute rows, merged into hours after a week. All values are invented."""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from src.history import pings
from src.history.record import HistoryRecorder
from src.models import Base, PingSample

NOW = datetime(2030, 3, 20, 12, 34)
MAC, OTHER = "02:00:5E:00:00:21", "02:00:5E:00:00:22"


@pytest.fixture
def engine():
    made = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(made)
    yield made
    made.dispose()


@pytest.fixture
def session(engine):
    with Session(engine) as opened:
        yield opened


def rows(session: Session) -> list[tuple]:
    return [
        (row.mac_address, row.seconds, row.at, row.attempts, row.replies, row.rtt_count, row.rtt_sum_ms, row.rtt_max_ms)
        for row in session.query(PingSample).order_by(PingSample.mac_address, PingSample.seconds, PingSample.at)
    ]


def test_checks_count_into_their_five_minutes(session) -> None:
    for minute, replies, rtt in ((0, 0, None), (1, 1, 3.0), (4, 1, 1.5), (5, 1, 2.0)):
        pings.add_ping(session, MAC, datetime(2030, 3, 20, 12, minute, 59, tzinfo=UTC), 1, replies, rtt)
    pings.add_ping(session, OTHER, datetime(2030, 3, 20, 12, 2), 4, 0, None)
    assert rows(session) == [
        (MAC, 300, datetime(2030, 3, 20, 12, 0), 3, 2, 2, 4.5, 3.0),  # the first lost ping does not hide the highest
        (MAC, 300, datetime(2030, 3, 20, 12, 5), 1, 1, 1, 2.0, 2.0),
        (OTHER, 300, datetime(2030, 3, 20, 12, 0), 4, 0, 0, 0.0, None),
    ]


def test_counting_in_two_sessions_at_once(engine) -> None:
    """A second session adds to a row it has not loaded, as the collector and a manual check may do."""
    with Session(engine) as first, Session(engine) as second:
        pings.add_ping(first, MAC, NOW, 1, 1, 5.0)
        first.commit()
        pings.add_ping(second, MAC, NOW, 1, 1, 9.0)
        second.commit()
    with Session(engine) as check:
        assert rows(check)[0][3:] == (2, 2, 2, 14.0, 9.0)


def test_portable_path_for_other_databases(session, monkeypatch) -> None:
    monkeypatch.setattr(session.get_bind().dialect, "name", "other")
    pings.add_ping(session, MAC, NOW, 1, 1, 5.0)
    pings.add_ping(session, MAC, NOW, 2, 1, 8.0)
    pings.add_ping(session, MAC, NOW, 1, 0, None)
    session.flush()
    assert rows(session)[0][3:] == (4, 2, 2, 13.0, 8.0)


def test_week_old_rows_merge_into_hours(session) -> None:
    cutoff = datetime(2030, 3, 13, 12, 0)  # a week before NOW, at a whole hour
    for at, rtt in (
        (cutoff - timedelta(minutes=65), 4.0),  # 10:55
        (cutoff - timedelta(minutes=55), None),  # 11:05
        (cutoff - timedelta(minutes=10), 2.0),  # 11:50
        (cutoff - timedelta(minutes=5), 6.0),  # 11:55
        (cutoff, 1.0),  # 12:00 stays five-minute
    ):
        pings.add_ping(session, MAC, at, 1, int(rtt is not None), rtt)
    session.add(
        PingSample(
            mac_address=MAC,
            seconds=3600,
            at=cutoff - timedelta(hours=1),
            attempts=10,
            replies=10,
            rtt_count=10,
            rtt_sum_ms=10.0,
            rtt_max_ms=1.0,
        )
    )  # merged before: the new rows add to it
    session.flush()
    assert pings.compact(session, NOW) == 4
    session.flush()
    assert rows(session) == [
        (MAC, 300, cutoff, 1, 1, 1, 1.0, 1.0),
        (MAC, 3600, cutoff - timedelta(hours=2), 1, 1, 1, 4.0, 4.0),
        (MAC, 3600, cutoff - timedelta(hours=1), 13, 12, 12, 18.0, 6.0),
    ]
    assert pings.compact(session, NOW) == 0


def test_purge_and_hourly_maintenance(engine) -> None:
    with Session(engine) as session:
        for days in (200, 100, 10, 1):
            pings.add_ping(session, MAC, NOW - timedelta(days=days), 1, 1, 2.0)
        session.commit()
        pings.purge(session, 0, NOW)  # 0 = forever
        session.commit()
        assert len(rows(session)) == 4
    clock = iter([0.0, 10.0])
    recorder = HistoryRecorder(clock=lambda: next(clock))
    recorder.maintain_pings(engine, 180, NOW)
    with Session(engine) as session:
        assert [(seconds, NOW - at > timedelta(days=7)) for _, seconds, at, *_ in rows(session)] == [
            (300, False),
            (3600, True),
            (3600, True),
        ]
        pings.add_ping(session, MAC, NOW - timedelta(days=300), 1, 1, 2.0)
        session.commit()
    recorder.maintain_pings(engine, 180, NOW)  # within the hour: nothing happens
    with Session(engine) as session:
        assert len(rows(session)) == 4
