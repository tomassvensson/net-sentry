"""Traffic prioritization from the router. All values are invented."""

from datetime import datetime, timedelta
from xml.etree import ElementTree as ET

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from src.config import RouterConfig, RouterHistoryConfig
from src.history.record import purge, store_state
from src.models import Base, PriorityPeriod
from src.routers.priority import DevicePriority, moment, priorities_from_hosts
from src.routers.status import RouterState, mean_bits_per_second

NOW = datetime(2030, 3, 4, 12, 0)
MAC = "02:00:5E:00:00:01"
ENTRY = (
    "<HistoryEntry><Index>1</Index><Start>2030-03-04T09:00:00Z</Start><End>2030-03-04T10:00:00Z</End></HistoryEntry>"
)


@pytest.fixture
def session():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as opened:
        yield opened


def store(session, at, *devices, **classes):
    state = RouterState(router="box", connection="Connected", priorities=list(devices), **classes)
    store_state(session, state, at)
    session.flush()


def periods(session):
    return [(p.kind, p.start, p.end) for p in session.query(PriorityPeriod).order_by(PriorityPeriod.start)]


@pytest.mark.parametrize(
    "inner",
    [
        f"<TrafficPrioritizationList><History>{ENTRY}</History></TrafficPrioritizationList>",
        f"<TrafficPrioritizationList>{ENTRY}</TrafficPrioritizationList>",
        f"<History>{ENTRY}</History>",
        f"<History>{ENTRY}</History>".replace("<", "&lt;").replace(">", "&gt;"),
    ],
)
def test_history_is_found_in_every_nesting(inner):
    item = ET.fromstring(
        f"<Item><MACAddress>{MAC}</MACAddress><X_AVM-DE_Priority>1</X_AVM-DE_Priority>"
        "<X_AVM-DE_TrafficPrioritizationActive>1970-01-01T00:00:00Z</X_AVM-DE_TrafficPrioritizationActive>"
        f"<X_AVM-DE_TrafficPrioritizationList>{inner}</X_AVM-DE_TrafficPrioritizationList></Item>"
    )
    [found] = priorities_from_hosts(RouterConfig(type="fritzbox", url="http://192.0.2.1"), [item])
    assert (found.rule, found.since, found.active_reported) == (True, None, True)
    assert found.periods == ((datetime(2030, 3, 4, 9), datetime(2030, 3, 4, 10)),)


def test_older_firmware_reports_nothing():
    item = ET.fromstring(f"<Item><MACAddress>{MAC}</MACAddress></Item>")
    assert priorities_from_hosts(RouterConfig(type="fritzbox", url="http://192.0.2.1"), [item]) is None


def test_times_are_utc():
    assert moment("2030-03-04T09:00:00Z") == datetime(2030, 3, 4, 9)
    assert moment("2030-03-04T09:00:00+01:00") == datetime(2030, 3, 4, 8)
    assert moment("1970-01-01T00:00:00Z") is None
    assert moment("") is None


def test_classes_are_bytes_per_second():
    assert mean_bits_per_second("100,300") == 1600
    assert mean_bits_per_second("0,0") == 0
    assert mean_bits_per_second(None) is None


def test_backfill_is_not_duplicated(session):
    past = DevicePriority(MAC, active_reported=True, periods=((NOW - timedelta(hours=3), NOW - timedelta(hours=2)),))
    store(session, NOW, past)
    store(session, NOW + timedelta(minutes=5), past)
    assert periods(session) == [("active", NOW - timedelta(hours=3), NOW - timedelta(hours=2))]


def test_active_period_gets_the_routers_end(session):
    since = NOW - timedelta(minutes=30)
    store(session, NOW, DevicePriority(MAC, since=since, active_reported=True))
    ended = NOW + timedelta(minutes=2)
    store(session, NOW + timedelta(minutes=5), DevicePriority(MAC, active_reported=True, periods=((since, ended),)))
    assert periods(session) == [("active", since, ended)]


def test_active_period_without_history_ends_when_noticed(session):
    store(session, NOW, DevicePriority(MAC, since=NOW, active_reported=True))
    store(session, NOW + timedelta(minutes=5), DevicePriority(MAC, active_reported=True))
    assert periods(session) == [("active", NOW, NOW + timedelta(minutes=5))]


def test_rule_is_one_period_until_removed(session):
    for minute, rule in ((0, True), (5, True), (10, None), (15, False)):
        store(session, NOW + timedelta(minutes=minute), DevicePriority(MAC, rule=rule))
    assert periods(session) == [("rule", NOW, NOW + timedelta(minutes=15))]


def test_unanswered_host_list_closes_nothing(session):
    store(session, NOW, DevicePriority(MAC, rule=True))
    store_state(session, RouterState(router="box", connection="Connected"), NOW + timedelta(minutes=5))
    store_state(session, RouterState(router="box", reachable=False), NOW + timedelta(minutes=10))
    assert periods(session) == [("rule", NOW, None)]


def test_purge_keeps_open_periods(session):
    old = NOW - timedelta(days=500)
    session.add(PriorityPeriod(router="box", mac_address=MAC, kind="rule", start=old))
    session.add(PriorityPeriod(router="box", mac_address=MAC, kind="active", start=old, end=old + timedelta(hours=1)))
    session.flush()
    purge(session, RouterHistoryConfig(), NOW)
    assert periods(session) == [("rule", old, None)]
