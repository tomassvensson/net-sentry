"""Storing router history. All values are invented."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock, patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from src import main
from src.config import AppConfig, RouterHistoryConfig, load_config
from src.history.record import TOTAL, HistoryRecorder, counter_step, purge, spread_over_hours, store_state
from src.models import Base, Device, LineSample, TrafficHour, WifiSample
from src.routers.stations import Station, Usage, WifiTraits
from src.routers.status import RouterPoller, RouterState
from tests.test_events_router import BOX
from tests.test_router_readers import HistoryBox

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


# -- storing -----------------------------------------------------------------------------------------------------
def test_spreading_adds_up_exactly() -> None:
    start = datetime(2030, 3, 4, 9, 40)
    shares = spread_over_hours(1000, start, start + timedelta(hours=2))
    assert shares == {
        datetime(2030, 3, 4, 9): 167,
        datetime(2030, 3, 4, 10): 500,
        datetime(2030, 3, 4, 11): 333,
    }
    assert spread_over_hours(5, start, start) == {}


@pytest.mark.parametrize(("before", "now", "step"), [(100, 900, 800), (900, 100, 0), (0, 10**15, 0), (5, 5, 0)])
def test_counter_step(before, now, step) -> None:
    assert counter_step(before, now, 300) == step


def traffic(session) -> dict[str, tuple[int, int]]:
    totals: dict[str, tuple[int, int]] = {}
    for row in session.query(TrafficHour):
        down, up = totals.get(row.subject, (0, 0))
        totals[row.subject] = (down + row.down_bytes, up + row.up_bytes)
    return totals


def store(session, at: datetime, **fields: Any) -> None:
    store_state(session, RouterState(router=BOX, connection="Connected", **fields), at)
    session.flush()


def test_first_reading_is_a_baseline_and_a_reset_counts_nothing(session) -> None:
    # beyond 32 bit on purpose
    readings = [(6_000_000_000, 5_000_000_000), (6_000_000_700, 5_000_000_090), (50, 9), (60, 11)]
    for minute, (down, up) in enumerate(readings):
        usage = [Usage((CLIENT,), down, up)]
        store(session, NOW + timedelta(minutes=5 * minute), usage=usage, bytes_received=down, bytes_sent=up)
    assert traffic(session) == {CLIENT: (710, 92), TOTAL: (710, 92)}


def test_aliases_and_merged_records_use_the_tables_mac(session) -> None:
    session.add(Device(mac_address=LINK_MAC, device_type="network", merged_into=REPEATER))
    session.flush()
    store(session, NOW, stations=[Station((CLIENT, LINK_MAC), -60)])
    assert session.query(WifiSample).one().mac_address == REPEATER


def test_the_clients_wifi_traits_are_stored_with_the_reading(session) -> None:
    traits = WifiTraits("a/n/ac/ax", "WPA2/WPA3", 80, 2, "11k,11v")
    store(session, NOW, stations=[Station((CLIENT,), -60, traits=traits)])
    row = session.query(WifiSample).one()
    assert (row.standards, row.security, row.width_mhz, row.streams, row.features) == (
        "a/n/ac/ax",
        "WPA2/WPA3",
        80,
        2,
        "11k,11v",
    )


def test_refused_login_stores_nothing_and_silence_is_an_outage(session) -> None:
    store_state(session, RouterState(router=BOX, error="login failed", connection="Connected"), NOW)
    assert session.query(LineSample).count() == 0
    store_state(session, RouterState(router=BOX, reachable=False, error="cannot reach"), NOW)
    session.flush()
    assert session.query(LineSample).one().online is False


def test_recorder_switch_failure_and_hourly_purge(engine) -> None:
    clock = MagicMock(return_value=0.0)
    recorder = HistoryRecorder(clock)
    good = RouterState(router="good", connection="Connected")
    recorder.record(engine, RouterHistoryConfig(enabled=False), [good], NOW)
    with Session(engine) as check:
        assert check.query(LineSample).count() == 0
    with patch("src.history.record.purge") as purged:
        broken = RouterState(router="broken", connection="Connected", bytes_received=object(), bytes_sent=1)
        recorder.record(engine, RouterHistoryConfig(), [broken, good], NOW)
        recorder.record(engine, RouterHistoryConfig(), [], NOW)
        assert purged.call_count == 1
        clock.return_value = 3600.0
        recorder.record(engine, RouterHistoryConfig(), [], NOW)
        assert purged.call_count == 2
    with Session(engine) as check:
        assert [row.router for row in check.query(LineSample)] == ["good"]


def test_retention(session) -> None:
    for days in (200, 10):
        session.add(LineSample(router=BOX, at=NOW - timedelta(days=days)))
        session.add(WifiSample(router=BOX, mac_address=CLIENT, at=NOW - timedelta(days=days)))
    session.flush()
    purge(session, RouterHistoryConfig(wifi_days=0), NOW)
    assert (session.query(LineSample).count(), session.query(WifiSample).count()) == (1, 2)


def test_config(tmp_path) -> None:
    path = tmp_path / "config.yaml"
    path.write_text("router_history:\n  enabled: false\n  wifi_days: 7\n")
    settings = load_config(str(path)).router_history
    assert (settings.enabled, settings.wifi_days, settings.line_days) == (False, 7, 90)
    path.write_text("router_history:\n  line_days: -1\n")
    with pytest.raises(ValueError, match="line_days"):
        load_config(str(path))


@pytest.fixture
def box() -> Generator[HistoryBox]:
    fake = HistoryBox()
    yield fake
    fake.server.shutdown()
    fake.server.server_close()


@pytest.mark.parametrize(("enabled", "stored"), [(True, 1), (False, 0)])
def test_collected_without_any_alert(engine, box, enabled, stored) -> None:
    config = AppConfig()
    config.routers = [box.router]
    config.router_history.enabled = enabled
    with patch.object(main, "poller", RouterPoller()), patch.object(main, "recorder", HistoryRecorder()):
        main._poll_routers(engine, config, main._ScanData())
    with Session(engine) as check:
        assert check.query(LineSample).count() == stored
        assert check.query(WifiSample).count() == stored
    assert bool(box.actions) is enabled  # switched off = the router is not asked at all


def test_ping_history_config(tmp_path) -> None:
    path = tmp_path / "config.yaml"
    assert load_config(str(path)).ping_history.days == 180
    path.write_text("ping_history:\n  days: 7\n")
    assert load_config(str(path)).ping_history.days == 7
    path.write_text("ping_history:\n  days: -1\n")
    with pytest.raises(ValueError, match=r"ping_history.days"):
        load_config(str(path))


def test_router_latency_is_kept_once_per_measurement(session) -> None:
    from src.models import RouterLatencySample

    session.add(Device(mac_address=CLIENT, device_type="network"))
    session.add(Device(mac_address=LINK_MAC, device_type="network", merged_into=CLIENT))
    session.flush()
    stamp = int(NOW.replace(tzinfo=UTC).timestamp() * 1000)
    for poll in range(3):  # the router repeats its last measurement until it measures again
        readings = {CLIENT: (stamp, 2500), LINK_MAC: (stamp - 60_000, 900)}
        if poll == 2:
            readings[CLIENT] = (stamp + 300_000, 3100)
        store_state(session, RouterState(router=BOX, latency_by_mac=readings), NOW + timedelta(minutes=5 * poll))
        session.flush()
    rows = session.query(RouterLatencySample).order_by(RouterLatencySample.at).all()
    # The merged record's reading counts for the device it was merged into; the router's time is kept.
    assert [(r.mac_address, r.at, r.raw) for r in rows] == [
        (CLIENT, NOW - timedelta(minutes=1), 900),
        (CLIENT, NOW, 2500),
        (CLIENT, NOW + timedelta(minutes=5), 3100),
    ]
    purge(session, RouterHistoryConfig(wifi_days=1), NOW + timedelta(days=2))
    assert session.query(RouterLatencySample).count() == 0
