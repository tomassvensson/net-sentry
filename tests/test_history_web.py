"""The history pages, their API and the demo's history. All values are invented."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import TYPE_CHECKING
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from src.api import app, get_db, set_engine
from src.config import AppConfig, RouterConfig
from src.connectivity import PUBLIC, check, record, snapshot, state, targets
from src.database import get_session
from src.demo_history import DEMO_ROUTER, extend_history
from src.history import queries
from src.models import Base, Device, LineSample, WifiSample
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


# -- web ---------------------------------------------------------------------------------------------------------
@pytest.fixture
def client(engine) -> Generator[TestClient]:
    from src.api import limiter

    def override() -> Generator[Session]:
        with get_session(engine) as opened:
            yield opened

    limiter.reset()
    set_engine(engine)
    app.dependency_overrides[get_db] = override
    with TestClient(app, base_url="http://localhost") as made:
        yield made
    app.dependency_overrides.clear()
    set_engine(None)


UP = {"Router": 0.5, **dict.fromkeys(PUBLIC, 15.0)}
DOWN = {"Router": 0.5, **dict.fromkeys(PUBLIC)}


def test_router_target_and_timeout():
    config = AppConfig(routers=[RouterConfig(type="asuswrt", url="https://192.0.2.1:8443")])
    assert targets(config)["Router"] == ("192.0.2.1", 8443)
    with patch("src.connectivity.socket.create_connection", side_effect=TimeoutError):
        assert check(("192.0.2.1", 8443)) is None
    assert state({**UP, "Router": None}) == "Online"
    assert state({**DOWN, "Router": None}) == "Router and internet unreachable"
    assert state({**UP, "Google": None}) == "Partial reachability"
    assert state(dict.fromkeys(PUBLIC)) == "External checks failed"


def test_recovery_and_gap(engine, client):
    with get_session(engine) as session:
        for seconds, readings in [(0, UP), (10, DOWN), (20, DOWN), (30, UP), (100, UP)]:
            record(session, NOW + timedelta(seconds=seconds), readings)
        data = snapshot(session, NOW + timedelta(seconds=101))
        assert data["status"] == "Online"
        _latest, gap, back, outage, _initial = data["events"]
        assert gap["state"] == "Monitoring gap"
        assert outage["duration"] == "0:00:20" and outage["checks"] == 2
        assert outage["end"] == back["at"] == NOW + timedelta(seconds=30)
        assert outage["state"] == "Likely internet outage"
        assert snapshot(session, NOW + timedelta(minutes=3))["stale"]
    assert "Likely internet outage" in client.get("/internet/connectivity").text
    assert "Monitoring gap" in client.get("/internet").text


@pytest.mark.parametrize("part", ["line", "traffic", "priority"])
def test_history_api(client, part) -> None:
    answer = client.get(f"/api/v1/history/{part}", params={"router": BOX, "hours": 24})
    assert answer.status_code == 200
    assert answer.json()["router"] == BOX
    assert client.get(f"/api/v1/history/{part}", params={"router": BOX, "hours": 9999}).status_code == 422
    assert client.get(f"/api/v1/history/{part}").status_code == 422


def test_history_needs_a_login(client) -> None:
    with patch("src.auth._auth_enabled", True):
        for path in ("line", "traffic", "priority", f"devices/{CLIENT}"):
            assert client.get(f"/api/v1/history/{path}", params={"router": BOX}).status_code == 401
        page = client.get("/internet", follow_redirects=False)
        assert page.status_code in (302, 303, 307, 401)
        assert "data-history" not in page.text


def test_pages(client, engine) -> None:
    assert "There is no router history yet" in client.get("/internet").text
    from src.api import _safe_local_redirect

    assert _safe_local_redirect("/internet") == "/internet"
    hostile = "<script>alert(1)</script>"
    with get_session(engine) as session:
        session.add(LineSample(router=hostile, at=NOW))
        session.add(Device(mac_address=CLIENT, device_type="network"))
    page = client.get("/internet").text
    assert hostile not in page
    assert "Traffic prioritization" in page
    assert 'id="history"' not in client.get(f"/devices/{CLIENT}").text
    with get_session(engine) as session:
        session.add(WifiSample(router=BOX, mac_address=CLIENT, at=NOW, signal_dbm=-60))
    assert 'id="history"' in client.get(f"/devices/{CLIENT}").text


def test_demo_history_is_seeded_once_and_extended(session) -> None:
    dataset = {"devices": [{"mac_address": f"02:00:5E:00:01:{i:02X}", "ip_address": "192.0.2.1"} for i in range(10)]}
    session.add_all(Device(mac_address=row["mac_address"], device_type="network") for row in dataset["devices"])
    session.flush()
    extend_history(session, dataset, NOW)
    session.flush()
    seeded = session.query(LineSample).count()
    extend_history(session, dataset, NOW + timedelta(seconds=20))
    assert session.query(LineSample).count() == seeded
    extend_history(session, dataset, NOW + timedelta(seconds=80))
    session.flush()
    assert session.query(LineSample).count() == seeded + 1
    assert queries.routers(session) == [DEMO_ROUTER]
    found = queries.priority_history(session, DEMO_ROUTER, 24, NOW)
    assert round(sum(found["share_percent"].values())) == 100

    line = queries.line_history(session, DEMO_ROUTER, 24, NOW + timedelta(seconds=80))
    assert line["current"]["mesh_online"] == 3
    assert len(line["ethernet"]["ports"]) == 9
    assert len(line["ethernet"]["wired_clients"]) == 4
    assert line["ethernet"]["changes"]
    assert len({client["via"] for client in line["wifi_clients"]}) == 3
    assert sum(bool(client["probe"]) for client in line["wifi_clients"]) == 4
    ping = queries.device_history(session, dataset["devices"][0]["mac_address"], 24, NOW)["ping"]
    assert ping["attempts"] > 200 and ping["rtt_ms"] is not None


def test_ap_label_only_for_multiple_recent_access_points(client, engine):
    from datetime import UTC

    now = datetime.now(UTC).replace(tzinfo=None)
    with get_session(engine) as session:
        session.add(Device(mac_address=CLIENT, device_type="network"))
        session.add(WifiSample(router=BOX, mac_address=CLIENT, at=now, via="Demo hub", signal_dbm=-60))
        session.add(WifiSample(router=BOX, mac_address=MASTER, at=now - timedelta(hours=1), via="Old node"))
    assert 'class="wifi-ap"' not in client.get("/").text
    with get_session(engine) as session:
        session.add(WifiSample(router=BOX, mac_address=MASTER, at=now, via="Demo loft"))
    assert 'class="wifi-ap">Demo hub</span>' in client.get("/").text


def test_router_only_device_page_does_not_create_a_device(client, engine) -> None:
    from src.models import TrafficCounter, TrafficHour

    with get_session(engine) as session:
        session.add(TrafficHour(router=BOX, subject=CLIENT, hour=NOW, down_bytes=10, up_bytes=5))
        session.add(
            TrafficCounter(router=BOX, subject=CLIENT, at=NOW, down_bytes=10, up_bytes=5, name="Laptop <b>test</b>")
        )
    page = client.get(f"/devices/{CLIENT}")
    assert page.status_code == 200
    assert "Laptop &lt;b&gt;test&lt;/b&gt;" in page.text
    assert f'data-mac="{CLIENT}"' in page.text
    assert client.get(f"/api/v1/devices/{CLIENT}").status_code == 404
    assert client.get(f"/devices/{LINK_MAC}").status_code == 404


def test_link_quality_legacy_and_compaction(session):
    from src.link_quality import compact, report, save_quality
    from src.models import LinkQuality

    for n in range(3):
        record(session, NOW - timedelta(seconds=30 - n * 10), {"Google": None})
    for n, ms in enumerate([10, 14, None, 22, 18]):
        save_quality(session, NOW + timedelta(seconds=n * 10), {"Google": 1}, {"Google": ms})
    session.flush()
    start, end = NOW - timedelta(hours=1), NOW + timedelta(hours=1)
    data = report(session, start, end)
    total = data["series"]["Google"]["total"]
    assert data["legacy"] and total["loss"] == 20 and total["failure"] == 37.5
    assert (total["minimum"], total["average"], total["maximum"], total["p95"], total["jitter"]) == (10, 16, 22, 22, 4)
    compact(session, NOW + timedelta(days=8))
    session.commit()
    assert session.query(LinkQuality).one().hourly
    assert report(session, start, end)["series"]["Google"]["total"] == total
    compact(session, NOW + timedelta(days=91))
    assert session.query(LinkQuality).count() == 0


def test_quality_ranges_and_diagnosis(client):
    from src.link_quality import diagnosis

    with patch("src.adapters.adapters", return_value=[]):
        assert client.get("/api/v1/internet/quality?hours=1").json()["series"] == {}
        assert client.get("/api/v1/internet/quality?hours=-1").status_code == 422
        assert client.get("/api/v1/internet/quality?start=2026-01-01T00:00:00Z").status_code == 422
    assert "ISP" in diagnosis(DOWN, {})
    assert "management" in diagnosis({**UP, "Router": None}, {"Router": 3})
    assert "LAN" in diagnosis(dict.fromkeys(UP), {})
    assert "Google" in diagnosis({**UP, "Google": None}, {})
