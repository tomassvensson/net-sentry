"""Tests for device trust status, collector uptime and the presence calendar."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool

from src.api import app, get_db, set_engine
from src.database import get_session
from src.device_status import TRUST_STATUS_KEYS, TRUST_STATUSES, get_trust_status
from src.models import Base, CollectorRun, Device, VisibilityWindow
from src.presence_calendar import (
    ABSENT,
    COLLECTOR_OFF,
    NO_DATA,
    PRESENT,
    classify_presence,
    record_collector_heartbeat,
    run_tolerance,
)

if TYPE_CHECKING:
    from collections.abc import Generator

    from sqlalchemy.orm import Session

MAC = "B8:27:EB:01:02:09"
T0 = datetime(2026, 12, 7, tzinfo=UTC)  # a Monday


def _h(hours: float) -> datetime:
    return T0 + timedelta(hours=hours)


def _states(segments):
    return [(s.state, (s.start - T0).total_seconds() / 3600, (s.end - T0).total_seconds() / 3600) for s in segments]


# ---------------------------------------------------------------------------
# classify_presence
# ---------------------------------------------------------------------------
def test_classifies_present_absent_off_and_no_data():
    runs = [(_h(2), _h(5), 300), (_h(10), _h(20), 300)]
    windows = [(_h(3), _h(4)), (_h(12), _h(13))]
    tol = run_tolerance(300).total_seconds() / 3600
    result = _states(classify_presence(windows, runs, _h(0), _h(24), now=_h(30)))
    assert result == [
        (NO_DATA, 0, 2),
        (ABSENT, 2, 3),
        (PRESENT, 3, 4),
        (ABSENT, 4, 5 + tol),
        (COLLECTOR_OFF, 5 + tol, 10),
        (ABSENT, 10, 12),
        (PRESENT, 12, 13),
        (ABSENT, 13, 20 + tol),
        (COLLECTOR_OFF, 20 + tol, 24),
    ]


def test_present_wins_over_collector_off_and_no_history():
    result = _states(classify_presence([(_h(1), _h(2))], [], _h(0), _h(3), now=_h(10)))
    assert result == [(NO_DATA, 0, 1), (PRESENT, 1, 2), (NO_DATA, 2, 3)]


def test_nothing_is_classified_after_now_and_running_collector_extends_to_now():
    result = _states(classify_presence([], [(_h(0), _h(5), 300)], _h(0), _h(24), now=_h(5)))
    assert result == [(ABSENT, 0, 5)]
    assert classify_presence([], [], _h(10), _h(12), now=_h(5)) == []


def test_single_sighting_is_reported_as_instant_and_naive_times_are_utc():
    naive = _h(2).replace(tzinfo=None)
    segments = classify_presence([(naive, naive)], [(_h(0).replace(tzinfo=None), _h(4), 300)], _h(0), _h(3), _h(9))
    assert (PRESENT, 2, 2) in _states(segments)
    assert all(s.start.tzinfo is not None for s in segments)


# ---------------------------------------------------------------------------
# record_collector_heartbeat
# ---------------------------------------------------------------------------
def test_heartbeat_extends_run_and_starts_new_run_after_gap(db_session: Session):
    record_collector_heartbeat(db_session, 300, _h(0))
    record_collector_heartbeat(db_session, 300, _h(0) + timedelta(minutes=5))
    db_session.flush()
    assert db_session.query(CollectorRun).count() == 1
    gap = run_tolerance(300) + timedelta(minutes=5)
    record_collector_heartbeat(db_session, 300, _h(0) + gap + timedelta(minutes=5))
    record_collector_heartbeat(db_session, 60, _h(0) + gap + timedelta(minutes=6))  # interval changed
    db_session.flush()
    runs = db_session.query(CollectorRun).order_by(CollectorRun.id).all()
    assert len(runs) == 3
    assert runs[0].last_heartbeat_at == (_h(0) + timedelta(minutes=5)).replace(tzinfo=None)


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------
@pytest.fixture(autouse=True)
def reset_api_rate_limits():
    """60 statuses are 60 status changes: tests must not share the per-minute allowance."""
    from src.api import limiter

    limiter.reset()


@pytest.fixture
def engine():
    eng = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(eng)
    with get_session(eng) as session:
        session.add(Device(mac_address=MAC, device_type="network", device_name="Calendar test"))
        now = datetime.now(UTC).replace(tzinfo=None)
        session.add(
            VisibilityWindow(mac_address=MAC, first_seen=now - timedelta(hours=3), last_seen=now - timedelta(hours=2))
        )
        session.add(CollectorRun(started_at=now - timedelta(hours=5), last_heartbeat_at=now, interval_seconds=300))
    try:
        yield eng
    finally:
        eng.dispose()


@pytest.fixture
def client(engine):
    def _override() -> Generator[Session]:
        with get_session(engine) as session:
            yield session

    set_engine(engine)
    app.dependency_overrides[get_db] = _override
    with TestClient(app, base_url="http://localhost") as c:
        yield c
    app.dependency_overrides.clear()
    set_engine(None)


def _patch_status(client, mac: str, status: str):
    client.get("/")  # issues the CSRF cookie
    return client.patch(
        f"/api/v1/devices/{mac}/status", data={"status": status}, headers={"X-CSRFToken": client.cookies["csrftoken"]}
    )


def test_new_devices_default_to_not_set(client):
    assert client.get(f"/api/v1/devices/{MAC}").json()["trust_status"] == "not_set"
    assert f'data-status-mac="{MAC}"' in client.get("/").text
    assert 'data-status="not_set"' in client.get("/api/v1/devices-table").text


@pytest.mark.parametrize("status", TRUST_STATUS_KEYS)
def test_status_can_be_set_and_is_shown(client, status):
    response = _patch_status(client, MAC, status)
    assert response.status_code == 200
    assert response.json()["trust_status"] == status
    assert client.get(f"/api/v1/devices/{MAC}").json()["trust_status"] == status
    info = get_trust_status(status)
    assert response.json()["tone"] == info.tone
    assert response.json()["description"] == info.description
    assert f'data-status="{status}"' in client.get("/api/v1/devices-table").text
    assert f'id="status-{status}" value="{status}" checked' in client.get(f"/devices/{MAC}").text
    assert info.icon in client.get("/api/v1/devices-table").text


def test_status_choices_cover_requested_groups():
    labels = [status.label for status in TRUST_STATUSES]
    assert len(labels) == len(set(labels)) == 60
    assert len({status.icon for status in TRUST_STATUSES}) == 60  # every icon tells its status apart
    assert {"Business", "Cluster 1", "Cluster 2", "Office"} <= set(labels)
    assert {status.tone for status in TRUST_STATUSES} <= {"unset", "good", "work", "group", "info", "neutral", "bad"}
    assert all(len(status.key) <= 20 for status in TRUST_STATUSES)  # devices.trust_status is VARCHAR(20)


def test_dashboard_offers_every_status_in_the_quick_picker(client):
    page = client.get("/").text
    assert 'id="status-menu"' in page
    for status in TRUST_STATUSES:
        assert f'data-status-option="{status.key}"' in page
    assert "/static/js/status-picker.js" in page


def test_operator_edits_do_not_move_a_device_up_the_default_order(client, engine):
    earlier = datetime(2026, 1, 1, 12, 0)
    with get_session(engine) as session:
        session.query(Device).filter_by(mac_address=MAC).update({"updated_at": earlier})
    assert _patch_status(client, MAC, "cluster_1").status_code == 200
    csrf = client.cookies.get("csrftoken")
    response = client.patch(
        f"/api/v1/devices/{MAC}/notes", data={"label": "Desk", "notes": "n"}, headers={"X-CSRFToken": csrf}
    )
    assert response.status_code == 200
    body = client.get(f"/api/v1/devices/{MAC}").json()
    assert (body["trust_status"], body["label"]) == ("cluster_1", "Desk")
    assert body["updated_at"] == earlier.isoformat()


def test_status_rejects_unknown_values_and_devices(client):
    assert _patch_status(client, MAC, "evil").status_code == 422
    assert _patch_status(client, "00:00:00:00:00:00", "known").status_code == 404


def test_dashboard_sorts_by_status(client):
    response = client.get("/?sort=status&order=desc")
    assert response.status_code == 200


def test_presence_endpoint_returns_segments(client):
    now = datetime.now(UTC)
    response = client.get(
        f"/api/v1/devices/{MAC}/presence",
        params={"start": (now - timedelta(hours=6)).isoformat(), "end": (now + timedelta(hours=1)).isoformat()},
    )
    assert response.status_code == 200
    states = [s["state"] for s in response.json()["segments"]]
    assert states == [NO_DATA, ABSENT, PRESENT, ABSENT]


@pytest.mark.parametrize(
    ("start", "end", "code"),
    [
        ("2026-01-01T00:00:00", "2026-01-02T00:00:00+00:00", 422),
        ("2026-01-02T00:00:00+00:00", "2026-01-01T00:00:00+00:00", 422),
        ("2025-01-01T00:00:00+00:00", "2026-06-01T00:00:00+00:00", 422),
    ],
)
def test_presence_endpoint_validates_range(client, start, end, code):
    assert client.get(f"/api/v1/devices/{MAC}/presence", params={"start": start, "end": end}).status_code == code


def test_presence_endpoint_unknown_device(client):
    params = {"start": "2026-01-01T00:00:00+00:00", "end": "2026-01-02T00:00:00+00:00"}
    assert client.get("/api/v1/devices/00:00:00:00:00:00/presence", params=params).status_code == 404


def test_timeline_page_has_calendar_and_prominent_back_button(client):
    page = client.get(f"/devices/{MAC}/timeline").text
    assert 'id="presence-calendar"' in page
    assert "/static/js/presence-calendar.js" in page
    assert 'class="back-btn"' in page
    assert 'class="back-btn"' in client.get(f"/devices/{MAC}").text
    assert client.get("/static/js/presence-calendar.js").status_code == 200
    assert client.get("/static/css/nav.css").status_code == 200


def test_device_tags_preserve_existing_status_and_filter_on_additional_tags(client):
    assert _patch_status(client, MAC, "family").json()["tags"] == ["family"]

    def select(tag, selected=True):
        response = client.patch(
            f"/api/v1/devices/{MAC}/status",
            data={"status": tag, "selected": selected},
            headers={"X-CSRFToken": client.cookies["csrftoken"]},
        )
        assert response.status_code == 200
        return response.json()["tags"]

    assert select("cluster_1") == select("cluster_1") == ["family", "cluster_1"]
    assert client.get(f"/api/v1/devices/{MAC}").json()["tags"] == ["family", "cluster_1"]
    assert f'data-status-mac="{MAC}"' in client.get("/api/v1/devices-table?status=cluster_1").text
    assert f'data-status-mac="{MAC}"' not in client.get("/api/v1/devices-table?status=not_set").text
    assert select("family", False) == ["cluster_1"]
    assert select("cluster_1", False) == ["not_set"]
    assert select("known") == ["known"]
    assert select("office") == ["known", "office"]
    assert select("not_set") == ["not_set"]
