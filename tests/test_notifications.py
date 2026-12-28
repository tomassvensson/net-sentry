"""Tests for presence notifications, watch settings and the full port scan."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool

from src.api import app, get_db, set_engine
from src.database import get_session
from src.models import Base, CollectorRun, Device, Notification, PresenceWatch, VisibilityWindow
from src.notifications import (
    ARRIVED,
    COLLECTOR_OFFLINE,
    COLLECTOR_ONLINE,
    LEFT,
    evaluate_notifications,
    format_duration,
    initialise_watch,
)
from src.port_scanner import OpenPort

if TYPE_CHECKING:
    from collections.abc import Generator

    from sqlalchemy.orm import Session

MAC = "B8:27:EB:01:02:0A"
MAC2 = "B8:27:EB:01:02:0B"
T0 = datetime(2026, 12, 7, 8, tzinfo=UTC)


def _naive(value: datetime) -> datetime:
    return value.replace(tzinfo=None)


def _m(minutes: float) -> datetime:
    return T0 + timedelta(minutes=minutes)


class Clock:
    """Drive a fake collector and device sightings minute by minute."""

    def __init__(self, session: Session) -> None:
        self.session = session
        self.run = CollectorRun(started_at=_naive(_m(0)), last_heartbeat_at=_naive(_m(0)), interval_seconds=60)
        session.add(self.run)
        session.flush()

    def heartbeat(self, minute: float) -> None:
        self.run.last_heartbeat_at = _naive(_m(minute))

    def restart(self, minute: float) -> None:
        self.run = CollectorRun(
            started_at=_naive(_m(minute)), last_heartbeat_at=_naive(_m(minute)), interval_seconds=60
        )
        self.session.add(self.run)

    def seen(self, mac: str, minute: float) -> None:
        latest = (
            self.session.query(VisibilityWindow)
            .filter_by(mac_address=mac)
            .order_by(VisibilityWindow.last_seen.desc())
            .first()
        )
        when = _naive(_m(minute))
        if latest is not None and when - latest.last_seen <= timedelta(minutes=5):
            latest.last_seen = when
        else:
            self.session.add(VisibilityWindow(mac_address=mac, first_seen=when, last_seen=when))

    def evaluate(self, minute: float) -> list[tuple[str, str | None]]:
        self.session.flush()
        return [(n.kind, n.mac_address) for n in evaluate_notifications(self.session, _m(minute))]


@pytest.fixture
def clock(db_session: Session) -> Clock:
    db_session.add_all(
        [
            Device(mac_address=MAC, device_type="wifi_client", label="Phone"),
            Device(mac_address=MAC2, device_type="network"),
        ]
    )
    return Clock(db_session)


def _watch(session: Session, mac: str = MAC, **settings: object) -> PresenceWatch:
    values = {"leave_after_minutes": 10, "arrive_after_minutes": 20, "cooldown_minutes": 0} | settings
    watch = PresenceWatch(mac_address=mac, suppressed_count=0, **values)
    session.add(watch)
    session.flush()
    initialise_watch(session, watch, _m(0))
    return watch


def test_format_duration():
    assert format_duration(timedelta(seconds=20)) == "under a minute"
    assert format_duration(timedelta(minutes=125)) == "2h 5m"
    assert format_duration(timedelta(days=3, hours=4, minutes=9)) == "3d 4h"


def test_creating_a_watch_never_notifies_immediately(db_session, clock):
    clock.seen(MAC, 0)
    _watch(db_session)
    assert clock.evaluate(0.5) == []


def test_leave_then_arrive_with_separate_thresholds(db_session, clock):
    clock.seen(MAC, 0)
    _watch(db_session)
    for minute in range(1, 10):
        clock.heartbeat(minute)
        assert clock.evaluate(minute) == []
    clock.heartbeat(10)
    assert clock.evaluate(10) == [(LEFT, MAC)]
    clock.heartbeat(11)
    assert clock.evaluate(11) == []  # only once per absence
    # Back after 15 min: shorter than arrive_after (20) -> no arrival notification.
    clock.heartbeat(15)
    clock.seen(MAC, 15)
    assert clock.evaluate(15) == []
    # Away again, back after 30 min -> left, then arrived.
    clock.heartbeat(26)
    assert clock.evaluate(26) == [(LEFT, MAC)]
    clock.heartbeat(45)
    clock.seen(MAC, 45)
    assert clock.evaluate(45) == [(ARRIVED, MAC)]
    message = db_session.query(Notification).filter_by(kind=ARRIVED).one().message
    assert "after 30m away" in message


def test_collector_downtime_does_not_count_as_absence(db_session, clock):
    clock.seen(MAC, 0)
    _watch(db_session)
    clock.heartbeat(2)
    assert clock.evaluate(2) == []
    # Collector stops; long after its tolerance, one offline notice and no "left".
    assert clock.evaluate(120) == [(COLLECTOR_OFFLINE, None)]
    assert clock.evaluate(121) == []
    # Collector restarts: one "running again"; absence so far counts only observed time (2 min + tolerance).
    clock.restart(180)
    assert clock.evaluate(180) == [(COLLECTOR_ONLINE, None)]
    clock.heartbeat(185)
    assert clock.evaluate(185) == []
    clock.heartbeat(190)
    assert clock.evaluate(190) == [(LEFT, MAC)]


def test_cooldown_counts_hidden_changes(db_session, clock):
    clock.seen(MAC, 0)
    _watch(db_session, cooldown_minutes=60, arrive_after_minutes=5, leave_after_minutes=5)
    clock.heartbeat(5)
    assert clock.evaluate(5) == [(LEFT, MAC)]
    clock.heartbeat(12)
    clock.seen(MAC, 12)
    assert clock.evaluate(12) == []  # arrival suppressed by cooldown
    clock.heartbeat(70)
    assert clock.evaluate(70) == [(LEFT, MAC)]
    assert (
        "1 earlier change(s) were not shown"
        in db_session.query(Notification).order_by(Notification.id.desc()).first().message
    )


def test_simultaneous_changes_share_a_batch(db_session, clock):
    clock.seen(MAC, 0)
    clock.seen(MAC2, 0)
    _watch(db_session)
    _watch(db_session, MAC2)
    clock.heartbeat(10)
    assert sorted(clock.evaluate(10)) == [(LEFT, MAC), (LEFT, MAC2)]
    assert db_session.query(Notification.batch_id).distinct().count() == 1


def test_disabled_kinds_are_not_sent(db_session, clock):
    clock.seen(MAC, 0)
    _watch(db_session, notify_leave=False, notify_arrive=False)
    clock.heartbeat(30)
    assert clock.evaluate(30) == []


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------
@pytest.fixture
def engine():
    eng = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(eng)
    with get_session(eng) as session:
        session.add(Device(mac_address=MAC, device_type="network", ip_address="192.0.2.10"))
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
        c.get("/")
        c.headers["X-CSRFToken"] = c.cookies["csrftoken"]
        yield c
    app.dependency_overrides.clear()
    set_engine(None)


def test_watch_crud_and_table_bell(client):
    assert client.get(f"/api/v1/devices/{MAC}/watch").json() == {"watch": None}
    form = {"notify_leave": "true", "leave_after_minutes": "5", "notify_arrive": "false", "cooldown_minutes": "0"}
    response = client.put(f"/api/v1/devices/{MAC}/watch", data=form)
    assert response.status_code == 200
    assert response.json()["watch"]["leave_after_minutes"] == 5
    assert response.json()["watch"]["notify_arrive"] is False
    assert 'class="watch-bell"' in client.get("/").text
    assert "Turn off" in client.get(f"/devices/{MAC}").text
    assert client.delete(f"/api/v1/devices/{MAC}/watch").json() == {"watch": None}
    assert 'class="watch-bell"' not in client.get("/").text


@pytest.mark.parametrize(
    "form",
    [
        {"notify_leave": "false", "notify_arrive": "false"},
        {"notify_leave": "true", "leave_after_minutes": "0"},
        {"notify_leave": "true", "cooldown_minutes": "-1"},
    ],
)
def test_watch_validation(client, form):
    assert client.put(f"/api/v1/devices/{MAC}/watch", data=form).status_code == 422


def test_watch_unknown_device(client):
    assert client.put("/api/v1/devices/00:00:00:00:00:00/watch", data={"notify_leave": "true"}).status_code == 404


def test_list_and_dismiss_notifications(client, engine):
    with get_session(engine) as session:
        for index in range(3):
            session.add(
                Notification(
                    created_at=_naive(T0),
                    batch_id="b1",
                    kind=LEFT,
                    mac_address=MAC,
                    title=f"t{index}",
                    message="m",
                )
            )
    body = client.get("/api/v1/notifications").json()
    assert body["unread"] == 3
    ids = [item["id"] for item in body["notifications"]]
    assert client.post("/api/v1/notifications/read", data={"ids": str(ids[0])}).json() == {"marked": 1}
    assert client.get("/api/v1/notifications").json()["unread"] == 2
    assert client.post("/api/v1/notifications/read", data={"ids": "x"}).status_code == 422
    assert client.post("/api/v1/notifications/read", data={"ids": "all"}).json() == {"marked": 2}
    assert len(client.get("/api/v1/notifications?unread=false").json()["notifications"]) == 3


def test_pages_include_toasts(client):
    for path in ("/", f"/devices/{MAC}", f"/devices/{MAC}/timeline", "/nearby", "/radio"):
        assert "/static/js/notifications.js" in client.get(path).text, path


def test_full_port_scan_scans_all_ports_and_marks_device(client, engine):
    calls = {}

    def fake_scan(address, ports, timeout, max_workers, on_progress=None):
        calls["ports"] = len(ports)
        for done in (256, len(ports)):
            on_progress(done, [OpenPort(32400, "32400")])
        return [OpenPort(32400, "32400")]

    with (
        patch("src.web_port_scan.WebPortScan._reachable", return_value=True),
        patch("src.web_port_scan.scan_host_ports", side_effect=fake_scan),
    ):
        response = client.post(f"/api/v1/port-scan?mac_address={MAC}&full=true")
        assert response.status_code == 202
    assert calls["ports"] == 65535
    status = client.get("/api/v1/port-scan").json()
    assert status["full"] is True
    assert status["ports_done"] == 65535
    assert status["open_found"] == 1
    with get_session(engine) as session:
        device = session.query(Device).filter_by(mac_address=MAC).one()
        assert device.open_ports == "32400/32400"
        assert device.full_port_scan_at is not None
        assert device.quick_port_scan_at is None
    page = client.get(f"/devices/{MAC}").text
    assert "full scan of all 65,535 TCP ports" in page
    assert "Last full scan</span><span><time" in page
    assert "Last quick scan</span><span>-</span>" in page


def test_quick_port_scan_records_its_time_and_keeps_the_full_scan_time(client, engine):
    full_at = datetime(2026, 1, 2, 3, 4, tzinfo=UTC)
    with get_session(engine) as session:
        session.query(Device).filter_by(mac_address=MAC).one().full_port_scan_at = full_at
    page = client.get(f"/devices/{MAC}").text
    assert "Last quick scan</span><span>-</span>" in page
    with (
        patch("src.web_port_scan.WebPortScan._reachable", return_value=True),
        patch("src.web_port_scan.scan_host_ports", return_value=[OpenPort(22, "ssh")]),
    ):
        assert client.post(f"/api/v1/port-scan?mac_address={MAC}").status_code == 202
    assert client.get("/api/v1/port-scan").json()["state"] != "running"
    with get_session(engine) as session:
        device = session.query(Device).filter_by(mac_address=MAC).one()
        assert device.open_ports == "22/ssh"
        assert device.quick_port_scan_at is not None
        assert device.full_port_scan_at.replace(tzinfo=UTC) == full_at
    body = client.get(f"/api/v1/devices/{MAC}").json()
    assert body["quick_port_scan_at"] and body["full_port_scan_at"].startswith("2026-01-02T03:04")
    page = client.get(f"/devices/{MAC}").text
    assert 'Last quick scan</span><span><time class="local-time"' in page
    assert '<time class="compact-age" datetime="2026-01-02T03:04:00+00:00"' in page
    assert "Showing the result of the quick scan" in page


def test_full_port_scan_needs_one_device(client):
    assert client.post("/api/v1/port-scan?full=true").status_code == 422


def test_messages_mark_times_for_the_browser(db_session, clock):
    clock.seen(MAC, 0)
    _watch(db_session)
    clock.heartbeat(10)
    clock.evaluate(10)
    message = db_session.query(Notification).one().message
    assert "{t:2026-12-07T08:00:00+00:00}" in message
    assert "UTC" not in message


def test_send_test_notification(client):
    response = client.post(f"/api/v1/devices/{MAC}/watch/test")
    assert response.status_code == 200
    assert response.json()["kind"] == "test"
    unread = client.get("/api/v1/notifications").json()
    assert unread["unread"] == 1
    assert unread["notifications"][0]["mac_address"] == MAC
    assert client.post("/api/v1/devices/00:00:00:00:00:00/watch/test").status_code == 404
    assert 'id="watch-test"' in client.get(f"/devices/{MAC}").text


def test_every_page_uses_shared_theme_icon(client):
    for path in ("/", f"/devices/{MAC}", f"/devices/{MAC}/timeline", "/nearby", "/radio"):
        html = client.get(path).text
        assert "net-sentry-theme" in html, path  # theme script is inlined (no render-blocking request)
        assert '<script src="/static/js/htmx.min.js"></script>' not in html, path
        assert "data-theme-toggle" in html, path
        assert "Toggle theme" not in html, path
        assert "/static/js/local-time.js" in html, path
    assert client.get("/static/js/theme.js").status_code == 200


def test_presence_policy_holds_departure_and_ignores_weak_updates(db_session, clock):
    device = db_session.query(Device).filter_by(mac_address=MAC).one()
    device.preferences = {"profile": "phone", "minimum": 75}
    device.observations = {"signals": {"Ping reply": _m(0).timestamp()}}
    _watch(db_session, leave_after_minutes=1)
    for minute in range(1, 5):
        clock.heartbeat(minute)
        clock.seen(MAC, minute)
        device.observations = {"signals": {"Ping reply": _m(0).timestamp(), "IPv4 neighbour": _m(minute).timestamp()}}
        assert clock.evaluate(minute) == ([(LEFT, MAC)] if minute == 4 else [])


def test_saving_a_temporary_watch_makes_it_permanent(client, engine):
    with get_session(engine) as session:
        session.add(
            PresenceWatch(mac_address=MAC, automatic_until=datetime.now(UTC).replace(tzinfo=None) + timedelta(days=7))
        )
    assert 'id="temporary-watch"' in client.get(f"/devices/{MAC}").text
    assert "data-temporary-watches" in client.get("/alerts").text
    url = f"/api/v1/devices/{MAC}/watch"
    assert client.get(url).json()["watch"]["automatic_until"]
    assert client.put(url, data={"notify_arrive": "true"}).json()["watch"]["automatic_until"] is None
    assert 'id="temporary-watch"' not in client.get(f"/devices/{MAC}").text


def test_departure_waits_for_scan_to_finish(db_session, clock):
    from src.operations import monitor

    clock.seen(MAC, 0)
    clock.seen(MAC2, 0)
    _watch(db_session)
    _watch(db_session, MAC2)
    clock.heartbeat(11)
    with monitor.scan():
        assert clock.evaluate(11) == []
        clock.seen(MAC, 11)
        assert clock.evaluate(11) == []
    assert clock.evaluate(11) == [(LEFT, MAC2)]
