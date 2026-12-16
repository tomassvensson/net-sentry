"""Notifications for nearby devices becoming visible. Nothing here sends to a real service."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from src.api import app, get_db, set_engine
from src.config import AppConfig
from src.database import get_session
from src.models import NearbyWatch, Notification, PresenceWatch
from src.notification_channels import Outgoing, deliver, deliver_pending, send_ntfy
from src.notifications import NEARBY_TEST, NEARBY_VISIBLE, _collector_channels
from src.presence_calendar import record_collector_heartbeat
from src.windows_nearby import NearbyCapture, store_nearby_capture

if TYPE_CHECKING:
    from collections.abc import Generator

T0 = datetime(2026, 12, 16, 8, tzinfo=UTC)
URL = "/api/v1/nearby/notifications"


def watch(session, **settings) -> None:
    values = {
        "identity": "*",
        "notify_new": True,
        "notify_return": True,
        "away_minutes": 5,
        "cooldown_minutes": 0,
        "channels": "toast",
        "suppressed_count": 0,
    }
    session.add(NearbyWatch(**{**values, **settings}))
    session.flush()


def round_(session, minute: float, *names: str, protocols: int = 3) -> None:
    when = T0 + timedelta(minutes=minute)
    record_collector_heartbeat(session, 60, when)
    capture = NearbyCapture()
    capture.started_at = capture.completed_at = when
    capture.protocols_started = protocols
    for name in names:
        row = {"identity": name, "source": "Bluetooth", "name": name, "address": None}
        capture.append({**row, "manufacturer": None, "model": None})
    store_nearby_capture(session, capture)
    session.flush()


def sent(session) -> list[str]:
    return [n.title for n in session.query(Notification).filter_by(kind=NEARBY_VISIBLE).order_by(Notification.id)]


def test_silent_until_switched_on(db_session) -> None:
    round_(db_session, 0, "Phone")
    assert sent(db_session) == []


def test_switching_on_does_not_announce_what_is_already_visible(db_session) -> None:
    round_(db_session, 0, "Phone")
    watch(db_session)
    round_(db_session, 1, "Phone")
    assert sent(db_session) == []


def test_first_sighting_notifies_once(db_session) -> None:
    watch(db_session)
    for minute in range(3):
        round_(db_session, minute, "Phone")
    assert sent(db_session) == ["Phone is visible nearby"]


def test_one_notification_for_one_round(db_session) -> None:
    watch(db_session)
    round_(db_session, 0, *(f"Device {i}" for i in range(12)))
    assert sent(db_session) == ["12 nearby devices became visible"]
    assert "and 4 more" in db_session.query(Notification).one().message


@pytest.mark.parametrize(("missed_minutes", "count"), [(2, 0), (4, 1), (30, 1)])
def test_return_needs_the_time_away(db_session, missed_minutes, count) -> None:
    round_(db_session, 0, "Phone")
    watch(db_session)
    for minute in range(1, missed_minutes + 1):
        round_(db_session, minute)
    round_(db_session, missed_minutes + 1, "Phone")
    assert len(sent(db_session)) == count


def test_zero_minutes_still_needs_a_missed_round(db_session) -> None:
    round_(db_session, 0, "Phone")
    watch(db_session, away_minutes=0)
    round_(db_session, 1, "Phone")
    assert sent(db_session) == []
    round_(db_session, 2)
    round_(db_session, 3, "Phone")
    assert len(sent(db_session)) == 1


def test_stopped_collector_is_not_time_away(db_session) -> None:
    round_(db_session, 0, "Phone")
    watch(db_session, away_minutes=15)
    round_(db_session, 600)  # one round after ten hours off
    round_(db_session, 601, "Phone")
    assert sent(db_session) == []


@pytest.mark.parametrize("protocols", [0, 2])
def test_failed_discovery_is_not_a_miss(db_session, protocols) -> None:
    round_(db_session, 0, "Phone")
    watch(db_session)
    for minute in range(1, 20):
        round_(db_session, minute, protocols=protocols)
    round_(db_session, 20, "Phone")
    assert sent(db_session) == []


def test_two_of_three_protocols_every_time_still_works(db_session) -> None:
    round_(db_session, 0, "Phone", protocols=2)
    watch(db_session)
    for minute in range(1, 8):
        round_(db_session, minute, protocols=2)
    round_(db_session, 8, "Phone", protocols=2)
    assert len(sent(db_session)) == 1


@pytest.mark.parametrize(("new", "back", "titles"), [(True, False, ["B"]), (False, True, ["A"])])
def test_each_kind_can_be_switched_off(db_session, new, back, titles) -> None:
    round_(db_session, 0, "A")
    watch(db_session, notify_new=new, notify_return=back, away_minutes=0)
    round_(db_session, 1)
    round_(db_session, 2, "A", "B")
    assert sent(db_session) == [f"{name} is visible nearby" for name in titles]


def test_limit_counts_what_it_holds_back(db_session) -> None:
    watch(db_session, cooldown_minutes=10)
    round_(db_session, 0, "A")
    round_(db_session, 1, "B", "C")
    round_(db_session, 11, "D")
    assert sent(db_session) == ["A is visible nearby", "D is visible nearby"]
    last = db_session.query(Notification).order_by(Notification.id.desc()).first()
    assert "2 earlier sighting(s)" in last.message


def test_broadcast_names_cannot_inject_markers_or_mentions(db_session) -> None:
    watch(db_session)
    round_(db_session, 0, "<!channel> {t:2000-01-01}")
    title = db_session.query(Notification).one().title
    assert not set("<>{}") & set(title)


def test_visible_device_is_delivered_to_the_saved_topic(in_memory_engine) -> None:
    with get_session(in_memory_engine) as session:
        watch(session, channels="ntfy:example-topic", timezone="Europe/Berlin")
        round_(session, 0, "Phone")
    with patch("src.notification_channels._post_json", return_value=200) as post:
        assert deliver_pending(in_memory_engine, AppConfig(), T0 + timedelta(minutes=1)) == 1
    payload = post.call_args.args[1]
    assert payload["topic"] == "example-topic" and payload["title"] == "Phone is visible nearby"
    assert "09:00 CET" in payload["message"]


def test_collector_messages_reach_every_topic_and_the_default(db_session) -> None:
    db_session.add(PresenceWatch(mac_address="02:00:00:00:00:01", channels="toast,ntfy:one", suppressed_count=0))
    db_session.add(PresenceWatch(mac_address="02:00:00:00:00:02", channels="ntfy", suppressed_count=0))
    watch(db_session, channels="ntfy:two")
    spec, _ = _collector_channels(db_session)
    config = AppConfig()
    config.notifications.ntfy_default_topic = "fallback"
    with patch("src.notification_channels._post_json", return_value=200) as post:
        deliver(Outgoing(None, "collector_offline", "t", "m", None, spec, None), config)
    assert sorted(call.args[1]["topic"] for call in post.call_args_list) == ["fallback", "one", "two"]


def test_phone_notification_opens_the_nearby_page() -> None:
    config = AppConfig()
    config.notifications.public_url = "http://sentry.example/"
    with patch("src.notification_channels._post_json", return_value=200) as post:
        send_ntfy(Outgoing(None, NEARBY_VISIBLE, "t", "m", None, "ntfy:x", None), "x", config)
    assert post.call_args.args[1]["click"] == "http://sentry.example/nearby"


def test_own_setting_works_with_the_general_one_off(db_session) -> None:
    round_(db_session, 0, "A", "B")
    watch(db_session, identity="A", notify_new=False, away_minutes=0)
    round_(db_session, 1)
    round_(db_session, 2, "A", "B")
    assert sent(db_session) == ["A is visible nearby"]


def test_own_setting_replaces_the_general_one(db_session) -> None:
    round_(db_session, 0, "A", "B")
    watch(db_session, away_minutes=0)
    watch(db_session, identity="A", notify_new=False, away_minutes=30)
    round_(db_session, 1)
    round_(db_session, 2, "A", "B")
    assert sent(db_session) == ["B is visible nearby"]


def test_never_silences_only_that_device(db_session) -> None:
    round_(db_session, 0, "A", "B")
    watch(db_session, away_minutes=0)
    watch(db_session, identity="A", notify_new=False, notify_return=False)
    round_(db_session, 1)
    round_(db_session, 2, "A", "B")
    assert sent(db_session) == ["B is visible nearby"]


def test_each_setting_has_its_own_channels_and_limit(db_session) -> None:
    round_(db_session, 0, "A", "B", "C")
    watch(db_session, away_minutes=0, cooldown_minutes=60)
    watch(db_session, identity="A", notify_new=False, away_minutes=0, channels="ntfy:only-a")
    for minute in (1, 3):
        round_(db_session, minute)
        round_(db_session, minute + 1, "A", "B", "C")
    made = [(n.title, n.channels) for n in db_session.query(Notification).filter_by(kind=NEARBY_VISIBLE)]
    assert sorted(made) == [
        ("2 nearby devices became visible", "toast"),
        ("A is visible nearby", "ntfy:only-a"),
        ("A is visible nearby", "ntfy:only-a"),
    ]


def test_collector_messages_skip_never_settings(db_session) -> None:
    watch(db_session, channels="ntfy:wanted")
    watch(db_session, identity="A", notify_new=False, notify_return=False, channels="mqtt")
    assert _collector_channels(db_session)[0] == "ntfy:wanted"


@pytest.fixture()
def client(in_memory_engine) -> Generator[TestClient]:
    def database():
        with get_session(in_memory_engine) as session:
            yield session

    set_engine(in_memory_engine)
    app.dependency_overrides[get_db] = database
    with (
        patch("src.api.is_auth_enabled", return_value=False),
        patch("src.api._notification_config", return_value=AppConfig()),
    ):
        client = TestClient(app, base_url="http://localhost")
        client.get("/nearby")
        client.headers["X-CSRFToken"] = client.cookies.get("csrftoken", "")
        yield client
    app.dependency_overrides.clear()
    set_engine(None)


def test_settings_round_trip(client) -> None:
    assert client.get(URL).json() == {"watch": None}
    form = {"notify_new": "true", "away_minutes": "7", "channels": ["toast", "ntfy"], "ntfy_topic": "example-topic"}
    assert client.put(URL, data=form).status_code == 200
    saved = client.get(URL).json()["watch"]
    assert (saved["notify_new"], saved["notify_return"], saved["away_minutes"]) == (True, False, 7)
    assert (saved["channels"], saved["ntfy_topic"]) == (["toast", "ntfy"], "example-topic")
    assert 'value="example-topic"' in client.get("/nearby").text
    assert client.delete(URL).json() == {"watch": None}
    assert client.get(URL).json() == {"watch": None}


@pytest.mark.parametrize(
    "form",
    [
        {"channels": "toast"},
        {"notify_new": "true", "channels": "ntfy"},
        {"notify_new": "true", "channels": "ntfy", "ntfy_topic": "has space"},
        {"notify_new": "true", "channels": "webhook"},
        {"notify_new": "true", "away_minutes": "-1"},
    ],
)
def test_invalid_settings_are_rejected(client, form) -> None:
    assert client.put(URL, data=form).status_code == 422


def test_device_setting_round_trip(client, in_memory_engine) -> None:
    identity = "a" * 64
    with get_session(in_memory_engine) as session:
        round_(session, 0, identity)
    url = f"/api/v1/nearby/devices/{identity}/notifications"
    assert client.get(url).json() == {"mode": "default", "watch": None}
    form = {"mode": "own", "away_minutes": "12", "channels": "ntfy", "ntfy_topic": "example-topic"}
    assert client.put(url, data=form).status_code == 200
    saved = client.get(url).json()
    assert saved["mode"] == "own"
    assert (saved["watch"]["away_minutes"], saved["watch"]["ntfy_topic"]) == (12, "example-topic")
    assert 'value="example-topic"' in client.get(f"/nearby/{identity}").text
    assert "Own settings" in client.get("/nearby").text
    assert client.get(URL).json() == {"watch": None}  # the general setting is untouched
    assert client.put(url, data={"mode": "never"}).json() == {"mode": "never", "watch": None}
    assert "🔕 Never" in client.get("/nearby").text
    assert client.put(url, data={"mode": "default"}).json() == {"mode": "default", "watch": None}
    with get_session(in_memory_engine) as session:
        assert session.query(NearbyWatch).count() == 0


@pytest.mark.parametrize(("identity", "status"), [("b" * 64, 404), ("short", 422), ("*", 422)])
def test_unknown_or_invalid_nearby_device(client, identity, status) -> None:
    assert client.put(f"/api/v1/nearby/devices/{identity}/notifications", data={"mode": "never"}).status_code == status


@pytest.mark.parametrize(
    "form",
    [{"mode": "sometimes"}, {"mode": "own", "channels": "ntfy"}, {"mode": "own", "away_minutes": "2000"}],
)
def test_invalid_device_settings_are_rejected(client, in_memory_engine, form) -> None:
    with get_session(in_memory_engine) as session:
        round_(session, 0, "c" * 64)
    assert client.put(f"/api/v1/nearby/devices/{'c' * 64}/notifications", data=form).status_code == 422


def test_device_test_names_the_device(client, in_memory_engine) -> None:
    with get_session(in_memory_engine) as session:
        round_(session, 0, "d" * 64)
    result = client.post(f"/api/v1/nearby/devices/{'d' * 64}/notifications/test", data={"channels": "toast"}).json()
    assert result["title"] == f"Test notification for {'d' * 64}"


def test_demo_allows_device_settings() -> None:
    from starlette.requests import Request

    from src.demo import _is_allowed_demo_change

    for method, tail, allowed in (("PUT", "", True), ("POST", "/test", True), ("POST", "", False)):
        path = f"/api/v1/nearby/devices/{'e' * 64}/notifications{tail}"
        request = Request({"type": "http", "method": method, "path": path, "headers": [], "query_string": b""})
        assert _is_allowed_demo_change(request) is allowed


def test_test_button_sends_before_saving(client) -> None:
    with patch("src.notification_channels._post_json", return_value=200):
        result = client.post(f"{URL}/test", data={"channels": "ntfy", "ntfy_topic": "example-topic"}).json()
    assert result["kind"] == NEARBY_TEST
    assert result["results"] == {"ntfy:example-topic": "sent (HTTP 200)"}
