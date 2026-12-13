"""Tests for per-device notification channels (ntfy, webhook, MQTT)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool

from src import api
from src.api import app, get_db, set_engine
from src.config import AppConfig
from src.database import get_session
from src.models import Base, Device, Notification, PresenceWatch
from src.notification_channels import (
    Outgoing,
    channel_status,
    decode_channels,
    deliver,
    deliver_pending,
    encode_channels,
    render_times,
)

if TYPE_CHECKING:
    from collections.abc import Generator

    from sqlalchemy.orm import Session

MAC = "B8:27:EB:01:02:0C"


def _item(channels: str = "toast,ntfy:bhs-test", kind: str = "left") -> Outgoing:
    return Outgoing(
        1, kind, "Phone has left", "Last seen at {t:2026-12-13T08:01:00+00:00}.", MAC, channels, "Europe/Berlin"
    )


def test_encode_decode_channels():
    spec = encode_channels(["mqtt", "toast", "ntfy"], "my-topic")
    assert spec == "toast,ntfy:my-topic,mqtt"
    assert decode_channels(spec) == (["toast", "ntfy", "mqtt"], "my-topic")
    assert decode_channels(None) == (["toast"], None)


def test_render_times_uses_given_time_zone():
    assert render_times("at {t:2026-12-13T08:01:00+00:00}", "Europe/Berlin") == "at Sun 2026-12-13 09:01 CET"
    assert render_times("at {t:2026-07-01T08:01:00+00:00}", "Europe/Stockholm") == "at Wed 2026-07-01 10:01 CEST"
    # Zones without an abbreviation show their offset.
    assert render_times("{t:2026-12-13T08:01:00+00:00}", "Asia/Dubai") == "Sun 2026-12-13 12:01 UTC+04"
    assert render_times("{t:2026-12-13T08:01:00+00:00}", "Asia/Kathmandu") == "Sun 2026-12-13 13:46 UTC+05:45"
    assert render_times("{t:2026-12-13T08:01:00+00:00}", "UTC") == "Sun 2026-12-13 08:01 UTC"


def test_channel_status_reflects_config():
    config = AppConfig()
    assert not channel_status(config)["webhook"].available
    assert not channel_status(config)["mqtt"].available
    config.alert.webhook_url = "https://hooks.example/x"
    config.mqtt.enabled = True
    assert channel_status(config)["webhook"].available
    assert channel_status(config)["mqtt"].available


def test_ntfy_payload_is_json_with_local_times():
    config = AppConfig()
    config.notifications.public_url = "http://192.0.2.5:8100/"
    config.notifications.ntfy_token = "tk_secret"
    with patch("src.notification_channels._post_json", return_value=200) as post:
        assert deliver(_item(), config) == {"ntfy:bhs-test": "sent (HTTP 200)"}
    url, payload, headers = post.call_args.args
    assert url == "https://ntfy.sh/"
    assert payload["topic"] == "bhs-test"
    assert payload["title"] == "Phone has left"
    assert payload["message"] == "Last seen at Sun 2026-12-13 09:01 CET."
    assert payload["tags"] == ["door"]
    assert payload["click"] == f"http://192.0.2.5:8100/devices/{MAC}/timeline"
    assert headers == {"Authorization": "Bearer tk_secret"}


def test_failures_are_reported_not_raised():
    config = AppConfig()
    with patch("src.notification_channels._post_json", side_effect=OSError("network down")):
        assert deliver(_item(), config) == {"ntfy:bhs-test": "failed: network down"}
    assert deliver(_item("webhook"), config)["webhook"].startswith("not configured")


def test_webhook_and_mqtt_delivery():
    config = AppConfig()
    config.alert.webhook_url = "https://hooks.example/x"
    config.mqtt.enabled = True
    with (
        patch("src.notification_channels._post_json", return_value=204) as post,
        patch("paho.mqtt.publish.single") as single,
    ):
        results = deliver(_item("webhook,mqtt"), config)
    assert results == {"webhook": "sent (HTTP 204)", "mqtt": "sent"}
    assert post.call_args.args[1] == {"text": "Phone has left: Last seen at Sun 2026-12-13 09:01 CET."}
    assert single.call_args.args[0] == "net-sentry/notifications"


@pytest.fixture()
def engine():
    eng = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(eng)
    with get_session(eng) as session:
        session.add(Device(mac_address=MAC, device_type="network", device_name="Phone"))
    try:
        yield eng
    finally:
        eng.dispose()


def test_deliver_pending_sends_once_and_skips_old(engine):
    now = datetime(2026, 12, 13, 8, tzinfo=UTC)
    with get_session(engine) as session:
        for minutes_ago, channels in ((1, "toast,ntfy:t1"), (30, "ntfy:t1"), (1, "toast")):
            session.add(
                Notification(
                    created_at=(now - timedelta(minutes=minutes_ago)).replace(tzinfo=None),
                    batch_id="b",
                    kind="left",
                    title="x",
                    message="y",
                    channels=channels,
                )
            )
    with patch("src.notification_channels._post_json", return_value=200) as post:
        assert deliver_pending(engine, AppConfig(), now) == 1
        assert deliver_pending(engine, AppConfig(), now) == 0
    assert post.call_count == 1
    with get_session(engine) as session:
        deliveries = [n.delivery for n in session.query(Notification).order_by(Notification.id)]
    assert deliveries == ["ntfy:t1: sent (HTTP 200)", "skipped: too old when the notifier ran", "toast only"]


@pytest.fixture()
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


def _watch_form(**extra: object) -> dict[str, object]:
    return {"notify_leave": "true", "notify_arrive": "true", "leave_after_minutes": "1"} | extra


def test_watch_defaults_to_toast_and_saves_channels(client, engine):
    assert client.put(f"/api/v1/devices/{MAC}/watch", data=_watch_form()).json()["watch"]["channels"] == ["toast"]
    form = _watch_form(channels=["ntfy"], ntfy_topic="bhs-test", timezone="Europe/Berlin")
    watch = client.put(f"/api/v1/devices/{MAC}/watch", data=form).json()["watch"]
    assert watch["channels"] == ["ntfy"]
    assert watch["ntfy_topic"] == "bhs-test"
    assert watch["timezone"] == "Europe/Berlin"
    page = client.get(f"/devices/{MAC}").text
    assert 'value="bhs-test"' in page
    assert 'name="channels" value="ntfy" checked' in page


@pytest.mark.parametrize(
    ("extra", "detail"),
    [
        ({"channels": ["ntfy"]}, "ntfy topic"),
        ({"channels": ["ntfy"], "ntfy_topic": "bad topic!"}, "ntfy topic"),
        ({"channels": ["webhook"]}, "not set up"),
        ({"channels": ["pigeon"]}, "Unknown channel"),
    ],
)
def test_watch_channel_validation(client, extra, detail):
    response = client.put(f"/api/v1/devices/{MAC}/watch", data=_watch_form(**extra))
    assert response.status_code == 422
    assert detail in response.json()["detail"]


def test_test_notification_uses_form_channels_and_reports_results(client, engine):
    with patch("src.notification_channels._post_json", return_value=200) as post:
        response = client.post(
            f"/api/v1/devices/{MAC}/watch/test", data={"channels": ["ntfy"], "ntfy_topic": "bhs-test"}
        )
    assert response.status_code == 200
    assert response.json()["results"] == {"ntfy:bhs-test": "sent (HTTP 200)"}
    assert post.call_args.args[1]["title"] == "Test notification for Phone"
    # ntfy only: kept in history, but not shown as a pop-up.
    assert client.get("/api/v1/notifications").json()["unread"] == 0


def test_collector_notifications_use_all_watch_channels(engine):
    from src.notifications import _collector_channels

    with get_session(engine) as session:
        session.add(PresenceWatch(mac_address=MAC, channels="toast,ntfy:a", suppressed_count=0))
        session.add(PresenceWatch(mac_address="02:00:00:00:00:09", channels="ntfy:b,mqtt", suppressed_count=0))
        session.flush()
        assert _collector_channels(session) == ("toast,mqtt,ntfy:a,ntfy:b", None)


def test_background_notifier_delivers(engine, monkeypatch):
    monkeypatch.setattr(api, "_engine", engine)
    with patch("src.api.deliver_pending") as pending:
        api._evaluate_notifications_once()
    pending.assert_called_once()


def test_default_topic_from_config_is_used_and_overridable():
    config = AppConfig()
    config.notifications.ntfy_default_topic = "house-default-1"
    with patch("src.notification_channels._post_json", return_value=200) as post:
        assert deliver(_item("ntfy"), config) == {"ntfy:house-default-1": "sent (HTTP 200)"}
        assert deliver(_item("ntfy:own-topic"), config) == {"ntfy:own-topic": "sent (HTTP 200)"}
    assert [call.args[1]["topic"] for call in post.call_args_list] == ["house-default-1", "own-topic"]
    assert deliver(_item("ntfy"), AppConfig())["ntfy"].startswith("no topic")


def test_watch_without_topic_uses_default(client, monkeypatch):
    config = AppConfig()
    config.notifications.ntfy_default_topic = "house-default-1"
    monkeypatch.setattr(api, "_runtime_config", config)
    watch = client.put(f"/api/v1/devices/{MAC}/watch", data=_watch_form(channels=["ntfy"])).json()["watch"]
    assert watch["channels"] == ["ntfy"]
    assert watch["ntfy_topic"] is None
    page = client.get(f"/devices/{MAC}").text
    assert 'placeholder="house-default-1"' in page
    assert "Leave empty to use the default" in page
