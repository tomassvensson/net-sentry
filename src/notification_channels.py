"""Deliver presence notifications to the channels chosen per device.

Channels:

* ``toast``   - pop-up on open Net Sentry pages (always available).
* ``ntfy``    - phone/desktop push via an ntfy server (https://ntfy.sh by default) to a per-device topic.
* ``webhook`` - JSON POST to ``alert.webhook_url`` (Slack or PagerDuty format), if configured.
* ``mqtt``    - JSON message on ``<mqtt.topic_prefix>/notifications``, if MQTT is enabled.

A notification stores its channels as text such as ``"toast,ntfy:my-topic"``. External
channels are delivered once, shortly after the notification is created, and the outcome
is stored in ``Notification.delivery``.
"""

import json
import logging
import re
import urllib.request
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlparse
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import Engine, or_

from src.config import AppConfig
from src.database import get_session
from src.models import Notification

logger = logging.getLogger(__name__)

TOAST, NTFY, WEBHOOK, MQTT = "toast", "ntfy", "webhook", "mqtt"
CHANNELS = (TOAST, NTFY, WEBHOOK, MQTT)
CHANNEL_LABELS = {
    TOAST: "Pop-up on Net Sentry pages",
    NTFY: "Phone (ntfy)",
    WEBHOOK: "Webhook",
    MQTT: "MQTT",
}
NTFY_TOPIC_PATTERN = re.compile(r"[A-Za-z0-9_-]{1,64}")
# Notifications older than this are not sent to external channels (e.g. after downtime).
MAX_DELIVERY_AGE = timedelta(minutes=10)
HELD_FOR_DIGEST = "held for the daily digest"
DIGESTED = "sent in the daily digest"
RETRYING = "retrying; "
_NTFY_TAGS = {
    "left": "door",
    "arrived": "house",
    "collector_offline": "warning",
    "collector_online": "white_check_mark",
    "test": "bell",
    "nearby_visible": "satellite",
    "nearby_test": "bell",
}
_TIME_MARKER = re.compile(r"\{t:([^}]+)\}")


@dataclass(frozen=True)
class ChannelStatus:
    """Whether a channel can be used with the current configuration."""

    available: bool
    reason: str = ""


def channel_status(config: AppConfig | None) -> dict[str, ChannelStatus]:
    """Availability of each channel, with a hint when it needs configuration."""
    webhook_url = config.alert.webhook_url if config else ""
    mqtt_enabled = bool(config and config.mqtt.enabled)
    return {
        TOAST: ChannelStatus(True),
        NTFY: ChannelStatus(True),
        WEBHOOK: ChannelStatus(bool(webhook_url), "" if webhook_url else "Set alert.webhook_url in config.yaml"),
        MQTT: ChannelStatus(mqtt_enabled, "" if mqtt_enabled else "Enable the mqtt section in config.yaml"),
    }


def encode_channels(channels: list[str], ntfy_topic: str | None) -> str:
    """``["toast", "ntfy"]`` + topic -> ``"toast,ntfy:topic"``."""
    return ",".join(f"{NTFY}:{ntfy_topic}" if c == NTFY and ntfy_topic else c for c in CHANNELS if c in channels)


def decode_channels(spec: str | None) -> tuple[list[str], str | None]:
    """Inverse of :func:`encode_channels`."""
    channels: list[str] = []
    topic = None
    for part in (spec or TOAST).split(","):
        name, _, value = part.partition(":")
        if name in CHANNELS:
            channels.append(name)
            if name == NTFY:
                topic = value or None
    return channels, topic


def ntfy_topics(spec: str | None) -> list[str | None]:
    """Every ntfy topic in a spec (collector messages can have several); None means the configured default."""
    parts = (part.partition(":") for part in (spec or TOAST).split(","))
    return list(dict.fromkeys(value or None for name, _, value in parts if name == NTFY))


def valid_timezone(name: str | None) -> str | None:
    """Return ``name`` if it is a known IANA time zone."""
    if not name:
        return None
    try:
        ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        return None
    return name


def render_times(text: str, timezone: str | None) -> str:
    """Replace ``{t:ISO}`` markers with local times and their zone, e.g. ``Sun 2026-12-13 09:01 CET``.

    The zone is the browser zone saved with the settings (server zone if unknown); its
    abbreviation (CET/CEST) or UTC offset shows which clock the time refers to.
    """
    try:
        zone: Any = ZoneInfo(timezone) if timezone else None
    except (ZoneInfoNotFoundError, ValueError):
        zone = None

    def replace(match: re.Match[str]) -> str:
        try:
            moment = datetime.fromisoformat(match.group(1))
        except ValueError:
            return match.group(1)
        local = moment.astimezone(zone) if zone else moment.astimezone()
        label = local.strftime("%Z")
        if not label or label[0] in "+-":  # zones without an abbreviation: show the offset, e.g. UTC+03
            offset = local.strftime("%z")
            label = (
                "UTC"
                if offset in ("+0000", "")
                else f"UTC{offset[:3]}" + (f":{offset[3:]}" if offset[3:] != "00" else "")
            )
        return local.strftime("%a %Y-%m-%d %H:%M ") + label

    return _TIME_MARKER.sub(replace, text)


def _post_json(url: str, payload: dict[str, Any], headers: dict[str, str] | None = None) -> int:
    if urlparse(url).scheme.lower() not in ("http", "https"):
        raise ValueError("only http and https URLs are allowed")
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=10) as response:  # nosec B310 - scheme checked above
        return int(response.status)


@dataclass(frozen=True)
class Outgoing:
    """Plain data for one notification, independent of the database session."""

    id: int | None
    kind: str
    title: str
    message: str
    mac_address: str | None
    channels: str
    timezone: str | None
    priority: int | None = None


def send_ntfy(item: Outgoing, topic: str, config: AppConfig) -> str:
    """Publish to ntfy using its JSON API (UTF-8 safe titles)."""
    settings = config.notifications
    payload: dict[str, Any] = {
        "topic": topic,
        "title": item.title,
        "message": render_times(item.message, item.timezone),
        "tags": [_ntfy_tag(item)],
        "priority": item.priority or (4 if item.kind == "collector_offline" else 3),
    }
    if settings.public_url and item.mac_address:
        payload["click"] = f"{settings.public_url.rstrip('/')}/devices/{item.mac_address}/timeline"
    elif settings.public_url and item.kind.startswith(("nearby_", "alert_nearby_")):
        payload["click"] = f"{settings.public_url.rstrip('/')}/nearby"
    elif settings.public_url and item.kind.startswith("alert_"):
        payload["click"] = f"{settings.public_url.rstrip('/')}/alerts"
    headers = {"Authorization": f"Bearer {settings.ntfy_token}"} if settings.ntfy_token else {}
    status = _post_json(settings.ntfy_server.rstrip("/") + "/", payload, headers)
    return f"sent (HTTP {status})"


def _ntfy_tag(item: Outgoing) -> str:
    if item.kind.startswith("alert_"):
        return "rotating_light" if (item.priority or 0) >= 4 else "bell"
    return _NTFY_TAGS.get(item.kind, "bell")


def send_webhook(item: Outgoing, config: AppConfig) -> str:
    """Post to the configured alert webhook in its configured format."""
    from src.alert import WebhookDispatcher

    text = f"{item.title}: {render_times(item.message, item.timezone)}"
    dispatcher = WebhookDispatcher(config.alert.webhook_url, config.alert.webhook_format)
    status = _post_json(config.alert.webhook_url, dispatcher.build_payload(text, item.mac_address or "", ""))
    return f"sent (HTTP {status})"


def send_mqtt(item: Outgoing, config: AppConfig) -> str:
    """Publish one retained-free JSON message and disconnect."""
    import paho.mqtt.publish as publish

    settings = config.mqtt
    auth = {"username": settings.username, "password": settings.password} if settings.username else None
    payload = {
        "kind": item.kind,
        "title": item.title,
        "message": render_times(item.message, item.timezone),
        "mac_address": item.mac_address,
        "timestamp": datetime.now(UTC).isoformat(),
    }
    publish.single(
        f"{settings.topic_prefix}/notifications",
        json.dumps(payload),
        qos=1,
        hostname=settings.broker_host,
        port=settings.broker_port,
        auth=auth,  # type: ignore[arg-type]
        client_id=f"{settings.client_id}-notify",
    )
    return "sent"


def effective_topic(topic: str | None, config: AppConfig | None) -> str | None:
    """A device's own ntfy topic, else the default from config.yaml."""
    default = config.notifications.ntfy_default_topic.strip() if config else ""
    return topic or (default if default and NTFY_TOPIC_PATTERN.fullmatch(default) else None)


def deliver(item: Outgoing, config: AppConfig) -> dict[str, str]:
    """Send to every external channel of ``item``; never raises. Returns the outcome per channel."""
    channels, _ = decode_channels(item.channels)
    status = channel_status(config)
    results: dict[str, str] = {}
    targets: list[tuple[str, str | None]] = []
    for name in dict.fromkeys(channels):
        if name == NTFY:
            topics = dict.fromkeys(effective_topic(own, config) for own in ntfy_topics(item.channels))
            targets.extend((name, found) for found in topics)
        elif name != TOAST:
            targets.append((name, None))
    for channel, topic in targets:
        label = f"{NTFY}:{topic}" if channel == NTFY and topic else channel
        if not status[channel].available:
            results[label] = f"not configured: {status[channel].reason}"
            continue
        try:
            if channel == NTFY:
                results[label] = (
                    send_ntfy(item, topic, config) if topic else "no topic: set one or notifications.ntfy_default_topic"
                )
            elif channel == WEBHOOK:
                results[label] = send_webhook(item, config)
            elif channel == MQTT:
                results[label] = send_mqtt(item, config)
        except Exception as exc:  # noqa: BLE001 - report any delivery failure to the operator
            logger.warning("Notification delivery via %s failed: %s", channel, exc)
            results[label] = f"failed: {exc}"
    return results


def format_results(results: dict[str, str]) -> str:
    """``ntfy:topic: sent (HTTP 200); webhook: failed: ...``."""
    return "; ".join(f"{channel}: {outcome}" for channel, outcome in results.items()) or "toast only"


def outgoing(notification: Notification) -> Outgoing:
    """Snapshot a notification so delivery can happen outside the database session."""
    return Outgoing(
        id=notification.id,
        kind=notification.kind,
        title=notification.title,
        message=notification.message,
        mac_address=notification.mac_address,
        channels=notification.channels,
        timezone=notification.timezone,
        priority=notification.priority,
    )


def deliver_pending(engine: Engine, config: AppConfig, now: datetime | None = None) -> int:
    """Deliver notifications not yet sent to their external channels. Returns how many were sent."""
    now = now or datetime.now(UTC)
    cutoff = (now - MAX_DELIVERY_AGE).replace(tzinfo=None)
    with get_session(engine) as session:
        unsent = or_(Notification.delivery.is_(None), Notification.delivery.startswith(RETRYING))
        pending = session.query(Notification).filter(unsent).all()
        todo: list[Outgoing] = []
        for notification in pending:
            channels, _ = decode_channels(notification.channels)
            if channels == [TOAST]:
                notification.delivery = "toast only"
            elif notification.created_at < cutoff:
                if notification.delivery:  # retried until now
                    notification.delivery = notification.delivery.removeprefix(RETRYING)
                else:
                    notification.delivery = "skipped: too old when the notifier ran"
            else:
                todo.append(outgoing(notification))
    results = {}
    for item in todo:  # network, outside the session
        outcomes = deliver(item, config)
        # Alerts are retried, as "internet down" cannot leave while it is true. Only if every channel failed,
        # so that nothing arrives twice.
        failed = bool(outcomes) and all(text.startswith("failed:") for text in outcomes.values())
        again = RETRYING if failed and item.kind.startswith("alert_") else ""
        results[item.id] = again + format_results(outcomes)
    if results:
        with get_session(engine) as session:
            for notification in session.query(Notification).filter(Notification.id.in_(list(results))):
                notification.delivery = results[notification.id]
    return len(results)
