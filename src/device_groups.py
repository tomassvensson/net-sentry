"""Presence rules over groups of devices, their notifications, and their state for Home Assistant.

A member is away once it has not been seen for the group's "away after" time of collector running
time, and present again at its next sighting. While the collector is not running nothing is decided and
nothing is published, so that a stopped collector never looks like an empty home.
"""

import json
import logging
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from src.config import AppConfig
from src.models import CollectorRun, Device, DeviceGroup, VisibilityWindow
from src.notifications import NotificationBatch, _last_seen, clock_marker, device_display_name
from src.presence_calendar import (
    as_naive_utc,
    as_utc,
    collector_intervals,
    observation_coverage,
    observed_time,
    run_tolerance,
)

logger = logging.getLogger(__name__)

RULES = {
    "any": "Any of them is here",
    "all": "All of them are here",
    "none": "None of them is here",
    "at_least": "At least N of them are here",
    "majority": "The majority is here",
}
GROUP_ON, GROUP_OFF, GROUP_TEST = "group_on", "group_off", "group_test"
# Home Assistant shows the sensor as unavailable when no state arrived for this long (sent every 30 s).
EXPIRE_AFTER_SECONDS = 180


def member_changes(session: Session, now: datetime, days: int, minutes: int) -> dict[str, int]:
    """Estimate arrivals and departures using continuous sightings and collector running time."""
    start = now - timedelta(days=days)
    after = timedelta(minutes=minutes)
    coverage = observation_coverage(collector_intervals(session), now)
    # Include the observed time before the boundary needed to establish initial presence.
    remaining = after
    since = start
    for left, right in reversed(coverage):
        if left >= start:
            continue
        end = min(start, right)
        since = max(left, end - remaining)
        remaining -= end - since
        if remaining <= timedelta():
            break
    windows = (
        session.query(VisibilityWindow.mac_address, VisibilityWindow.first_seen, VisibilityWindow.last_seen)
        .filter(VisibilityWindow.last_seen >= as_naive_utc(since), VisibilityWindow.first_seen <= as_naive_utc(now))
        .order_by(VisibilityWindow.first_seen)
    )
    coverage = [(left, right) for left, right in coverage if right >= since]
    last: dict[str, datetime] = {}
    counts: dict[str, int] = {}
    for mac, first, final in windows:
        first, final = as_utc(first), as_utc(final)
        previous = last.get(mac)
        if first >= start and (previous is None or observed_time(coverage, previous, first) >= after):
            counts[mac] = counts.get(mac, 0) + 1
            if previous is not None and observed_time(coverage, previous, start) < after:
                counts[mac] += 1
        last[mac] = max(previous or final, final)
    for mac, seen in last.items():
        if observed_time(coverage, seen, start) < after <= observed_time(coverage, seen, now):
            counts[mac] = counts.get(mac, 0) + 1
    return counts


def rule_holds(rule: str, present: int, members: int, count: int) -> bool:
    """Whether ``present`` of ``members`` devices satisfy the rule."""
    if rule == "any":
        return present >= 1
    if rule == "all":
        return present == members
    if rule == "none":
        return present == 0
    if rule == "at_least":
        return present >= count
    return 2 * present > members


def rule_text(group: DeviceGroup) -> str:
    return RULES[group.rule].replace(" N ", f" {group.at_least} ")


def _member_state(
    session: Session,
    mac: str,
    before: dict[str, Any],
    after: timedelta,
    coverage: list[tuple[datetime, datetime]],
    now: datetime,
) -> dict[str, Any]:
    device = session.query(Device).filter_by(mac_address=mac).first()
    if device and device.merged_into:
        mac = device.merged_into
        device = session.query(Device).filter_by(mac_address=mac).first()
    current = _last_seen(session, mac, now, device)
    stored = datetime.fromisoformat(before["seen"]) if before.get("seen") else None
    seen = max((as_utc(value) for value in (current, stored) if value), default=None)
    newer = seen is not None and (stored is None or seen > stored)
    # Once away, only a new sighting brings a device back: a restarted collector has not watched long yet.
    away = seen is None or (before.get("away", False) and not newer) or observed_time(coverage, seen, now) >= after
    return {"seen": seen.isoformat() if seen else None, "away": away}


def evaluate_group(
    session: Session, batch: NotificationBatch, group: DeviceGroup, coverage: list[tuple[datetime, datetime]]
) -> None:
    """Update one group's members and rule; notify when the rule starts or stops holding."""
    state = group.state or {}
    before = state.get("members", {})
    after = timedelta(minutes=group.away_after_minutes)
    members = {
        mac: _member_state(session, mac, before.get(mac, {}), after, coverage, batch.now) for mac in group.members
    }
    present = [mac for mac, member in members.items() if not member["away"]]
    active = rule_holds(group.rule, len(present), len(members), group.at_least)
    previous = state.get("active")
    group.state = {"members": members, "active": active}
    if previous is None or previous == active or not (group.notify_on if active else group.notify_off):
        return
    last = as_utc(group.last_notified_at) if group.last_notified_at else None
    if last is not None and batch.now - last < timedelta(minutes=group.cooldown_minutes):
        return
    names = ", ".join(
        device_display_name(session.query(Device).filter_by(mac_address=mac).first(), mac) for mac in present
    )
    batch.add(
        GROUP_ON if active else GROUP_OFF,
        f"{group.name}: {'now true' if active else 'no longer true'}",
        f"“{rule_text(group)}” {'holds' if active else 'does not hold'} at {clock_marker(batch.now)}. "
        f"Here now: {names or 'nobody'}.",
        event_at=batch.now,
        channels=group.channels,
        timezone=group.timezone,
    )
    group.last_notified_at = as_naive_utc(batch.now)


def collector_running(session: Session, now: datetime) -> bool:
    latest = session.query(CollectorRun).order_by(CollectorRun.last_heartbeat_at.desc()).first()
    return latest is not None and now - as_utc(latest.last_heartbeat_at) <= run_tolerance(latest.interval_seconds)


def discovery_topic(config: AppConfig, group_id: int) -> str:
    return f"{config.mqtt.discovery_prefix}/binary_sensor/net_sentry_group_{group_id}/config"


def mqtt_messages(session: Session, config: AppConfig, now: datetime) -> list[dict[str, Any]]:
    """Home Assistant discovery and the current state of every group; nothing while the collector is stopped."""
    if not collector_running(session, now):
        return []
    messages: list[dict[str, Any]] = []
    for group in session.query(DeviceGroup).order_by(DeviceGroup.id):
        state = group.state or {}
        if state.get("active") is None:
            continue
        topic = f"{config.mqtt.topic_prefix}/groups/{group.id}"
        members = state["members"]
        sensor = {
            "name": group.name,
            "unique_id": f"net_sentry_group_{group.id}",
            "state_topic": f"{topic}/state",
            "json_attributes_topic": f"{topic}/attributes",
            "expire_after": EXPIRE_AFTER_SECONDS,
            "device": {"identifiers": ["net_sentry"], "name": "Net Sentry"},
        }
        attributes = {
            "rule": rule_text(group),
            "present": sum(not member["away"] for member in members.values()),
            "members": len(members),
        }
        messages += [
            {"topic": discovery_topic(config, group.id), "payload": json.dumps(sensor), "qos": 1, "retain": True},
            {"topic": f"{topic}/attributes", "payload": json.dumps(attributes), "qos": 1, "retain": False},
            {"topic": f"{topic}/state", "payload": "ON" if state["active"] else "OFF", "qos": 1, "retain": False},
        ]
    return messages


def publish(config: AppConfig, messages: list[dict[str, Any]]) -> None:
    """Send to the broker; a broker that is down is logged, never raised."""
    if not config.mqtt.enabled or not messages:
        return
    import paho.mqtt.publish as mqtt_publish

    settings = config.mqtt
    auth = {"username": settings.username, "password": settings.password} if settings.username else None
    try:
        mqtt_publish.multiple(
            messages,  # type: ignore[arg-type]
            hostname=settings.broker_host,
            port=settings.broker_port,
            auth=auth,  # type: ignore[arg-type]
            client_id=f"{settings.client_id}-groups",
        )
    except Exception:  # noqa: BLE001 - the next check tries again
        logger.warning("Could not publish device groups to MQTT.", exc_info=True)
