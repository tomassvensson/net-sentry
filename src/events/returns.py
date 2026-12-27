"""Recognise a return from stored visibility windows, not from an inventory edit."""

import json
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session, aliased

from src.events.catalogue import LONG_RETURN
from src.events.facts import CycleFacts
from src.events.store import Alerting
from src.models import Device, EventState, PresenceWatch, VisibilityWindow
from src.notifications import clock_marker, format_duration
from src.presence_calendar import as_utc, collector_intervals, observation_coverage, observed_time


def _latest_id(session: Session) -> int:
    return session.scalar(select(func.max(VisibilityWindow.id))) or 0


def start_from_now(session: Session) -> None:
    """Take a baseline at enable time, including on resume, without replaying old sightings."""
    session.merge(
        EventState(
            key=LONG_RETURN,
            subject="cursor",
            data=json.dumps({"id": _latest_id(session)}),
            updated_at=datetime.now(UTC).replace(tzinfo=None),
        )
    )


def check_returns(alerting: Alerting, facts: CycleFacts) -> None:
    session = alerting.session
    cursor = alerting.get("cursor")
    latest = _latest_id(session)
    alerting.put("cursor", {"id": latest})
    if not cursor or latest <= cursor["id"]:
        return
    window = VisibilityWindow
    earlier = aliased(window)
    previous = (
        select(func.max(earlier.last_seen))
        .where(earlier.mac_address == window.mac_address, earlier.id < window.id)
        .correlate(window)
        .scalar_subquery()
    )
    query = (
        select(window, previous)
        .join(Device, Device.mac_address == window.mac_address)
        .where(window.id > cursor["id"], window.id <= latest, Device.merged_into.is_(None))
        .order_by(window.id)
    )
    if macs := alerting.options["macs"]:
        query = query.where(Device.mac_address.in_(macs))
    if tags := alerting.options["statuses"]:
        query = query.where(Device.has_any_tag(tags))
    coverage = observation_coverage(collector_intervals(session), facts.finished)
    threshold = timedelta(days=alerting.options["away_days"])
    for current, last in session.execute(query):
        if last is None or current.first_seen - last < threshold:
            continue
        observed = observed_time(coverage, last, current.first_seen)
        if observed >= threshold:
            _returned(alerting, current, observed)


def _returned(alerting: Alerting, window: VisibilityWindow, observed: timedelta) -> None:
    mac = window.mac_address
    watch = alerting.session.query(PresenceWatch).filter_by(mac_address=mac).first()
    if watch and watch.automatic_until and watch.automatic_until <= alerting.now:
        alerting.session.delete(watch)
        alerting.session.flush()
        watch = None
    if watch and watch.notify_arrive:
        # The existing presence rule handles this arrival, including its own cooldown.
        return
    extra = ""
    if watch is None and alerting.options["follow"]:
        until = window.first_seen + timedelta(days=alerting.options["follow_days"])
        if until > alerting.now:
            minutes = alerting.options["change_minutes"]
            alerting.session.add(
                PresenceWatch(
                    mac_address=mac,
                    automatic_until=until,
                    last_seen_at=window.last_seen,
                    leave_notified=False,
                    notify_arrive=True,
                    notify_leave=True,
                    leave_after_minutes=minutes,
                    arrive_after_minutes=minutes,
                    cooldown_minutes=0,
                    channels=alerting.setting.channels,
                    timezone=alerting.setting.timezone,
                )
            )
            extra = f" Arrival and departure notifications until {clock_marker(as_utc(until))}."
    alerting.alert(
        mac,
        f"{alerting.title_name(mac)} is back after a long absence",
        f"Seen again at {clock_marker(as_utc(window.first_seen))} after "
        f"{format_duration(observed)} of observed absence.{extra}",
        mac=mac,
    )
