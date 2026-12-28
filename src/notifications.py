"""Presence notifications for watched devices, shown as toasts in the web UI.

Design notes:

* Absence is measured only while the collector was running. Time the collector
  was stopped (or the host asleep) never counts towards "left" or "arrived", so
  a collector outage does not produce a flood of false "left" notifications.
* While the collector is not running, watches are paused and a single
  "collector stopped" notification is shown; one "running again" notification
  follows when it resumes.
* Each watch has a cooldown. Changes inside the cooldown are counted and
  mentioned in the next notification instead of being shown one by one.
* The UI shows one toast per device: its newest change, with earlier unread
  changes for that device in an expandable list. Different devices get separate
  toasts, and the toast stack scrolls, so nothing is hidden.
"""

import logging
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from src.models import CollectorRun, Device, DeviceGroup, NearbyWatch, Notification, PresenceWatch, VisibilityWindow
from src.notification_channels import NTFY, TOAST, decode_channels, encode_channels
from src.operations import monitor
from src.presence_calendar import (
    as_naive_utc,
    as_utc,
    collector_intervals,
    observation_coverage,
    observed_time,
    run_tolerance,
)

logger = logging.getLogger(__name__)

LEFT = "left"
ARRIVED = "arrived"
COLLECTOR_OFFLINE = "collector_offline"
COLLECTOR_ONLINE = "collector_online"
TEST = "test"
NEARBY_VISIBLE = "nearby_visible"
NEARBY_TEST = "nearby_test"
_COLLECTOR_KINDS = (COLLECTOR_OFFLINE, COLLECTOR_ONLINE)
EVALUATE_INTERVAL_SECONDS = 30
KEEP_READ_DAYS = 30
KEEP_UNREAD_DAYS = 90


def format_duration(delta: timedelta) -> str:
    """Short human duration such as ``2h 5m`` or ``3d 4h``."""
    minutes = max(0, round(delta.total_seconds() / 60))
    if minutes < 1:
        return "under a minute"
    days, rest = divmod(minutes, 1440)
    hours, mins = divmod(rest, 60)
    parts = [f"{days}d" if days else "", f"{hours}h" if hours else "", f"{mins}m" if mins and not days else ""]
    return " ".join(p for p in parts if p)


def clock_marker(value: datetime) -> str:
    """Time marker the browser replaces with a local date and time (see notifications.js)."""
    return "{t:" + as_utc(value).replace(microsecond=0).isoformat() + "}"


def device_display_name(device: Device | None, mac: str) -> str:
    """The most human name known for a device."""
    if device is None:
        return mac
    return device.label or device.device_name or device.hostname or device.ssid or mac


class NotificationBatch:
    """Notifications created together, shown as one batch."""

    def __init__(self, session: Session, now: datetime) -> None:
        self.session = session
        self.now = now
        self.batch_id = uuid.uuid4().hex
        self.created: list[Notification] = []

    def add(
        self,
        kind: str,
        title: str,
        message: str,
        mac: str | None = None,
        event_at: datetime | None = None,
        channels: str = TOAST,
        timezone: str | None = None,
        priority: int | None = None,
    ) -> None:
        """Queue one notification for the given channels."""
        shown_as_toast = TOAST in decode_channels(channels)[0]
        notification = Notification(
            created_at=as_naive_utc(self.now),
            event_at=as_naive_utc(event_at) if event_at else None,
            batch_id=self.batch_id,
            kind=kind,
            mac_address=mac,
            title=title,
            message=message,
            channels=channels,
            timezone=timezone,
            priority=priority,
            # Not wanted as a pop-up: kept for history, never shown as a toast.
            read_at=None if shown_as_toast else as_naive_utc(self.now),
        )
        self.session.add(notification)
        self.created.append(notification)


def _last_seen(session: Session, mac: str, now: datetime, device: Device | None) -> datetime | None:
    from src.presence_policy import decision

    if device and device.preferences:
        last: datetime | None = decision(device, now)["last"]
        return last
    value = session.query(func.max(VisibilityWindow.last_seen)).filter(VisibilityWindow.mac_address == mac).scalar()
    return as_utc(value) if value else None


def initialise_watch(session: Session, watch: PresenceWatch, now: datetime | None = None) -> None:
    """Start tracking from the current state so creating a watch never notifies immediately."""
    now = as_utc(now or datetime.now(UTC))
    device = session.query(Device).filter_by(mac_address=watch.mac_address).first()
    last = _last_seen(session, watch.mac_address, now, device)
    runs = collector_intervals(session)
    coverage = observation_coverage(runs, now)
    watch.last_seen_at = as_naive_utc(last) if last else None
    watch.leave_notified = last is None or (
        not (device and device.preferences)
        and observed_time(coverage, last, now) >= timedelta(minutes=watch.leave_after_minutes)
    )


def _collector_channels(session: Session) -> tuple[str, str | None]:
    """Collector stop/start messages go to every channel used by any notification setting."""
    wanted: set[str] = set()
    topics: list[str] = []
    default_topic = False
    timezone = None
    settings: list[PresenceWatch | NearbyWatch] = [
        *session.query(PresenceWatch).order_by(PresenceWatch.id).all(),
        *session.query(NearbyWatch).filter(or_(NearbyWatch.notify_new, NearbyWatch.notify_return)).all(),
    ]
    from src.events.store import channels_in_use, general_setting  # that module imports this one

    specs = [watch.channels for watch in settings] + channels_in_use(session)
    specs += [channels for (channels,) in session.query(DeviceGroup.channels)]
    for spec in specs:
        channels, topic = decode_channels(spec)
        wanted.update(channels)
        if topic and topic not in topics:
            topics.append(topic)
        default_topic = default_topic or (NTFY in channels and not topic)
    for watch in settings:
        timezone = watch.timezone or timezone
    timezone = timezone or general_setting(session)[2]
    if not wanted:
        return TOAST, timezone
    parts = [encode_channels(sorted(wanted - {NTFY}), None), *(f"{NTFY}:{topic}" for topic in topics)]
    if default_topic:
        parts.append(NTFY)
    return ",".join(part for part in parts if part), timezone


def _collector_status(session: Session, batch: NotificationBatch, runs: list[CollectorRun]) -> bool:
    """Emit one notification per collector stop/start; return whether it is running."""
    if not runs:
        return False
    latest = max(runs, key=lambda run: run.last_heartbeat_at)
    beat = as_utc(latest.last_heartbeat_at)
    running = batch.now - beat <= run_tolerance(latest.interval_seconds)
    previous = (
        session.query(Notification)
        .filter(Notification.kind.in_(_COLLECTOR_KINDS))
        .order_by(Notification.id.desc())
        .first()
    )
    channels, timezone = _collector_channels(session)
    if not running and (previous is None or previous.kind != COLLECTOR_OFFLINE):
        batch.add(
            COLLECTOR_OFFLINE,
            "Collector not running",
            f"No scan since {clock_marker(beat)}. Presence notifications are paused until the collector runs again.",
            event_at=beat,
            channels=channels,
            timezone=timezone,
        )
    elif running and previous is not None and previous.kind == COLLECTOR_OFFLINE:
        started = as_utc(latest.started_at)
        stopped = as_utc(previous.event_at) if previous.event_at else started
        batch.add(
            COLLECTOR_ONLINE,
            "Collector running again",
            f"Scanning resumed at {clock_marker(started)} after {format_duration(started - stopped)}. "
            "Time while it was stopped does not count as a device being away.",
            event_at=started,
            channels=channels,
            timezone=timezone,
        )
    return running


def _notify(
    batch: NotificationBatch, watch: PresenceWatch, kind: str, title: str, message: str, event_at: datetime
) -> None:
    """Respect the per-device cooldown, counting what it hides."""
    last = as_utc(watch.last_notified_at) if watch.last_notified_at else None
    if last is not None and batch.now - last < timedelta(minutes=watch.cooldown_minutes):
        watch.suppressed_count += 1
        return
    if watch.suppressed_count:
        message += (
            f" {watch.suppressed_count} earlier change(s) were not shown "
            f"because of the {watch.cooldown_minutes} min cooldown."
        )
    batch.add(
        kind, title, message, mac=watch.mac_address, event_at=event_at, channels=watch.channels, timezone=watch.timezone
    )
    watch.suppressed_count = 0
    watch.last_notified_at = as_naive_utc(batch.now)


def _evaluate_watch(
    session: Session,
    batch: NotificationBatch,
    watch: PresenceWatch,
    coverage: list[tuple[datetime, datetime]],
    *,
    defer_departures: bool = False,
) -> None:
    if watch.last_seen_at is None and not watch.leave_notified:
        initialise_watch(session, watch, batch.now)
        return
    device = session.query(Device).filter_by(mac_address=watch.mac_address).first()
    name = device_display_name(device, watch.mac_address)
    current = _last_seen(session, watch.mac_address, batch.now, device)
    previous = as_utc(watch.last_seen_at) if watch.last_seen_at else None

    if current is not None and (previous is None or current > previous):
        returned_at = None
        if previous is not None:
            # The first sighting after the previous one starts a new window only after a real gap.
            returned_at = (
                session.query(func.min(VisibilityWindow.first_seen))
                .filter(
                    VisibilityWindow.mac_address == watch.mac_address,
                    VisibilityWindow.first_seen > as_naive_utc(previous),
                )
                .scalar()
            )
            if (device and device.preferences and returned_at) or (returned_at is None and watch.leave_notified):
                # Back within the window gap: the window was extended, so the latest sighting is the best estimate.
                returned_at = current
        if returned_at is not None and previous is not None:
            returned_at = as_utc(returned_at)
            away = returned_at - previous
            observed = observed_time(coverage, previous, returned_at)
            if watch.notify_arrive and observed >= timedelta(minutes=watch.arrive_after_minutes):
                note = ""
                if away - observed > timedelta(minutes=1):
                    note = f" The collector was not running for {format_duration(away - observed)} of that time."
                _notify(
                    batch,
                    watch,
                    ARRIVED,
                    f"{name} is back",
                    f"Seen again at {clock_marker(returned_at)} after {format_duration(away)} away.{note}",
                    returned_at,
                )
        elif previous is None and watch.notify_arrive:
            _notify(batch, watch, ARRIVED, f"{name} appeared", f"First seen at {clock_marker(current)}.", current)
        watch.last_seen_at = as_naive_utc(current)
        watch.leave_notified = False
        return

    if defer_departures or previous is None or watch.leave_notified or not watch.notify_leave:
        return
    if current and device and device.preferences:
        return
    observed = observed_time(coverage, previous, batch.now)
    if observed >= timedelta(minutes=watch.leave_after_minutes):
        _notify(
            batch,
            watch,
            LEFT,
            f"{name} has left",
            f"Last seen at {clock_marker(previous)}; "
            f"not seen for {format_duration(observed)} of collector running time.",
            previous,
        )
        watch.leave_notified = True


def evaluate_notifications(session: Session, now: datetime | None = None) -> list[Notification]:
    """Check the collector and all watches once; return the notifications created."""
    scan_in_progress = monitor.scan_in_progress()
    batch = NotificationBatch(session, as_utc(now or datetime.now(UTC)))
    for expired in session.query(PresenceWatch).filter(PresenceWatch.automatic_until <= as_naive_utc(batch.now)):
        session.delete(expired)
    runs = session.query(CollectorRun).all()
    running = _collector_status(session, batch, runs)
    if running:
        coverage = observation_coverage(
            [(run.started_at, run.last_heartbeat_at, run.interval_seconds) for run in runs], batch.now
        )
        merged = select(Device.mac_address).where(Device.merged_into.is_not(None))
        from src.events.store import general_setting

        watches = session.query(PresenceWatch).filter(PresenceWatch.mac_address.not_in(merged))
        if not general_setting(session)[0]:
            watches = watches.filter(PresenceWatch.automatic_until.is_(None))
        for watch in watches.all():
            _evaluate_watch(
                session, batch, watch, coverage, defer_departures=scan_in_progress or monitor.scan_in_progress()
            )
        from src.device_groups import evaluate_group  # that module imports this one

        if not scan_in_progress and not monitor.scan_in_progress():
            for group in session.query(DeviceGroup).all():
                evaluate_group(session, batch, group, coverage)
    session.query(Notification).filter(
        or_(
            Notification.read_at < as_naive_utc(batch.now - timedelta(days=KEEP_READ_DAYS)),
            Notification.created_at < as_naive_utc(batch.now - timedelta(days=KEEP_UNREAD_DAYS)),
        )
    ).delete(synchronize_session=False)
    session.flush()
    if batch.created:
        logger.info("Created %d notification(s).", len(batch.created))
    return batch.created


def create_test_notification(
    session: Session, mac: str, channels: str = TOAST, timezone: str | None = None, now: datetime | None = None
) -> Notification:
    """A sample notification for a device, sent to the given channels."""
    batch = NotificationBatch(session, as_utc(now or datetime.now(UTC)))
    name = device_display_name(session.query(Device).filter_by(mac_address=mac).first(), mac)
    batch.add(
        TEST,
        f"Test notification for {name}",
        f"Sent at {clock_marker(batch.now)}. Real notifications for this device will look like this.",
        mac=mac,
        event_at=batch.now,
        channels=channels,
        timezone=timezone,
    )
    session.flush()
    return batch.created[0]


def serialize_notification(notification: Notification) -> dict[str, object]:
    """JSON form used by the toast script."""
    return {
        "id": notification.id,
        "batch_id": notification.batch_id,
        "kind": notification.kind,
        "mac_address": notification.mac_address,
        "title": notification.title,
        "message": notification.message,
        "created_at": as_utc(notification.created_at).isoformat(),
        "event_at": as_utc(notification.event_at).isoformat() if notification.event_at else None,
        "read": notification.read_at is not None,
        "channels": notification.channels,
        "delivery": notification.delivery,
        "priority": notification.priority,
    }
