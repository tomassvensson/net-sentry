"""Notify when a nearby device becomes visible.

Decided while a discovery round is stored, because only then is the previous sighting still known.

A device becomes visible when it has never been seen, or is seen again after discovery missed it for the
configured time. Only rounds that started at least as many protocols as this one count as misses, and a
long gap between rounds counts as one interval, so a stopped collector or a switched-off radio does not
make every device look new when it resumes.
"""

from datetime import datetime, timedelta

from sqlalchemy.orm import Session

from src.models import CollectorRun, NearbyDevice, NearbyScan, NearbyWatch, Notification
from src.notification_channels import TOAST
from src.notifications import NEARBY_TEST, NEARBY_VISIBLE, NotificationBatch, clock_marker
from src.presence_calendar import as_naive_utc, as_utc, run_tolerance

ANY_DEVICE = "*"
_LISTED = 8
_MAX_ROUNDS = 5000
# Names are broadcast by strangers: no time markers, and no Slack mentions such as <!channel>.
_UNSAFE = str.maketrans("", "", "{}<>")


def _safe(text: str | None) -> str:
    return (text or "").translate(_UNSAFE).strip()[:80]


def _display_name(device: NearbyDevice) -> str:
    return _safe(device.name) or f"Unnamed {device.source} device"


def _describe(device: NearbyDevice) -> str:
    maker = " ".join(filter(None, (_safe(device.manufacturer), _safe(device.model))))
    return ", ".join(filter(None, (device.source, maker)))


def _time_missed(
    session: Session, previous: datetime, now: datetime, protocols: int, longest_step: timedelta
) -> timedelta | None:
    """Discovery time without the device, or None if no round missed it."""
    missed = [
        when
        for (when,) in session.query(NearbyScan.completed_at)
        .filter(
            NearbyScan.completed_at > previous,
            NearbyScan.completed_at < now,
            NearbyScan.protocols_started >= max(protocols, 1),
        )
        .order_by(NearbyScan.completed_at.desc())
        .limit(_MAX_ROUNDS)
    ]
    if not missed:
        return None
    points = [previous, *reversed(missed), now]
    return sum((min(b - a, longest_step) for a, b in zip(points, points[1:], strict=False)), timedelta())


def notify_visible(
    session: Session,
    sightings: list[tuple[NearbyDevice, datetime | None]],
    completed_at: datetime,
    protocols: int,
) -> Notification | None:
    """One notification for all devices that became visible in this round; ``sightings`` has previous times."""
    if not sightings:
        return None
    watch = session.get(NearbyWatch, ANY_DEVICE)
    if watch is None:
        return None
    now = as_naive_utc(as_utc(completed_at))
    run = session.query(CollectorRun).order_by(CollectorRun.last_heartbeat_at.desc()).first()
    longest_step = run_tolerance(run.interval_seconds) if run else timedelta(minutes=5)
    missed_by_previous: dict[datetime, timedelta | None] = {}
    visible: list[tuple[NearbyDevice, bool]] = []
    for device, before in sightings:
        if before is None:
            if watch.notify_new:
                visible.append((device, True))
        elif watch.notify_return:
            previous = as_naive_utc(as_utc(before))
            if previous not in missed_by_previous:
                missed_by_previous[previous] = _time_missed(session, previous, now, protocols, longest_step)
            missed = missed_by_previous[previous]
            if missed is not None and missed >= timedelta(minutes=watch.away_minutes):
                visible.append((device, False))
    if not visible:
        return None
    last = watch.last_notified_at
    if last is not None and now - last < timedelta(minutes=watch.cooldown_minutes):
        watch.suppressed_count += len(visible)
        return None

    if len(visible) == 1:
        device, new = visible[0]
        title = f"{_display_name(device)} is visible nearby"
        what = "Seen for the first time" if new else "Seen again"
        message = f"{what} at {clock_marker(completed_at)} via {_describe(device)}."
    else:
        title = f"{len(visible)} nearby devices became visible"
        listed = [
            f"{_display_name(device)} ({'new, ' if new else ''}{_describe(device)})"
            for device, new in visible[:_LISTED]
        ]
        if len(visible) > _LISTED:
            listed.append(f"and {len(visible) - _LISTED} more")
        message = f"Seen at {clock_marker(completed_at)}: {'; '.join(listed)}."
    if watch.suppressed_count:
        message += (
            f" {watch.suppressed_count} earlier sighting(s) were not shown "
            f"because of the {watch.cooldown_minutes} min limit."
        )
    batch = NotificationBatch(session, as_utc(completed_at))
    batch.add(NEARBY_VISIBLE, title, message, event_at=completed_at, channels=watch.channels, timezone=watch.timezone)
    watch.suppressed_count, watch.last_notified_at = 0, now
    return batch.created[0]


def create_nearby_test(
    session: Session, now: datetime, channels: str = TOAST, timezone: str | None = None
) -> Notification:
    """A sample nearby notification for the given channels."""
    batch = NotificationBatch(session, as_utc(now))
    batch.add(
        NEARBY_TEST,
        "Test notification for nearby devices",
        f"Sent at {clock_marker(now)}. You will get a message like this when a nearby device becomes visible.",
        event_at=now,
        channels=channels,
        timezone=timezone,
    )
    session.flush()
    return batch.created[0]
