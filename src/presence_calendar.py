"""Collector uptime tracking and per-device presence classification.

The calendar view distinguishes four states for any moment in time:

* ``present`` — the device was inside a visibility window.
* ``absent`` — the collector was running but did not see the device.
* ``collector_off`` — no collector run covers this time (stopped, crashed or host asleep).
* ``no_data`` — before the first recorded collector run, so absent and off cannot be told apart.
"""

import itertools
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from src.models import CollectorRun, VisibilityWindow

PRESENT = "present"
ABSENT = "absent"
COLLECTOR_OFF = "collector_off"
NO_DATA = "no_data"

# Extra time allowed beyond the scan interval before a missing heartbeat counts
# as the collector having stopped. Covers slow cycles such as port scans.
HEARTBEAT_GRACE = timedelta(minutes=10)


def _utc(value: datetime) -> datetime:
    """Treat naive database timestamps as UTC."""
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _naive(value: datetime) -> datetime:
    """Store timestamps the same way as visibility windows (naive UTC)."""
    return _utc(value).replace(tzinfo=None)


def as_utc(value: datetime) -> datetime:
    """Public form of :func:`_utc` for other modules."""
    return _utc(value)


def as_naive_utc(value: datetime) -> datetime:
    """Public form of :func:`_naive` for other modules."""
    return _naive(value)


def collector_intervals(session: Session, since: datetime | None = None) -> Iterable[tuple[datetime, datetime, int]]:
    """Provide plain tuples across SQLAlchemy versions for coverage calculations."""
    query = session.query(CollectorRun.started_at, CollectorRun.last_heartbeat_at, CollectorRun.interval_seconds)
    if since is not None:
        query = query.filter(CollectorRun.last_heartbeat_at >= since)
    return ((start, beat, interval) for start, beat, interval in query)


def collector_coverage(
    runs: Iterable[tuple[datetime, datetime, int]], now: datetime
) -> list[tuple[datetime, datetime]]:
    """Merged periods during which the collector counts as running (UTC, capped at now)."""
    now = _utc(now)
    return _merge(
        (_utc(start), min(_utc(beat) + run_tolerance(interval), now))
        for start, beat, interval in runs
        if _utc(start) <= now
    )


def observation_coverage(
    runs: Iterable[tuple[datetime, datetime, int]], now: datetime
) -> list[tuple[datetime, datetime]]:
    """Periods the collector certainly watched: stopped runs end one interval after their last heartbeat.

    Stricter than :func:`collector_coverage`, so absence is never inferred from time it may not have run.
    """
    now = _utc(now)
    periods = []
    for start, beat, interval in runs:
        start, beat = _utc(start), _utc(beat)
        if start > now:
            continue
        ongoing = now - beat <= run_tolerance(interval)
        periods.append((start, now if ongoing else min(beat + timedelta(seconds=interval), now)))
    return _merge(periods)


def observed_time(coverage: list[tuple[datetime, datetime]], start: datetime, end: datetime) -> timedelta:
    """How much of ``[start, end)`` the collector was running for."""
    start, end = _utc(start), _utc(end)
    total = timedelta(0)
    for s, e in coverage:
        overlap = min(e, end) - max(s, start)
        if overlap > timedelta(0):
            total += overlap
    return total


def run_tolerance(interval_seconds: int) -> timedelta:
    """How long after a heartbeat the collector still counts as running."""
    return timedelta(seconds=2 * max(interval_seconds, 1)) + HEARTBEAT_GRACE


def record_collector_heartbeat(session: Session, interval_seconds: int, now: datetime | None = None) -> CollectorRun:
    """Extend the current collector run, or start a new one after a gap.

    Call at the start and end of every scan cycle.
    """
    now = _naive(now or datetime.now(UTC))
    latest = session.query(CollectorRun).order_by(CollectorRun.last_heartbeat_at.desc()).first()
    if (
        latest is not None
        and latest.interval_seconds == interval_seconds
        and timedelta(0) <= now - latest.last_heartbeat_at <= run_tolerance(interval_seconds)
    ):
        latest.last_heartbeat_at = now
        return latest
    run = CollectorRun(started_at=now, last_heartbeat_at=now, interval_seconds=interval_seconds)
    session.add(run)
    return run


@dataclass(frozen=True)
class Segment:
    """A period with a single presence state."""

    state: str
    start: datetime
    end: datetime

    def as_dict(self) -> dict[str, str]:
        """Serialise with ISO 8601 UTC timestamps."""
        return {"state": self.state, "start": self.start.isoformat(), "end": self.end.isoformat()}


def _merge(intervals: Iterable[tuple[datetime, datetime]]) -> list[tuple[datetime, datetime]]:
    merged: list[tuple[datetime, datetime]] = []
    for start, end in sorted(intervals):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _covered(intervals: list[tuple[datetime, datetime]], start: datetime, end: datetime) -> bool:
    """Whether [start, end) lies inside one of the merged intervals (elementary pieces never straddle)."""
    return any(s <= start and end <= e for s, e in intervals)


def classify_presence(
    windows: Iterable[tuple[datetime, datetime]],
    runs: Iterable[tuple[datetime, datetime, int]],
    start: datetime,
    end: datetime,
    now: datetime,
) -> list[Segment]:
    """Split ``[start, min(end, now))`` into consecutive state segments.

    Args:
        windows: ``(first_seen, last_seen)`` visibility windows of one device.
        runs: ``(started_at, last_heartbeat_at, interval_seconds)`` collector runs.
        start: Range start.
        end: Range end.
        now: Current time; nothing after it is classified.
    """
    start, end, now = _utc(start), min(_utc(end), _utc(now)), _utc(now)
    if end <= start:
        return []
    run_list = [(_utc(s), _utc(h), i) for s, h, i in runs]
    tracking_since = min((s for s, _, _ in run_list), default=None)
    coverage = collector_coverage(run_list, now)
    present = _merge((_utc(s), max(_utc(e), _utc(s))) for s, e in windows)

    cuts = {start, end}
    for s, e in [*coverage, *present]:
        cuts.update(t for t in (s, e) if start < t < end)
    if tracking_since and start < tracking_since < end:
        cuts.add(tracking_since)
    points = sorted(cuts)

    segments: list[Segment] = []
    for piece_start, piece_end in itertools.pairwise(points):
        if _covered(present, piece_start, piece_end):
            state = PRESENT
        elif tracking_since is None or piece_start < tracking_since:
            state = NO_DATA
        elif _covered(coverage, piece_start, piece_end):
            state = ABSENT
        else:
            state = COLLECTOR_OFF
        if segments and segments[-1].state == state:
            segments[-1] = Segment(state, segments[-1].start, piece_end)
        else:
            segments.append(Segment(state, piece_start, piece_end))
    # Zero-length windows (a single sighting) still matter: report them as instants.
    for s, e in present:
        if s == e and start <= s < end:
            segments.append(Segment(PRESENT, s, e))
    segments.sort(key=lambda seg: (seg.start, seg.end))
    return segments


def device_presence(session: Session, mac_address: str, start: datetime, end: datetime, now: datetime) -> list[Segment]:
    """Load windows and collector runs overlapping the range and classify them."""
    naive_start, naive_end = _naive(start), _naive(end)
    windows = (
        session.query(VisibilityWindow.first_seen, VisibilityWindow.last_seen)
        .filter(
            VisibilityWindow.mac_address == mac_address,
            VisibilityWindow.last_seen >= naive_start,
            VisibilityWindow.first_seen <= naive_end,
        )
        .all()
    )
    # Every run matters for "tracking since"; the table holds one row per collector start, so it stays small.
    return classify_presence(((first, last) for first, last in windows), collector_intervals(session), start, end, now)
