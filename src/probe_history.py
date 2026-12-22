"""Radio-wide aggregates, independent of the address filters on Nearby."""

from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from src.models import RadioCapture
from src.monitor_scanner import live_radio
from src.presence_calendar import as_utc


def coverage(rows: list[RadioCapture], now: datetime) -> float:
    """Union of successful intervals and a currently open receiver, clipped to 15 minutes."""
    start = now - timedelta(minutes=15)
    intervals = [(as_utc(r.started_at), as_utc(r.completed_at)) for r in rows if r.status == "complete"]
    if active := live_radio.get("started"):
        intervals.append((active, now))
    seconds = 0.0
    cursor = start
    for left, right in sorted(intervals):
        end = min(right, now)
        seconds += max(0, (end - max(cursor, left)).total_seconds())
        cursor = max(cursor, end)
    return round(seconds / 9, 1)


def history(session: Session, before: int) -> dict[str, Any]:
    now = datetime.now(UTC)
    query = session.query(RadioCapture)
    latest = query.filter(RadioCapture.status == "complete").order_by(RadioCapture.id.desc()).first()
    recent = query.filter(RadioCapture.started_at >= (now - timedelta(minutes=15)).replace(tzinfo=None)).all()
    if latest and latest not in recent:
        recent.append(latest)
    if before:
        query = query.filter(RadioCapture.id < before)
    rows = query.filter(RadioCapture.probe_stats.isnot(None)).order_by(RadioCapture.id.desc()).limit(61).all()
    samples = list(reversed(rows[:60]))
    signals: Counter[str] = Counter()
    channels: Counter[str] = Counter()
    for row in samples:
        stats = row.probe_stats or {}
        signals.update(stats.get("signals", {}))
        channels.update(stats.get("channels", {}))
    activity: dict[str, list[Any]] = {"times": [], "requests": [], "responses": []}
    previous = None
    for row in samples:
        at = as_utc(row.started_at)
        if previous is not None and at - previous > timedelta(minutes=5):  # break the lines over a silence
            activity["times"].append((previous + timedelta(seconds=1)).isoformat())
            activity["requests"].append(None)
            activity["responses"].append(None)
        previous = at
        activity["times"].append(at.isoformat())
        for key in ("requests", "responses"):
            activity[key].append((row.probe_stats or {}).get(key, 0))
    return {
        "activity": activity,
        "samples": samples,
        "older": rows[59].id if len(rows) > 60 else None,
        "before": before,
        "signals": sorted(signals.items(), key=lambda item: int(item[0])),
        "channels": sorted(channels.items(), key=lambda item: int(item[0])),
        "signal_max": max(signals.values(), default=1),
        "channel_max": max(channels.values(), default=1),
        "latest": latest,
        "coverage": coverage(recent, now),
        "live": dict(live_radio),
        "now": now,
    }
