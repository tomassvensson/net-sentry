"""Rolling measurements from committed scan samples. Times in this module are UTC."""

from collections import Counter
from datetime import UTC, datetime, timedelta
from math import ceil
from statistics import median
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from src.connectivity import STALE
from src.models import ConnectivityPeriod, ScanSample
from src.operations import PHASES, STREAMS, WORKERS

_DAY = timedelta(days=1)


def _window(durations: list[float], measured: int, changes: Counter[str], gaps: int | None) -> dict[str, Any]:
    ordered = sorted(durations)
    return {
        "cycles": len(ordered),
        "measured": measured,
        "median": round(median(ordered), 2) if ordered else None,
        "p95": round(ordered[ceil(len(ordered) * 0.95) - 1], 2) if ordered else None,
        "maximum": round(ordered[-1], 2) if ordered else None,
        "locks_per_100": round(100 * changes["locks"] / measured, 2) if measured else None,
        "gaps": gaps,
        "dropped": changes["dropped"] if measured else None,
        "syslog_flushes": changes["syslog_ok"] if measured else None,
        "syslog_rows": changes["syslog_rows"] if measured else None,
        "log_bytes": changes["log_bytes"] if measured and "log_bytes" in changes else None,
        "log_errors": changes["log_errors"] if measured else None,
    }


def _gaps(session: Session, start: datetime, end: datetime) -> int | None:
    """Count gaps ending in this window. A failed reachability check still counts as a check."""
    table = ConnectivityPeriod
    previous = session.scalar(
        select(table.checked_at).where(table.started_at < start).order_by(table.id.desc()).limit(1)
    )
    seen = previous is not None and previous >= start
    gaps = 0
    for first, last in session.execute(
        select(table.started_at, table.checked_at)
        .where(table.started_at >= start, table.started_at < end)
        .order_by(table.id)
    ):
        if previous is not None and first - previous > STALE:
            gaps += 1
        previous = last
        seen = True
    return gaps if seen else None


def _phases(rows: list[tuple[float, dict[str, float]]]) -> list[dict[str, Any]]:
    if not rows:
        return []
    slowest = max(rows, key=lambda pair: pair[0])[1]
    result = []
    for key, label in PHASES.items():
        seconds = [times[key] for _, times in rows if key in times]
        if seconds:
            result.append(
                {
                    "name": label,
                    "latest": rows[-1][1].get(key),
                    "slowest": slowest.get(key),
                    "mean": round(sum(seconds) / len(seconds), 3),
                }
            )
    return sorted(result, key=lambda phase: phase["mean"], reverse=True)


def rollup(session: Session, now: datetime) -> dict[str, Any]:
    """Two adjacent 24 h windows. Attribute counter changes to the next recorded cycle."""
    boundary = now - _DAY
    start = boundary - _DAY
    durations: list[list[float]] = [[], []]
    measured = [0, 0]
    changes: list[Counter[str]] = [Counter(), Counter()]
    recent: list[tuple[float, dict[str, float]]] = []
    last: dict[str, dict[str, int]] = {}
    first_at = latest_at = None
    longest = -1.0
    during = {}
    samples = (
        select(ScanSample.at, ScanSample.duration_seconds, ScanSample.operations)
        .where(ScanSample.at >= start, ScanSample.at <= now)
        .order_by(ScanSample.at, ScanSample.id)
    )
    for at, duration, sample in session.execute(samples.execution_options(yield_per=250)):
        period = int(at < boundary)
        durations[period].append(duration)
        if not sample:
            continue
        first_at = first_at or at
        latest_at = at + timedelta(seconds=duration)
        if period == 0:
            recent.append((duration, sample["seconds"]))
            if duration > longest:
                longest = duration
                during = sample.get("during", {})
        run, current = sample["run"], sample["counts"]
        previous = last.get(run)
        last[run] = current
        # A long-running collector may already have counters when the query window opens.
        if previous is None and sample["started"] < start.replace(tzinfo=UTC).timestamp():
            continue
        measured[period] += 1
        for key, value in current.items():
            changes[period][key] += max(0, value - (previous or {}).get(key, 0))
    return {
        "today": _window(durations[0], measured[0], changes[0], _gaps(session, boundary, now)),
        "previous": _window(durations[1], measured[1], changes[1], _gaps(session, start, boundary)),
        "phases": _phases(recent),
        "longest_measured": round(longest, 2) if longest >= 0 else None,
        "workers": {STREAMS[key]: during[key] for key in WORKERS if key in during},
        "last_cycle": latest_at.replace(tzinfo=UTC).timestamp() if latest_at else None,
        "span_hours": round((latest_at - first_at).total_seconds() / 3600, 2) if latest_at and first_at else 0,
        "day_recorded": bool(first_at and latest_at and latest_at - first_at >= _DAY),
    }
