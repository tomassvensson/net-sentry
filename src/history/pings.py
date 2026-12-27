"""Ping history: one row per device and 5 minutes, merged into one row per hour after a week; and scan cycles.

At one scan a minute, a pinged device takes 288 rows a day for the last week and 24 a day before that, instead of
1440 a day with one row per scan.
"""

from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func
from sqlalchemy.dialects.postgresql import insert as postgresql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from src.models import PingSample, ScanSample
from src.presence_calendar import as_naive_utc, as_utc

FINE = 300
COARSE = 3600
FINE_FOR = timedelta(days=7)
SCANS_FOR = timedelta(days=90)


def interval_start(at: datetime, seconds: int) -> datetime:
    """The start of the interval holding ``at``, as naive UTC."""
    second = int(as_utc(at).timestamp()) // seconds * seconds
    return datetime.fromtimestamp(second, UTC).replace(tzinfo=None)


def add_ping(session: Session, mac: str, at: datetime, attempts: int, replies: int, rtt_ms: float | None) -> None:
    """Count one check into its 5-minute row, in one statement: the collector and the web UI may ping at once."""
    values: dict[str, Any] = {
        "mac_address": mac,
        "seconds": FINE,
        "at": interval_start(at, FINE),
        "attempts": attempts,
        "replies": replies,
        "rtt_count": int(rtt_ms is not None),
        "rtt_sum_ms": rtt_ms or 0.0,
        "rtt_max_ms": rtt_ms,
    }
    dialect = session.get_bind().dialect.name
    if dialect == "postgresql":
        statement: Any = postgresql_insert(PingSample).values(**values)
        highest = func.greatest(PingSample.rtt_max_ms, statement.excluded.rtt_max_ms)  # ignores NULL
    elif dialect == "sqlite":
        statement = sqlite_insert(PingSample).values(**values)
        # SQLite's max() of two values is NULL if either is.
        highest = func.max(
            func.coalesce(PingSample.rtt_max_ms, statement.excluded.rtt_max_ms),
            func.coalesce(statement.excluded.rtt_max_ms, PingSample.rtt_max_ms),
        )
    else:
        _add_ping_portably(session, values)
        return
    session.execute(
        statement.on_conflict_do_update(
            index_elements=["mac_address", "at", "seconds"],
            set_={
                "attempts": PingSample.attempts + statement.excluded.attempts,
                "replies": PingSample.replies + statement.excluded.replies,
                "rtt_count": PingSample.rtt_count + statement.excluded.rtt_count,
                "rtt_sum_ms": PingSample.rtt_sum_ms + statement.excluded.rtt_sum_ms,
                "rtt_max_ms": highest,
            },
        )
    )


def _add_ping_portably(session: Session, values: dict[str, Any]) -> None:
    row = session.get(PingSample, (values["mac_address"], values["at"], values["seconds"]))
    if row is None:
        session.add(PingSample(**values))
        return
    _merge(row, values["attempts"], values["replies"], values["rtt_count"], values["rtt_sum_ms"], values["rtt_max_ms"])


def _merge(row: PingSample, attempts: int, replies: int, count: int, total: float, highest: float | None) -> None:
    row.attempts += attempts
    row.replies += replies
    row.rtt_count += count
    row.rtt_sum_ms += total
    if highest is not None and (row.rtt_max_ms is None or highest > row.rtt_max_ms):
        row.rtt_max_ms = highest


def compact(session: Session, now: datetime) -> int:
    """Merge 5-minute rows older than a week into hourly rows; return how many rows were merged.

    The cut is at a whole hour, so an hour is never split between the two kinds. Nothing writes rows that old, so
    reading, deleting and merging them in one transaction cannot lose a count.
    """
    cutoff = interval_start(as_naive_utc(as_utc(now)) - FINE_FOR, COARSE)
    old = session.query(
        PingSample.mac_address,
        PingSample.at,
        PingSample.attempts,
        PingSample.replies,
        PingSample.rtt_count,
        PingSample.rtt_sum_ms,
        PingSample.rtt_max_ms,
    ).filter(PingSample.seconds == FINE, PingSample.at < cutoff)
    hours: dict[tuple[str, datetime], list[Any]] = defaultdict(lambda: [0, 0, 0, 0.0, None])
    merged = 0
    for mac, at, attempts, replies, count, total, highest in old:
        sums = hours[mac, interval_start(at, COARSE)]
        sums[0] += attempts
        sums[1] += replies
        sums[2] += count
        sums[3] += total
        if highest is not None and (sums[4] is None or highest > sums[4]):
            sums[4] = highest
        merged += 1
    if not merged:
        return 0
    with session.no_autoflush:
        first = min(hour for _, hour in hours)
        existing = {
            (row.mac_address, row.at): row
            for row in session.query(PingSample).filter(
                PingSample.seconds == COARSE, PingSample.at >= first, PingSample.at < cutoff
            )
        }
        for (mac, hour), (attempts, replies, count, total, highest) in hours.items():
            row = existing.get((mac, hour))
            if row is None:
                session.add(
                    PingSample(
                        mac_address=mac,
                        seconds=COARSE,
                        at=hour,
                        attempts=attempts,
                        replies=replies,
                        rtt_count=count,
                        rtt_sum_ms=total,
                        rtt_max_ms=highest,
                    )
                )
            else:
                _merge(row, attempts, replies, count, total, highest)
    session.query(PingSample).filter(PingSample.seconds == FINE, PingSample.at < cutoff).delete(
        synchronize_session=False
    )
    return merged


def purge(session: Session, days: int, now: datetime) -> None:
    """Delete ping history older than ``days``; 0 = keep forever."""
    if days:
        cutoff = as_naive_utc(as_utc(now)) - timedelta(days=days)
        session.query(PingSample).filter(PingSample.at < cutoff).delete(synchronize_session=False)


def record_scan(
    session: Session,
    at: datetime,
    duration: float,
    counts: dict[str, int],
    failures: dict[str, str],
    operations: dict[str, object] | None = None,
) -> None:
    """Keep one scan cycle for the scanner health charts."""
    session.add(
        ScanSample(
            at=as_naive_utc(as_utc(at)),
            duration_seconds=round(duration, 2),
            operations=operations,
            wifi=counts.get("wifi", 0),
            bluetooth=counts.get("bluetooth", 0),
            network=counts.get("network", 0),
            failures={name[:60]: reason[:200] for name, reason in failures.items()} or None,
        )
    )


def purge_scans(session: Session, now: datetime) -> None:
    """Scan cycles are kept 90 days."""
    cutoff = as_naive_utc(as_utc(now)) - SCANS_FOR
    session.query(ScanSample).filter(ScanSample.at < cutoff).delete(synchronize_session=False)
