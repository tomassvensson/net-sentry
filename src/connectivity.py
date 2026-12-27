"""Lightweight reachability checks independent of router credentials and scan cycles."""

import logging
import socket
import threading
import time
from collections import deque
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import Engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from src.config import AppConfig
from src.database import get_session
from src.link_quality import save_quality
from src.models import ConnectivityPeriod
from src.network_latency import ping_latency
from src.operations import monitor

logger = logging.getLogger(__name__)
INTERVAL = 10
STALE = timedelta(seconds=25)
# Well-known public resolvers are the point of the reachability check.
PUBLIC = {"Cloudflare": ("1.1.1.1", 443), "Google": ("8.8.8.8", 443), "Quad9": ("9.9.9.9", 443)}  # NOSONAR
Readings = dict[str, float | None]


def targets(config: AppConfig) -> dict[str, tuple[str, int]]:
    result: dict[str, tuple[str, int]] = {}
    if config.routers:
        url = urlsplit(config.routers[0].url)
        if url.hostname:
            result["Router"] = (url.hostname, url.port or (443 if url.scheme == "https" else 80))
    return {**result, **PUBLIC}


def check(address: tuple[str, int]) -> float | None:
    start = time.monotonic()
    try:
        with socket.create_connection(address, timeout=2):
            return round(1000 * (time.monotonic() - start), 1)
    except OSError:
        return None


def state(readings: Readings) -> str:
    reached = sum(readings.get(key) is not None for key in PUBLIC)
    if reached == len(PUBLIC):
        return "Online"
    if reached:
        return "Partial reachability"
    if "Router" not in readings:
        return "External checks failed"
    if readings["Router"] is None:
        return "Router and internet unreachable"
    return "Likely internet outage"


def _reachable(readings: Readings) -> dict[str, bool]:
    return {name: ms is not None for name, ms in readings.items()}


def record(session: Session, at: datetime, readings: Readings) -> None:
    previous = session.query(ConnectivityPeriod).order_by(ConnectivityPeriod.id.desc()).first()
    if (
        previous
        and timedelta(0) <= at - previous.checked_at <= STALE
        and _reachable(previous.readings) == _reachable(readings)
    ):
        previous.checked_at = at
        previous.readings = readings
        previous.checks += 1
    else:
        session.add(ConnectivityPeriod(started_at=at, checked_at=at, readings=readings, checks=1))
        session.query(ConnectivityPeriod).filter(ConnectivityPeriod.checked_at < at - timedelta(days=90)).delete()


class _PendingChecks:
    """Retain up to ten minutes of checks across temporary database failures."""

    def __init__(self) -> None:
        self.rows: deque[tuple[datetime, Readings, Readings | None]] = deque(maxlen=600 // INTERVAL)

    def save(self, engine: Engine, at: datetime, readings: Readings, ping: Readings | None = None) -> None:
        if len(self.rows) == self.rows.maxlen:
            monitor.add("dropped")
            logger.warning("Connectivity backlog full, dropping the oldest check.")
        self.rows.append((at, readings, ping))
        monitor.queue("connectivity", len(self.rows), self.rows[0][0])
        try:
            with monitor.track("connectivity"), get_session(engine) as session:
                for when, sample, echoes in self.rows:
                    record(session, when, sample)
                    if echoes is not None:
                        save_quality(session, when, sample, echoes)
        except OperationalError:
            logger.warning("Database unavailable, retaining %d connectivity checks for retry.", len(self.rows))
            return
        self.rows.clear()
        monitor.queue("connectivity", 0)


def _run(engine: Engine, addresses: dict[str, tuple[str, int]], stop: threading.Event) -> None:
    pending = _PendingChecks()
    with ThreadPoolExecutor(max_workers=2 * len(addresses), thread_name_prefix="connectivity") as pool:
        while not stop.is_set():
            start = time.monotonic()
            at = datetime.now(UTC).replace(tzinfo=None)
            try:
                jobs = {name: pool.submit(ping_latency, host) for name, (host, _) in addresses.items()}
                readings = dict(zip(addresses, pool.map(check, addresses.values()), strict=True))
                echoes = {key: result.rtt_ms for key, job in jobs.items() if (result := job.result()).attempted}
                pending.save(engine, at, readings, echoes)
            except Exception:
                logger.exception("Could not save independent connectivity checks")
            stop.wait(max(0, INTERVAL - (time.monotonic() - start)))


@contextmanager
def watch(engine: Engine, config: AppConfig) -> Iterator[None]:
    if not config.scan.connectivity_enabled:
        yield
        return
    stop = threading.Event()
    thread = threading.Thread(target=_run, args=(engine, targets(config), stop), daemon=True, name="connectivity")
    thread.start()
    try:
        yield
    finally:
        stop.set()
        thread.join(timeout=5)


def format_duration(delta: timedelta) -> str:
    return str(timedelta(seconds=max(0, round(delta.total_seconds()))))


def snapshot(session: Session, now: datetime) -> dict[str, Any]:
    rows = session.query(ConnectivityPeriod).order_by(ConnectivityPeriod.id.desc()).limit(100).all()
    if not rows:
        return {}
    latest = rows[0]
    stale = now - latest.checked_at > STALE
    events = []
    newer = None
    for row in rows:
        gap = newer is not None and newer.started_at - row.checked_at > STALE
        if gap and newer is not None:
            events.append(
                {
                    "at": row.checked_at,
                    "end": newer.started_at,
                    "state": "Monitoring gap",
                    "failed": "—",
                    "checks": 0,
                    "duration": format_duration(newer.started_at - row.checked_at),
                }
            )
        end = row.checked_at if newer is None or gap else newer.started_at
        events.append(
            {
                "at": row.started_at,
                "end": end if newer or stale else None,
                "state": state(row.readings),
                "failed": ", ".join(k for k, v in row.readings.items() if v is None) or "—",
                "checks": row.checks,
                "duration": format_duration(end - row.started_at),
            }
        )
        newer = row
    return {
        "at": latest.checked_at,
        "status": "No recent checks" if stale else state(latest.readings),
        "readings": latest.readings,
        "stale": stale,
        "events": events,
    }
