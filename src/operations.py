"""Small, process-local operational counters. Never retain device identifiers or log content."""

import threading
import time
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

STREAMS = {
    "observations": "Device sightings",
    "connectivity": "Internet checks",
    "radio": "Wi-Fi capture",
    "nearby": "Windows nearby",
    "syslog": "Syslog storage",
    "notifications": "Notification checks",
    "delivery": "External delivery",
    "history": "Cycle history",
}

WORKERS = ("connectivity", "radio", "nearby", "syslog", "notifications")

PHASES = {
    "heartbeat": "Collector heartbeat",
    "scanners": "Parallel discovery",
    "routers": "Router status",
    "home": "Home Assistant",
    "storage": "Save sightings",
    "webhooks": "Discovery alerts",
    "ports": "Port results",
    "identity": "Device identification",
    "enrichment": "Save enrichment",
    "presence": "Presence and reporting",
    "maintenance": "History maintenance",
    "alerts": "Alert evaluation",
    "pending": "Deferred jobs",
    "inventory": "Inventory review",
}


class Monitor:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.started = datetime.now(UTC).timestamp()
        self.run = uuid4().hex
        self.counts: Counter[str] = Counter()
        self.streams: dict[str, dict[str, Any]] = {key: {} for key in STREAMS}
        self._scans = 0
        self.active: tuple[str, float] | None = None

    @contextmanager
    def scan(self) -> Iterator[None]:
        with self.lock:
            self._scans += 1
        try:
            yield
        finally:
            with self.lock:
                self._scans -= 1

    def scan_in_progress(self) -> bool:
        with self.lock:
            return self._scans > 0

    def add(self, key: str, amount: int = 1) -> None:
        with self.lock:
            self.counts[key] += amount

    def mark(self, stream: str, success: bool = True, amount: int = 1) -> None:
        with self.lock:
            kind = "ok" if success else "failed"
            self.streams[stream][kind] = time.time()
            self.counts[f"{stream}_{kind}"] += amount

    def queue(self, stream: str, size: int, oldest: datetime | None = None) -> None:
        with self.lock:
            if oldest is not None and oldest.tzinfo is None:
                oldest = oldest.replace(tzinfo=UTC)
            timestamp = oldest.timestamp() if oldest is not None else None
            self.streams[stream].update(pending=size, oldest=timestamp)

    @contextmanager
    def track(self, stream: str) -> Iterator[None]:
        try:
            yield
        except Exception:
            self.mark(stream, False)
            raise
        else:
            self.mark(stream)

    @contextmanager
    def phase(self, timings: dict[str, float], key: str) -> Iterator[None]:
        started = time.monotonic()
        with self.lock:
            self.active = key, started
        try:
            yield
        finally:
            timings[key] = round(time.monotonic() - started, 4)
            with self.lock:
                self.active = None

    def live(self) -> dict[str, Any]:
        with self.lock:
            active = self.active
            return {
                "started": self.started,
                "streams": {k: v.copy() for k, v in self.streams.items()},
                "counts": dict(self.counts),
                "active": PHASES[active[0]] if active else None,
                "elapsed": round(time.monotonic() - active[1]) if active else None,
            }

    def worker_totals(self) -> dict[str, int]:
        with self.lock:
            return {key: self.counts[f"{key}_ok"] for key in WORKERS}

    def sample(self, timings: dict[str, float], before: dict[str, int] | None = None) -> dict[str, Any]:
        # Cumulative readings survive a skipped write. The run ID separates resets.
        with self.lock:
            return {
                "run": self.run,
                "started": self.started,
                "seconds": timings.copy(),
                "counts": dict(self.counts),
                "during": {key: self.counts[f"{key}_ok"] - count for key, count in (before or {}).items()},
            }


monitor = Monitor()
