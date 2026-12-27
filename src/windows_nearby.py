"""Windows WCN, Wi-Fi Direct and classic Bluetooth discovery.

Uses OS discovery only; never pairs, provisions, or connects to an endpoint.
Windows IDs are kept separately from MAC-address-based device identities.
"""

import hashlib
import json
import logging
import os
import platform
import shutil
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from datetime import UTC, datetime
from pathlib import Path
from queue import Empty, Full, Queue
from threading import Event, Thread
from time import monotonic
from typing import Any

from sqlalchemy import Engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from src.database import get_session
from src.models import NearbyDevice, NearbyScan
from src.nearby_notifications import notify_visible
from src.operations import monitor
from src.platform_utils import is_wsl

SOURCES = frozenset({"WCN", "Wi-Fi Direct", "Bluetooth"})
logger = logging.getLogger(__name__)


# Services often run without the Windows folders on PATH.
_WSL_POWERSHELL = "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"


def _powershell() -> str | None:
    if platform.system() == "Windows":
        return "powershell.exe"
    if not is_wsl():
        return None
    return shutil.which("powershell.exe") or (_WSL_POWERSHELL if Path(_WSL_POWERSHELL).exists() else None)


def windows_host() -> bool:
    """True when Windows discovery can run: on Windows, or from WSL on a Windows computer."""
    return _powershell() is not None


def watcher_command(*, bluetooth_enabled: bool) -> list[str]:
    """Build the helper command line. Raises OSError when Windows cannot be reached."""
    powershell = _powershell()
    if powershell is None:
        raise OSError("Windows PowerShell is not available")
    script = str(Path(__file__).parent / "data" / "windows_nearby.ps1")
    if platform.system() != "Windows":
        try:
            converted = subprocess.run(
                ["wslpath", "-w", script],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                check=True,
            )
        except subprocess.SubprocessError as error:
            raise OSError("Could not translate the helper path for Windows") from error
        script = converted.stdout.strip()
    command = [powershell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script]
    if bluetooth_enabled:
        command.append("-ClassicBluetooth")
    return command


class NearbyCapture(list[dict[str, Any]]):
    """Present endpoints and diagnostics from one bounded discovery round."""

    def __init__(self) -> None:
        super().__init__()
        self.started_at = datetime.now(UTC)
        self.completed_at = self.started_at
        self.error: str | None = None
        self.protocols_started = 0


def _text(value: object, limit: int = 255) -> str | None:
    if not isinstance(value, str):
        return None
    return " ".join(value.split())[:limit] or None


def scan_windows_nearby(*, bluetooth_enabled: bool = False) -> NearbyCapture:
    """Collect only Windows-confirmed present endpoints, with a hard process timeout."""
    capture = NearbyCapture()
    if not windows_host():
        capture.error = "Windows discovery requires Windows"
        return capture
    try:
        result = subprocess.run(
            watcher_command(bluetooth_enabled=bluetooth_enabled),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=35,
            check=False,
        )
        if result.returncode:
            capture.error = "Windows discovery failed; check Windows discovery services and radio availability"
        else:
            parse_capture(result.stdout, capture)
    except subprocess.TimeoutExpired:
        capture.error = "Windows discovery exceeded its 35-second timeout"
    except OSError:
        capture.error = "Windows PowerShell could not start"
    except (ValueError, TypeError):
        capture.error = "Windows discovery returned an unexpected response"
    capture.completed_at = datetime.now(UTC)
    return capture


def remembered_only(row: dict[str, Any]) -> bool:
    """A paired Classic Bluetooth device which is not connected.

    Windows calls these present even when they are far away, so that says nothing.
    """
    return row.get("source") == "Bluetooth" and row.get("paired") is True and row.get("connected") is not True


def parse_capture(output: str, capture: NearbyCapture) -> None:
    """Validate protocol, presence and bounded display fields before persistence."""
    payload = json.loads(output.lstrip("\ufeff"))
    if not isinstance(payload, dict) or not isinstance(payload.get("devices"), list):
        raise ValueError("Invalid discovery payload")
    started = payload.get("protocols_started")
    if type(started) is not int or not 0 <= started <= 3:
        raise ValueError("Invalid protocol count")
    capture.protocols_started = started
    errors = payload.get("errors", [])
    if not isinstance(errors, list):
        raise ValueError("Invalid errors")
    capture.error = "; ".join(filter(None, (_text(e, 100) for e in errors[:5]))) or None
    if not started:
        capture.error = capture.error or "No Windows discovery protocol could start"
    seen = set()
    for row in payload["devices"][:1000]:
        if not isinstance(row, dict) or row.get("present") is not True or remembered_only(row):
            continue
        source = row.get("source")
        if not isinstance(source, str) or source not in SOURCES:
            continue
        endpoint = row.get("id")
        if not isinstance(endpoint, str) or not endpoint.strip() or len(endpoint) > 4096:
            continue
        key = hashlib.sha256((source + "\0" + endpoint).encode()).hexdigest()
        if key in seen:
            continue
        seen.add(key)
        capture.append(
            {
                "identity": key,
                "source": source,
                **{field: _text(row.get(field)) for field in ("name", "address", "manufacturer", "model")},
            }
        )
    events = payload.get("events")
    if not capture and not capture.error and isinstance(events, dict):
        counts = {source: events[source] for source in sorted(SOURCES) if source in events}
        if counts and all(type(count) is int and count >= 0 for count in counts.values()):
            reported = ", ".join(f"{source}: {count}" for source, count in counts.items())
            capture.error = f"Windows events ({reported}). No endpoint confirmed present."


def _store_snapshot(engine: Engine, capture: NearbyCapture) -> None:
    try:
        with monitor.track("nearby"), get_session(engine) as session:
            store_nearby_capture(session, capture)
    except SQLAlchemyError:
        logger.warning("Could not save Windows nearby discovery snapshot.")


def _read_snapshots(process: subprocess.Popen[str], stop: Event, queue: Queue[str | None]) -> None:
    assert process.stdout is not None
    for line in process.stdout:
        if stop.is_set():
            return
        try:
            queue.put_nowait(line)
        except Full:
            # A stalled database must not grow the receiver's memory indefinitely.
            continue
    with suppress(Full):
        queue.put_nowait(None)


def _watch(engine: Engine, stop: Event, bluetooth_enabled: bool) -> None:
    while not stop.is_set():
        capture = NearbyCapture()
        try:
            native = platform.system() == "Windows"
            parent = ["-ParentId", str(os.getpid())] if native else ["-ExitOnStdinClose"]
            with subprocess.Popen(
                [*watcher_command(bluetooth_enabled=bluetooth_enabled), "-Continuous", *parent],
                stdin=subprocess.DEVNULL if native else subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
            ) as process:
                snapshots: Queue[str | None] = Queue(maxsize=8)
                reader_stop = Event()
                reader = Thread(target=_read_snapshots, args=(process, reader_stop, snapshots), daemon=True)
                reader.start()
                deadline = monotonic() + 45
                try:
                    while not stop.is_set():
                        try:
                            line = snapshots.get(timeout=0.5)
                        except Empty:
                            if monotonic() >= deadline:
                                capture.error = "Windows watcher stopped reporting. Restarting it."
                                break
                            continue
                        if line is None:
                            capture.error = "Windows watcher exited. Restarting it."
                            break
                        parse_capture(line, capture)
                        capture.completed_at = datetime.now(UTC)
                        _store_snapshot(engine, capture)
                        capture = NearbyCapture()
                        deadline = monotonic() + 45
                finally:
                    reader_stop.set()
                    if process.poll() is None:
                        process.kill()
                    reader.join(timeout=2)
        except (ValueError, TypeError):
            capture.error = "Windows watcher returned an invalid response. Restarting it."
        except OSError:
            capture.error = "Windows watcher could not run. Retrying shortly."
        if not stop.is_set():
            capture.completed_at = datetime.now(UTC)
            _store_snapshot(engine, capture)
            stop.wait(5)


@contextmanager
def watch_windows_nearby(engine: Engine, *, enabled: bool, bluetooth_enabled: bool = False) -> Iterator[None]:
    """Keep the Windows watchers active independently of collector rounds."""
    if not enabled or not windows_host():
        yield
        return
    stop = Event()
    worker = Thread(target=_watch, args=(engine, stop, bluetooth_enabled), name="nearby-windows", daemon=True)
    worker.start()
    try:
        yield
    finally:
        stop.set()
        worker.join(timeout=8)


def store_nearby_capture(session: Session, capture: NearbyCapture) -> None:
    """Keep first/last sightings and scan counts without fabricating a MAC or LAN presence."""
    session.add(
        NearbyScan(
            started_at=capture.started_at,
            completed_at=capture.completed_at,
            protocols_started=capture.protocols_started,
            device_count=len(capture),
            error=capture.error,
        )
    )
    sightings: list[tuple[NearbyDevice, datetime | None]] = []
    for row in capture:
        device = session.get(NearbyDevice, row["identity"])
        before = device.last_seen if device is not None else None
        if device is None:
            device = NearbyDevice(
                identity=row["identity"],
                source=row["source"],
                first_seen=capture.completed_at,
                last_seen=capture.completed_at,
                scan_count=0,
            )
            session.add(device)
        device.last_seen = capture.completed_at
        device.scan_count += 1
        for field in ("name", "address", "manufacturer", "model"):
            if row[field]:
                setattr(device, field, row[field])
        sightings.append((device, before))
    notify_visible(session, sightings, capture.completed_at, capture.protocols_started)
