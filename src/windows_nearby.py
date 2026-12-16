"""Bounded Windows WCN, Wi-Fi Direct and classic Bluetooth discovery.

Uses OS discovery only; never pairs, provisions, or connects to an endpoint.
Windows IDs are kept separately from MAC-address-based device identities.
"""

import hashlib
import json
import platform
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from src.models import NearbyDevice, NearbyScan
from src.nearby_notifications import notify_visible

SOURCES = frozenset({"WCN", "Wi-Fi Direct", "Bluetooth"})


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


def scan_windows_nearby() -> NearbyCapture:
    """Collect only Windows-confirmed present endpoints, with a hard process timeout."""
    capture = NearbyCapture()
    if platform.system() != "Windows":
        capture.error = "Windows discovery requires Windows"
        return capture
    script = Path(__file__).parent / "data" / "windows_nearby.ps1"
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)],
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
        if not isinstance(row, dict) or row.get("present") is not True or row.get("source") not in SOURCES:
            continue
        endpoint = row.get("id")
        if not isinstance(endpoint, str) or not endpoint.strip() or len(endpoint) > 4096:
            continue
        key = hashlib.sha256((row["source"] + "\0" + endpoint).encode()).hexdigest()
        if key in seen:
            continue
        seen.add(key)
        capture.append(
            {
                "identity": key,
                "source": row["source"],
                **{field: _text(row.get(field)) for field in ("name", "address", "manufacturer", "model")},
            }
        )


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
