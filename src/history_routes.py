"""Historical measurements, statistics, timeline and export endpoints."""

import csv
import io
import json
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import (
    APIRouter,
    HTTPException,
    Query,
    Request,
)
from fastapi.responses import (
    StreamingResponse,
)

from src.device_addresses import addresses_by_mac
from src.device_serialization import (
    _build_timeline_api_entries,
    _serialize_devices,
)
from src.export_utils import sanitize_csv_value
from src.history import queries as history
from src.models import (
    Device,
    VisibilityWindow,
)
from src.web_dependencies import _DEVICE_NOT_FOUND, AuthUser, DbSession, limiter

router = APIRouter()
_HistoryHours = Annotated[int, Query(ge=1, le=2160, description="How many hours back.")]
_HistoryRouter = Annotated[str, Query(min_length=1, max_length=128)]


@router.get("/history/line")
def line_history_api(
    session: DbSession, router: _HistoryRouter, hours: _HistoryHours = 24, _user: AuthUser = None
) -> dict[str, Any]:
    """Line quality, throughput and outages from the router's history."""
    return history.line_history(session, router, hours, datetime.now(UTC))


@router.get("/history/traffic")
def traffic_history_api(
    session: DbSession, router: _HistoryRouter, hours: _HistoryHours = 24, _user: AuthUser = None
) -> dict[str, Any]:
    """Internet traffic per device and in total."""
    return history.traffic_history(session, router, hours, datetime.now(UTC))


@router.get("/history/priority")
def priority_history_api(
    session: DbSession, router: _HistoryRouter, hours: _HistoryHours = 24, _user: AuthUser = None
) -> dict[str, Any]:
    """Upload per priority class, and the periods in which devices were prioritized."""
    return history.priority_history(session, router, hours, datetime.now(UTC))


StatisticsPart = Literal["presence", "density", "signal", "connections", "roaming", "radios", "traffic", "scanner"]


@router.get("/statistics/{part}")
def statistics_api(
    session: DbSession,
    part: StatisticsPart,
    hours: _HistoryHours = 24,
    tz: Annotated[str | None, Query(max_length=64, description="The browser's IANA time zone.")] = None,
    mac_address: Annotated[str | None, Query(max_length=17)] = None,
    smoothing: Annotated[int, Query(ge=0, le=20, description="Signal density smoothing in dB, 0 for none.")] = 3,
    per_db: Annotated[int, Query(ge=1, le=20, description="Signal density is counted per this many dB.")] = 5,
    _user: AuthUser = None,
) -> dict[str, Any]:
    """One section of the statistics page, such as presence, signal (vs ping), roaming, radios or scanner."""
    from src.history import insights

    now = datetime.now(UTC)
    if part == "presence":
        return insights.presence(session, hours, now, insights.zone(tz))
    if part == "density":
        return insights.signal_density(session, hours, now, smoothing, per_db)
    if part == "signal":
        return insights.signal_vs_ping(session, hours, now, mac_address)
    if part == "connections":
        return insights.connections(session, hours, now)
    if part == "roaming":
        return insights.roaming(session, hours, now)
    if part == "radios":
        return insights.radios(session, hours, now)
    if part == "traffic":
        return insights.traffic(session, hours, now, insights.zone(tz))
    return insights.scanner(session, hours, now)


@router.get("/history/devices/{mac_address}")
def device_history_api(
    session: DbSession, mac_address: str, hours: _HistoryHours = 24, _user: AuthUser = None
) -> dict[str, Any]:
    """One device's Wi-Fi signal, link rate and traffic."""
    return history.device_history(session, mac_address, hours, datetime.now(UTC))


_DEVICE_CSV_FIELDS = [
    "id",
    "mac_address",
    "device_type",
    "vendor",
    "device_name",
    "ssid",
    "hostname",
    "ip_address",
    "category",
    "is_whitelisted",
    "reconnect_count",
    "created_at",
    "updated_at",
    "ip_addresses",
    "merged_into",
]

_WINDOW_CSV_FIELDS = [
    "id",
    "mac_address",
    "first_seen",
    "last_seen",
    "signal_strength_dbm",
    "min_signal_dbm",
    "max_signal_dbm",
    "scan_count",
    "ping_attempts",
    "ping_replies",
    "ping_loss_percent",
    "ping_statistics_started_at",
]


@router.get("/export/devices.csv")
@limiter.limit("20/minute")
def export_devices_csv(
    request: Request,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> StreamingResponse:
    """Export all devices as CSV.

    Args:
        request: FastAPI request.
        session: Database session.
        _user: Authenticated user (or None if auth disabled).

    Returns:
        Streaming CSV response.
    """
    devices = session.query(Device).order_by(Device.updated_at.desc()).all()
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=_DEVICE_CSV_FIELDS, extrasaction="ignore")
    writer.writeheader()
    stored = addresses_by_mac(session)
    for d in devices:
        row = {f: sanitize_csv_value(getattr(d, f, "")) for f in _DEVICE_CSV_FIELDS}
        row["ip_addresses"] = sanitize_csv_value(" ".join(a.address for a in stored.get(d.mac_address, [])))
        writer.writerow(row)
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=devices.csv"},
    )


@router.get("/export/devices.json")
@limiter.limit("20/minute")
def export_devices_json(
    request: Request,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> StreamingResponse:
    """Export all devices as JSON.

    Args:
        request: FastAPI request.
        session: Database session.
        _user: Authenticated user (or None if auth disabled).

    Returns:
        Streaming JSON response.
    """
    devices = session.query(Device).order_by(Device.updated_at.desc()).all()
    data = _serialize_devices(session, devices)
    content = json.dumps(data, indent=2, default=str)
    return StreamingResponse(
        iter([content]),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=devices.json"},
    )


@router.get("/export/windows.csv")
@limiter.limit("20/minute")
def export_windows_csv(
    request: Request,
    mac_address: Annotated[str | None, Query(description="Filter by MAC address")] = None,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> StreamingResponse:
    """Export visibility windows as CSV.

    Args:
        request: FastAPI request.
        mac_address: Optional filter by device MAC.
        session: Database session.
        _user: Authenticated user (or None if auth disabled).

    Returns:
        Streaming CSV response.
    """
    query = session.query(VisibilityWindow)
    if mac_address:
        query = query.filter_by(mac_address=mac_address)
    windows = query.order_by(VisibilityWindow.last_seen.desc()).all()

    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=_WINDOW_CSV_FIELDS, extrasaction="ignore")
    writer.writeheader()
    for w in windows:
        writer.writerow({f: sanitize_csv_value(getattr(w, f, "")) for f in _WINDOW_CSV_FIELDS})
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=windows.csv"},
    )


# ---------------------------------------------------------------------------
# Timeline endpoint
# ---------------------------------------------------------------------------
@router.get("/devices/{mac_address}/timeline", responses={404: {"description": "Device not found"}})
@limiter.limit("100/minute")
def get_device_timeline(
    request: Request,
    mac_address: str,
    gap_minutes: Annotated[
        int,
        Query(
            ge=1,
            le=10080,
            description="Minimum gap (minutes) between windows to be reported as a gap period.",
        ),
    ] = 60,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Return all visibility windows for a device in chronological order.

    Consecutive windows are compared; if the gap between ``last_seen`` of one
    window and ``first_seen`` of the next exceeds *gap_minutes*, a synthetic
    ``gap`` entry is inserted in the ``entries`` list so callers can render
    absent periods distinctly.

    Args:
        request: FastAPI request (required by rate limiter).
        mac_address: Device MAC address.
        gap_minutes: Gap threshold in minutes.
        session: Database session.

    Returns:
        ``{"mac_address": …, "first_seen": …, "last_seen": …, "total_windows": …,
           "entries": [{type, …window_fields | gap_fields}]}``
    """
    device = session.query(Device).filter_by(mac_address=mac_address).first()
    if device is None:
        raise HTTPException(status_code=404, detail=_DEVICE_NOT_FOUND)

    windows: list[VisibilityWindow] = (
        session.query(VisibilityWindow)
        .filter_by(mac_address=mac_address)
        .order_by(VisibilityWindow.first_seen.asc())
        .all()
    )

    entries = _build_timeline_api_entries(windows, gap_minutes * 60)

    first_seen = windows[0].first_seen.isoformat() if windows else None
    last_seen = windows[-1].last_seen.isoformat() if windows else None

    return {
        "mac_address": mac_address,
        "device_name": device.device_name,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "total_windows": len(windows),
        "gap_threshold_minutes": gap_minutes,
        "entries": entries,
    }


# ---------------------------------------------------------------------------
# Randomized-MAC merge candidates endpoint
# ---------------------------------------------------------------------------
