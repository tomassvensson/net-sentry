"""FastAPI application for Net Sentry device dashboard and REST API.

Provides:
- HTMX-powered web dashboard at /
- REST API at /api/v1/ for device history and management
- Prometheus metrics at /metrics (GET, no auth required)
- Health check at /api/v1/health
- JWT auth on /api/v1/* when api.auth_enabled=true (default: disabled)
- CORS middleware (configurable via api.cors_origins in config)
- CSV/JSON export at /api/v1/export/*
- Device detail page at /devices/{mac}
"""

import csv
import io
import json
import logging
import uuid
from collections.abc import AsyncGenerator, Generator
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import APIRouter, BackgroundTasks, Depends, FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from prometheus_client import generate_latest
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session, aliased
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request as StarletteRequest
from starlette.responses import Response as StarletteResponse
from starlette.types import ASGIApp

from src.auth import configure_auth, require_auth
from src.categorizer import CATEGORY_LABELS, get_category_icon, get_category_label
from src.database import get_session, init_database, purge_old_windows
from src.models import Device, NearbyDevice, NearbyScan, RadioCapture, RadioEvent, VisibilityWindow
from src.oui_lookup import is_randomized_mac
from src.port_scanner import decode_open_ports
from src.radio_diagnostics import import_radar_events
from src.tracing import instrument_fastapi
from src.web_port_scan import can_scan
from src.web_port_scan import web_port_scan as _web_port_scan
from src.wifi_metadata import load_metadata

logger = logging.getLogger(__name__)

# Template directory
_TEMPLATE_DIR = Path(__file__).parent / "templates"
templates = Jinja2Templates(directory=str(_TEMPLATE_DIR))
templates.env.filters["open_ports"] = decode_open_ports
templates.env.filters["can_scan"] = can_scan
templates.env.filters["category_label"] = get_category_label
templates.env.filters["category_icon"] = get_category_icon

# Module-level engine reference (set during lifespan)
_engine = None

# Shared string constants
_DEVICE_NOT_FOUND = "Device not found"
_DASHBOARD_PAGE_SIZE = 50
DashboardSort = Literal[
    "recent",
    "mac",
    "type",
    "category",
    "name",
    "vendor",
    "signal",
    "last_seen",
    "first_seen",
    "scans",
    "ping_loss",
    "ports",
    "port_scan",
]

# Rate limiter (key by client IP)
limiter = Limiter(key_func=get_remote_address)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Add HTTP security headers to every response."""

    def __init__(self, app: ASGIApp) -> None:
        """Initialise middleware."""
        super().__init__(app)

    async def dispatch(self, request: StarletteRequest, call_next: Any) -> StarletteResponse:
        """Add security headers to the response."""
        response: StarletteResponse = await call_next(request)
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://unpkg.com https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "img-src 'self' data: https://fastapi.tiangolo.com; "
            "font-src 'self' data: https://cdn.jsdelivr.net;"
        )
        return response


class RequestIdMiddleware(BaseHTTPMiddleware):
    """Inject a correlation ID into every request/response as X-Request-ID."""

    async def dispatch(self, request: StarletteRequest, call_next: Any) -> StarletteResponse:
        """Read or generate a request ID and add it to the response."""
        request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        request.state.request_id = request_id
        response: StarletteResponse = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        return response


_CSRF_COOKIE_NAME = "csrftoken"
_CSRF_HEADER_NAME = "X-CSRFToken"
_CSRF_PROTECTED_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_CSRF_PROTECTED_PATHS = "/api/v1/"


class CSRFMiddleware(BaseHTTPMiddleware):
    """Double-submit cookie CSRF protection for mutating API endpoints."""

    async def dispatch(self, request: StarletteRequest, call_next: Any) -> StarletteResponse:
        """Validate CSRF token on mutating requests, set cookie on all responses."""
        if request.method in _CSRF_PROTECTED_METHODS and request.url.path.startswith(_CSRF_PROTECTED_PATHS):
            cookie_token = request.cookies.get(_CSRF_COOKIE_NAME)
            header_token = request.headers.get(_CSRF_HEADER_NAME)
            if not cookie_token or not header_token or not _constant_time_compare(cookie_token, header_token):
                return StarletteResponse(
                    content='{"detail":"CSRF token missing or invalid"}',
                    status_code=403,
                    media_type="application/json",
                )
        response: StarletteResponse = await call_next(request)
        if _CSRF_COOKIE_NAME not in request.cookies:
            token = str(uuid.uuid4())
            response.set_cookie(_CSRF_COOKIE_NAME, token, httponly=False, samesite="strict")
        return response


def _constant_time_compare(a: str, b: str) -> bool:
    """Compare two strings in constant time to prevent timing attacks."""
    import hmac

    return hmac.compare_digest(a.encode(), b.encode())


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None]:
    """Application lifespan: initialize DB, start background jobs on startup."""
    import asyncio

    global _engine  # noqa: PLW0603
    if _engine is None:
        try:
            _engine = init_database()
        except Exception:
            logger.exception("Failed to initialize database in API lifespan")
    logger.info("API server started, database initialized")

    # Start background data-retention/vacuum job
    task = asyncio.create_task(_retention_task())

    try:
        yield
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task
        logger.info("API server shutting down")


async def _retention_task() -> None:
    """Background task: purge old visibility windows once per day."""
    import asyncio

    _interval_seconds = 86_400  # run once per day
    while True:
        await asyncio.sleep(_interval_seconds)
        if _engine is None:
            continue
        try:
            from src.config import load_config

            cfg = load_config()
            retention_days = cfg.database.retention_days
            if retention_days > 0:
                deleted = purge_old_windows(_engine, retention_days)
                logger.info("Retention job: purged %d windows (retention=%d days)", deleted, retention_days)
        except Exception:
            logger.exception("Retention task encountered an error")


def set_engine(engine: Any) -> None:
    """Set the database engine (used in tests and from main)."""
    global _engine  # noqa: PLW0603
    _engine = engine


def configure_app(config: Any) -> None:
    """Apply runtime config to the running FastAPI app (CORS, auth).

    Called by the launcher (main.py / uvicorn startup) after loading config.

    Args:
        config: AppConfig instance.
    """
    configure_auth(
        enabled=config.api.auth_enabled,
        secret=config.api.jwt_secret,
        algorithm=config.api.jwt_algorithm,
        expire_minutes=config.api.jwt_expire_minutes,
        users=config.api.api_users,
    )
    # Rebuild CORS middleware with the configured origins.
    # FastAPI middleware stack is built at startup; we add CORS once here.
    # For tests the defaults (allow localhost) are fine.
    origins = config.api.cors_origins or ["http://localhost", "http://127.0.0.1"]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=True,
        allow_methods=["GET", "POST"],
        allow_headers=["Authorization", "Content-Type"],
    )
    logger.info("CORS origins: %s", origins)


app = FastAPI(
    title="Net Sentry Device Tracker",
    description="Track WiFi and Bluetooth device visibility over time",
    version="0.1.0",
    lifespan=lifespan,
)

# Attach OpenTelemetry instrumentation (no-op if tracing not configured)
instrument_fastapi(app)

# Register rate-limit exceeded handler
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)  # type: ignore[arg-type]

# Add security headers middleware
app.add_middleware(SecurityHeadersMiddleware)
# Add correlation ID middleware
app.add_middleware(RequestIdMiddleware)
# Add CSRF protection middleware
app.add_middleware(CSRFMiddleware)

# Serve static files if directory exists
_STATIC_DIR = Path(__file__).parent / "static"
if _STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")

# Photos upload directory (created on first use)
_PHOTOS_DIR = _STATIC_DIR / "photos"


def get_db() -> Generator[Session]:
    """Dependency: provide a database session."""
    if _engine is None:
        raise RuntimeError("Database not initialized")
    with get_session(_engine) as session:
        yield session


# Reusable dependency type aliases (Annotated pattern — FastAPI best practice)
DbSession = Annotated[Session, Depends(get_db)]
AuthUser = Annotated[str | None, Depends(require_auth)]

# ---------------------------------------------------------------------------
# API v1 router
# ---------------------------------------------------------------------------
v1 = APIRouter(prefix="/api/v1")


@v1.get("/port-scan")
def port_scan_status(_user: AuthUser = None) -> dict[str, Any]:
    """Report progress of the current or most recent manual port scan."""
    return _web_port_scan.status()


@v1.post("/port-scan", status_code=202)
@limiter.limit("5/minute")
def start_port_scan(
    request: Request,
    background_tasks: BackgroundTasks,
    session: DbSession,
    mac_address: str | None = None,
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Queue a scan of one known device, or all devices with usable IPs."""
    from src.config import load_config

    query = session.query(Device)
    if mac_address is not None:
        query = query.filter_by(mac_address=mac_address)
    devices = query.all()
    if mac_address is not None and not devices:
        raise HTTPException(status_code=404, detail=_DEVICE_NOT_FOUND)
    targets = [(d.mac_address, d.ip_address) for d in devices if d.ip_address and can_scan(d.ip_address)]
    if not targets:
        raise HTTPException(status_code=422, detail="No devices with a usable IP address to scan")
    config = load_config()
    settings = config.port_scan
    if _engine is None:
        raise HTTPException(status_code=503, detail="Database not initialized")
    try:
        status = _web_port_scan.reserve(len(targets))
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    requested_at = datetime.now(UTC)
    for device in devices:
        if device.ip_address and can_scan(device.ip_address):
            device.port_scan_requested_at = requested_at
    try:
        session.commit()  # Background workers use their own sessions.
    except Exception:
        _web_port_scan.cancel_reservation()
        raise
    background_tasks.add_task(_web_port_scan.run, _engine, targets, settings, config.scan.gap_seconds)
    return status


# ---------------------------------------------------------------------------
# Health check
# ---------------------------------------------------------------------------
@v1.get("/health")
def health_check() -> dict[str, Any]:
    """Health check endpoint.

    Returns:
        Health status with database connectivity info.
    """
    status: dict[str, Any] = {
        "status": "healthy",
        "timestamp": datetime.now(UTC).isoformat(),
        "version": "0.1.0",
    }

    try:
        if _engine is not None:
            with get_session(_engine) as session:
                count = session.query(func.count(Device.id)).scalar()
                status["database"] = {"connected": True, "device_count": count}
        else:
            status["database"] = {"connected": False}
            status["status"] = "degraded"
    except Exception:
        logger.exception("Health check DB query failed")
        status["database"] = {"connected": False, "error": "query_failed"}
        status["status"] = "degraded"

    return status


# ---------------------------------------------------------------------------
# Prometheus metrics
# ---------------------------------------------------------------------------
@app.get("/metrics", response_class=PlainTextResponse)
def prometheus_metrics() -> str:
    """Expose Prometheus metrics.

    Returns:
        Prometheus text-format metrics.
    """
    return generate_latest().decode("utf-8")


# ---------------------------------------------------------------------------
# REST API v1 — Devices
# ---------------------------------------------------------------------------
@v1.get("/devices")
@limiter.limit("100/minute")
def list_devices(
    request: Request,
    page: Annotated[int, Query(ge=1, description="Page number")] = 1,
    page_size: Annotated[int, Query(ge=1, le=200, description="Items per page")] = 50,
    device_type: Annotated[str | None, Query(description="Filter by device type")] = None,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """List all known devices with pagination.

    Args:
        request: FastAPI request (required by rate limiter).
        page: Page number (1-indexed).
        page_size: Number of items per page.
        device_type: Optional filter.
        session: Database session.

    Returns:
        Paginated device list.
    """
    query = session.query(Device)
    if device_type:
        query = query.filter(Device.device_type == device_type)

    total = query.count()
    devices = query.order_by(Device.updated_at.desc()).offset((page - 1) * page_size).limit(page_size).all()

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": (total + page_size - 1) // page_size if page_size else 0,
        "devices": [_serialize_device(d) for d in devices],
    }


@v1.get("/devices/{mac_address}", responses={404: {"description": "Device not found"}})
@limiter.limit("200/minute")
def get_device(
    request: Request,
    mac_address: str,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Get device details by MAC address.

    Args:
        request: FastAPI request (required by rate limiter).
        mac_address: Device MAC address.
        session: Database session.

    Returns:
        Device details with latest visibility window.
    """
    device = session.query(Device).filter_by(mac_address=mac_address).first()
    if device is None:
        return {"error": _DEVICE_NOT_FOUND, "mac_address": mac_address}

    latest_window = (
        session.query(VisibilityWindow)
        .filter_by(mac_address=mac_address)
        .order_by(VisibilityWindow.last_seen.desc())
        .first()
    )

    result = _serialize_device(device)
    result["latest_window"] = _serialize_window(latest_window) if latest_window else None
    return result


@v1.get("/devices/{mac_address}/windows", responses={404: {"description": "Device not found"}})
@limiter.limit("100/minute")
def get_device_windows(
    request: Request,
    mac_address: str,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Get visibility windows for a device.

    Args:
        request: FastAPI request (required by rate limiter).
        mac_address: Device MAC address.
        page: Page number.
        page_size: Items per page.
        session: Database session.

    Returns:
        Paginated visibility windows.
    """
    query = session.query(VisibilityWindow).filter_by(mac_address=mac_address)
    total = query.count()

    windows = query.order_by(VisibilityWindow.last_seen.desc()).offset((page - 1) * page_size).limit(page_size).all()

    return {
        "mac_address": mac_address,
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": (total + page_size - 1) // page_size if page_size else 0,
        "windows": [_serialize_window(w) for w in windows],
    }


# ---------------------------------------------------------------------------
# REST API v1 — Device notes / label
# ---------------------------------------------------------------------------


@v1.patch("/devices/{mac_address}/notes", responses={404: {"description": "Device not found"}})
@limiter.limit("60/minute")
def update_device_notes(
    request: Request,
    mac_address: str,
    label: Annotated[str | None, Form()] = None,
    notes: Annotated[str | None, Form()] = None,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Update the operator label and notes for a device.

    Args:
        request: FastAPI request.
        mac_address: Device MAC address.
        label: Human-readable alias (max 255 chars).
        notes: Free-form notes.
        session: Database session.

    Returns:
        Updated device fields.
    """
    device = session.query(Device).filter_by(mac_address=mac_address).first()
    if device is None:
        raise HTTPException(status_code=404, detail=_DEVICE_NOT_FOUND)
    if label is not None:
        device.label = label[:255] if label else None
    if notes is not None:
        device.notes = notes or None
    session.commit()
    return {"mac_address": mac_address, "label": device.label, "notes": device.notes}


_ALLOWED_PHOTO_EXTENSIONS = {".jpg", ".jpeg", ".png", ".gif", ".webp"}
_MAX_PHOTO_BYTES = 10 * 1024 * 1024  # 10 MB


@v1.post(
    "/devices/{mac_address}/photo",
    responses={
        404: {"description": "Device not found"},
        413: {"description": "Photo exceeds size limit"},
        415: {"description": "Unsupported file type"},
    },
)
@limiter.limit("20/minute")
async def upload_device_photo(
    request: Request,
    mac_address: str,
    photo: Annotated[UploadFile, File()],
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Upload an optional photo for a device.

    Stores the file under ``static/photos/`` using a UUID filename to
    prevent path-traversal attacks.  Only image extensions are accepted.

    Args:
        request: FastAPI request.
        mac_address: Device MAC address.
        photo: Uploaded image file.
        session: Database session.

    Returns:
        ``{"photo_url": "<relative URL to the uploaded file>"}``
    """
    device = session.query(Device).filter_by(mac_address=mac_address).first()
    if device is None:
        raise HTTPException(status_code=404, detail=_DEVICE_NOT_FOUND)

    original_name = photo.filename or ""
    suffix = Path(original_name).suffix.lower()
    if suffix not in _ALLOWED_PHOTO_EXTENSIONS:
        raise HTTPException(
            status_code=415,
            detail=f"Unsupported file type '{suffix}'. Allowed: {sorted(_ALLOWED_PHOTO_EXTENSIONS)}",
        )

    _PHOTOS_DIR.mkdir(parents=True, exist_ok=True)
    # Use UUID filename to prevent path-traversal
    safe_filename = f"{uuid.uuid4()}{suffix}"
    dest = _PHOTOS_DIR / safe_filename

    # Stream upload to disk, enforce size limit
    bytes_written = 0
    with dest.open("wb") as out_file:
        while chunk := await photo.read(65536):
            bytes_written += len(chunk)
            if bytes_written > _MAX_PHOTO_BYTES:
                dest.unlink(missing_ok=True)
                raise HTTPException(status_code=413, detail="Photo exceeds 10 MB limit")
            out_file.write(chunk)

    # Remove old photo if it exists
    if device.photo_path:
        old_file = _STATIC_DIR / device.photo_path.removeprefix("/static/").lstrip("/")
        if old_file.exists() and old_file.is_relative_to(_PHOTOS_DIR):
            old_file.unlink(missing_ok=True)

    relative_url = f"/static/photos/{safe_filename}"
    device.photo_path = relative_url
    session.commit()
    return {"photo_url": relative_url}


# ---------------------------------------------------------------------------
# REST API v1 — Summary
# ---------------------------------------------------------------------------
@v1.get("/summary")
@limiter.limit("60/minute")
def get_summary(
    request: Request,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Get an overview of the device database.

    Args:
        request: FastAPI request (required by rate limiter).
        session: Database session.

    Returns:
        Summary statistics.
    """
    total_devices = session.query(func.count(Device.id)).scalar() or 0

    # Count by type
    type_counts: dict[str, int] = {}
    rows = session.query(Device.device_type, func.count(Device.id)).group_by(Device.device_type).all()
    for device_type, count in rows:
        type_counts[device_type] = count

    # Active windows (seen in last 10 minutes)
    cutoff = datetime.now(UTC)
    # Use a broad cutoff — we just want recent activity
    active_windows = (
        session.query(func.count(VisibilityWindow.id))
        .filter(VisibilityWindow.last_seen >= cutoff.replace(minute=cutoff.minute - 10 if cutoff.minute >= 10 else 0))
        .scalar()
        or 0
    )

    return {
        "total_devices": total_devices,
        "device_types": type_counts,
        "active_windows": active_windows,
        "timestamp": datetime.now(UTC).isoformat(),
    }


# ---------------------------------------------------------------------------
# Dashboard (HTMX)
# ---------------------------------------------------------------------------
def _ping_loss_order(model: type[Device] | type[VisibilityWindow], order: str) -> tuple[Any, ...]:
    """Sort measured loss globally, with unknown outcomes last in both directions."""
    loss = 100.0 * (model.ping_attempts - model.ping_replies) / func.nullif(model.ping_attempts, 0)
    return ((model.ping_attempts > 0).desc(), loss.asc() if order == "asc" else loss.desc(), model.id.asc())


def _dashboard_context(session: Session, page: int, sort: str, order: str) -> dict[str, Any]:
    """Share ordering and pagination between full-page and fragment rendering."""
    total = session.query(func.count(Device.id)).scalar() or 0
    latest = aliased(VisibilityWindow)
    latest_id = (
        select(VisibilityWindow.id)
        .where(VisibilityWindow.mac_address == Device.mac_address)
        .order_by(VisibilityWindow.last_seen.desc(), VisibilityWindow.id.desc())
        .limit(1)
        .correlate(Device)
        .scalar_subquery()
    )
    query = session.query(Device, latest).outerjoin(latest, latest.id == latest_id)
    if sort == "ping_loss":
        ordering = _ping_loss_order(Device, order)
    elif sort == "recent":
        ordering = (Device.updated_at.desc(), Device.id.asc())
    else:
        ordering = _device_column_order(latest, sort, order)
    devices = query.order_by(*ordering).offset((page - 1) * _DASHBOARD_PAGE_SIZE).limit(_DASHBOARD_PAGE_SIZE).all()
    rows = [{"device": device, "window": window} for device, window in devices]
    return {
        "total_devices": total,
        "devices": rows,
        "page": page,
        "pages": (total + _DASHBOARD_PAGE_SIZE - 1) // _DASHBOARD_PAGE_SIZE,
        "sort": sort,
        "order": order,
        "loss_sort_order": "asc" if sort == "ping_loss" and order == "desc" else "desc",
        "now": datetime.now(UTC),
    }


def _device_column_order(latest: Any, sort: str, order: str) -> tuple[Any, ...]:
    """Use underlying values, not formatted ages, badges, or percentage text."""
    name = func.coalesce(
        func.nullif(Device.device_name, ""), func.nullif(Device.ssid, ""), func.nullif(Device.hostname, "")
    )
    category = case(
        *((Device.category == key, label) for key, label in CATEGORY_LABELS.items()),
        else_=func.replace(Device.category, "_", " "),
    )
    ports = case(
        (Device.open_ports.is_(None), None),
        (Device.open_ports == "", 0),
        else_=func.length(Device.open_ports) - func.length(func.replace(Device.open_ports, ",", "")) + 1,
    )
    scans = case(
        (Device.ping_attempts > 0, Device.ping_replies),
        (Device.device_type != "network", latest.scan_count),
        else_=None,
    )
    signal = case((Device.device_type == "network", Device.ping_rtt_ms), else_=latest.signal_strength_dbm)
    scan_status = case(
        (Device.port_scan_requested_at.is_not(None), 2),
        (Device.ip_address.contains(".") & ~Device.ip_address.contains(":"), 1),
        else_=0,
    )
    values = {
        "mac": func.lower(Device.mac_address),
        "type": func.lower(Device.device_type),
        "category": case((Device.category == "unknown", None), else_=func.lower(category)),
        "name": func.lower(name),
        "vendor": func.lower(func.nullif(Device.vendor, "")),
        "signal": signal,
        "last_seen": latest.last_seen,
        "first_seen": latest.first_seen,
        "scans": scans,
        "ports": ports,
        "port_scan": scan_status,
    }
    value = values[sort]
    direction = value.asc() if order == "asc" else value.desc()
    if sort == "signal":
        # Milliseconds and dBm are different measurements, so keep their units grouped.
        units = case((Device.device_type == "network", 0), else_=1)
        return (value.is_not(None).desc(), units.asc(), direction, Device.id.asc())
    return (value.is_not(None).desc(), direction, Device.id.asc())


@app.get("/", response_class=HTMLResponse)
def dashboard(
    request: Request,
    page: Annotated[int, Query(ge=1)] = 1,
    sort: DashboardSort = "recent",
    order: Literal["asc", "desc"] = "desc",
    session: DbSession = None,  # type: ignore[assignment]
) -> HTMLResponse:
    """Render the HTMX-powered dashboard.

    Args:
        request: FastAPI request.
        session: Database session.

    Returns:
        Rendered HTML dashboard.
    """
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context=_dashboard_context(session, page, sort, order),
    )


@v1.get("/devices-table", response_class=HTMLResponse)
def devices_table_fragment(
    request: Request,
    page: Annotated[int, Query(ge=1)] = 1,
    sort: DashboardSort = "recent",
    order: Literal["asc", "desc"] = "desc",
    session: DbSession = None,  # type: ignore[assignment]
) -> HTMLResponse:
    """HTMX fragment: device table rows for live updates.

    Args:
        request: FastAPI request.
        page: Page number.
        session: Database session.

    Returns:
        HTML table rows fragment.
    """
    return templates.TemplateResponse(
        request=request,
        name="devices_table.html",
        context=_dashboard_context(session, page, sort, order),
    )


# ---------------------------------------------------------------------------
# Device detail page (visibility windows UI)
# ---------------------------------------------------------------------------
def _wifi_context(device: Device, session: Session) -> dict[str, Any]:
    metadata = load_metadata(device.wifi_metadata)
    bssids = metadata.get("bssids", [])[:16]
    known = session.query(Device).filter(Device.mac_address.in_(bssids)).all() if bssids else []
    names = {d.mac_address: d.ssid for d in known}
    return {
        "observations": metadata,
        "local_mac": is_randomized_mac(device.mac_address),
        "networks": [{"mac": mac, "ssid": names.get(mac)} for mac in bssids],
        "visible": device.device_type.startswith("wifi_") or bool(metadata),
    }


@app.get("/devices/{mac_address}", response_class=HTMLResponse)
def device_detail_page(
    request: Request,
    mac_address: str,
    page: Annotated[int, Query(ge=1)] = 1,
    sort: Literal["recent", "ping_loss"] = "recent",
    order: Literal["asc", "desc"] = "desc",
    session: DbSession = None,  # type: ignore[assignment]
) -> HTMLResponse:
    """Render the device detail page showing all visibility windows.

    Args:
        request: FastAPI request.
        mac_address: Device MAC address.
        page: Page number for visibility windows.
        session: Database session.

    Returns:
        Rendered HTML device detail page.
    """
    device = session.query(Device).filter_by(mac_address=mac_address).first()
    if device is None:
        return HTMLResponse(content="<h1>Device not found</h1>", status_code=404)

    page_size = 20
    windows_query = (
        session.query(VisibilityWindow)
        .filter_by(mac_address=mac_address)
        .order_by(
            *(
                _ping_loss_order(VisibilityWindow, order)
                if sort == "ping_loss"
                else (VisibilityWindow.last_seen.desc(),)
            )
        )
    )
    total_windows = windows_query.count()
    windows = windows_query.offset((page - 1) * page_size).limit(page_size).all()
    pages = (total_windows + page_size - 1) // page_size

    return templates.TemplateResponse(
        request=request,
        name="device_detail.html",
        context={
            "device": device,
            "mac_address": device.mac_address,
            "wifi": _wifi_context(device, session),
            "sort": sort,
            "order": order,
            "loss_sort_order": "asc" if sort == "ping_loss" and order == "desc" else "desc",
            "windows": windows,
            "page": page,
            "pages": pages,
            "total_windows": total_windows,
            "show_ping_stats": device.device_type == "network" or bool(device.ping_attempts),
            "now": datetime.now(UTC),
        },
    )


@app.get("/devices/{mac_address}/timeline", response_class=HTMLResponse)
def device_timeline_page(
    request: Request,
    mac_address: str,
    gap_minutes: Annotated[int, Query(ge=1, le=10080, description="Gap threshold in minutes.")] = 60,
    session: DbSession = None,  # type: ignore[assignment]
) -> HTMLResponse:
    """Render the device timeline page showing visibility gaps and windows visually.

    Args:
        request: FastAPI request.
        mac_address: Device MAC address.
        gap_minutes: Minimum gap (minutes) between windows to report as absent.
        session: Database session.

    Returns:
        Rendered HTML timeline page.
    """
    device = session.query(Device).filter_by(mac_address=mac_address).first()
    if device is None:
        return HTMLResponse(content="<h1>Device not found</h1>", status_code=404)

    windows: list[VisibilityWindow] = (
        session.query(VisibilityWindow)
        .filter_by(mac_address=mac_address)
        .order_by(VisibilityWindow.first_seen.asc())
        .all()
    )

    gap_threshold_seconds = gap_minutes * 60

    entries: list[dict[str, Any]] = []
    for i, w in enumerate(windows):
        entries.append({"type": "window", "window": w})
        if i + 1 < len(windows):
            next_w = windows[i + 1]
            gap_seconds = (next_w.first_seen - w.last_seen).total_seconds()
            if gap_seconds >= gap_threshold_seconds:
                entries.append(
                    {
                        "type": "gap",
                        "gap_start": w.last_seen,
                        "gap_end": next_w.first_seen,
                        "gap_seconds": int(gap_seconds),
                    }
                )

    return templates.TemplateResponse(
        request=request,
        name="device_timeline.html",
        context={
            "device": device,
            "entries": entries,
            "gap_minutes": gap_minutes,
            "total_windows": len(windows),
            "first_seen": windows[0].first_seen if windows else None,
            "last_seen": windows[-1].last_seen if windows else None,
            "now": datetime.now(UTC),
        },
    )


@v1.get(
    "/devices/{mac_address}/windows-table",
    response_class=HTMLResponse,
    responses={404: {"description": "Device not found"}},
)
def windows_table_fragment(
    request: Request,
    mac_address: str,
    page: Annotated[int, Query(ge=1)] = 1,
    sort: Literal["recent", "ping_loss"] = "recent",
    order: Literal["asc", "desc"] = "desc",
    session: DbSession = None,  # type: ignore[assignment]
) -> HTMLResponse:
    """HTMX fragment: visibility windows table rows for a device.

    Args:
        request: FastAPI request.
        mac_address: Device MAC address.
        page: Page number.
        session: Database session.

    Returns:
        HTML table rows fragment.
    """
    device = session.query(Device).filter_by(mac_address=mac_address).first()
    show_ping_stats = device is not None and (device.device_type == "network" or bool(device.ping_attempts))
    page_size = 20
    windows_query = (
        session.query(VisibilityWindow)
        .filter_by(mac_address=mac_address)
        .order_by(
            *(
                _ping_loss_order(VisibilityWindow, order)
                if sort == "ping_loss"
                else (VisibilityWindow.last_seen.desc(),)
            )
        )
    )
    total_windows = windows_query.count()
    windows = windows_query.offset((page - 1) * page_size).limit(page_size).all()
    pages = (total_windows + page_size - 1) // page_size

    return templates.TemplateResponse(
        request=request,
        name="windows_table.html",
        context={
            "mac_address": mac_address,
            "windows": windows,
            "show_ping_stats": show_ping_stats,
            "sort": sort,
            "order": order,
            "page": page,
            "pages": pages,
        },
    )


# ---------------------------------------------------------------------------
# Auth endpoints
# ---------------------------------------------------------------------------
@v1.post("/auth/token", responses={401: {"description": "Incorrect username or password"}})
@limiter.limit("5/minute")  # Tight limit to mitigate brute-force attacks
def login(
    request: Request,
    username: Annotated[str, Form()],
    password: Annotated[str, Form()],
) -> dict[str, Any]:
    """Obtain a JWT access token (OAuth2 password flow).

    Only available when ``api.auth_enabled=true``.  When auth is disabled
    (default), this endpoint still responds but issues tokens that are
    ignored by protected endpoints.

    Args:
        request: FastAPI request (required by rate limiter).
        username: API username.
        password: Plain-text password.

    Returns:
        ``{"access_token": "...", "token_type": "bearer"}``
    """
    from src.auth import (
        _jwt_algorithm,
        _jwt_secret,
        authenticate_user,
        create_access_token,
        get_jwt_expire_minutes,
    )

    if not authenticate_user(username, password):
        from fastapi import HTTPException, status

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token = create_access_token(
        {"sub": username},
        secret=_jwt_secret,
        algorithm=_jwt_algorithm,
        expires_minutes=get_jwt_expire_minutes(),
    )
    return {"access_token": token, "token_type": "bearer"}


# ---------------------------------------------------------------------------
# Export endpoints
# ---------------------------------------------------------------------------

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


@v1.get("/export/devices.csv")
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
    for d in devices:
        writer.writerow({f: getattr(d, f, "") for f in _DEVICE_CSV_FIELDS})
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=devices.csv"},
    )


@v1.get("/export/devices.json")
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
    data = [_serialize_device(d) for d in devices]
    content = json.dumps(data, indent=2, default=str)
    return StreamingResponse(
        iter([content]),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=devices.json"},
    )


@v1.get("/export/windows.csv")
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
        writer.writerow({f: getattr(w, f, "") for f in _WINDOW_CSV_FIELDS})
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=windows.csv"},
    )


# ---------------------------------------------------------------------------
# Timeline endpoint
# ---------------------------------------------------------------------------
@v1.get("/devices/{mac_address}/timeline", responses={404: {"description": "Device not found"}})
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
@v1.get("/devices/{mac_address}/merge-candidates", responses={404: {"description": "Device not found"}})
@limiter.limit("30/minute")
def get_merge_candidates(
    request: Request,
    mac_address: str,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Find canonical devices that *mac_address* (a randomized MAC) may belong to.

    Returns an empty candidate list if the MAC is not randomized or if no
    matches are found.  See :mod:`src.mac_merge` for full caveats.

    Args:
        request: FastAPI request (required by rate limiter).
        mac_address: MAC address to inspect.
        session: Database session.

    Returns:
        ``{"mac_address": …, "is_randomized": …, "candidates": [{…}]}``
    """
    from src.mac_merge import MergeCandidate, find_merge_candidates
    from src.oui_lookup import is_randomized_mac

    device = session.query(Device).filter_by(mac_address=mac_address).first()
    if device is None:
        raise HTTPException(status_code=404, detail=_DEVICE_NOT_FOUND)

    randomized = is_randomized_mac(mac_address)
    raw: list[MergeCandidate] = find_merge_candidates(session, device) if randomized else []

    def _serialize_candidate(c: MergeCandidate) -> dict[str, Any]:
        return {
            "source_mac": c.source_mac,
            "target_mac": c.target_mac,
            "confidence": c.confidence,
            "reasons": c.reasons,
        }

    return {
        "mac_address": mac_address,
        "is_randomized": randomized,
        "already_merged_into": device.merged_into,
        "candidates": [_serialize_candidate(c) for c in raw],
    }


@app.get("/nearby", response_class=HTMLResponse)
def nearby_devices_page(
    request: Request,
    session: DbSession,
    page: int = Query(default=1, ge=1),
    _user: AuthUser = None,
) -> HTMLResponse:
    """Display OS discovery endpoints independently of LAN and MAC identities."""
    total = session.query(NearbyDevice).count()
    pages = max(1, (total + 49) // 50)
    page = min(page, pages)
    devices = (
        session.query(NearbyDevice)
        .order_by(NearbyDevice.last_seen.desc(), NearbyDevice.identity)
        .offset((page - 1) * 50)
        .limit(50)
        .all()
    )
    latest = session.query(NearbyScan).order_by(NearbyScan.id.desc()).first()
    return templates.TemplateResponse(
        request=request,
        name="nearby.html",
        context={"devices": devices, "latest": latest, "total": total, "page": page, "pages": pages},
    )


@app.get("/radio", response_class=HTMLResponse)
def radio_diagnostics_page(request: Request, session: DbSession, _user: AuthUser = None) -> HTMLResponse:
    """Show observed capture indicators separately from router-reported radar events."""
    captures = session.query(RadioCapture).order_by(RadioCapture.started_at.desc()).limit(25).all()
    events = session.query(RadioEvent).order_by(RadioEvent.imported_at.desc(), RadioEvent.id.desc()).limit(100).all()
    return templates.TemplateResponse(
        request=request,
        name="radio.html",
        context={"captures": captures, "events": events},
    )


@v1.post("/radio/events/import")
@limiter.limit("5/minute")
def import_radio_log(
    request: Request,
    session: DbSession,
    log_text: Annotated[str, Form(max_length=200000)],
    source: Annotated[str, Form(max_length=64)] = "Router log",
    _user: AuthUser = None,
) -> dict[str, int]:
    """Import only explicit radar-detection messages from a pasted router log."""
    if len(log_text.splitlines()) > 5000:
        raise HTTPException(status_code=422, detail="Use at most 5,000 log lines per import")
    imported = import_radar_events(session, log_text, source.strip() or "Router log")
    return {"imported": imported}


# Register all v1 routes with the app
app.include_router(v1)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _serialize_device(device: Device) -> dict[str, Any]:
    """Serialize a Device to a dict."""
    return {
        "id": device.id,
        "mac_address": device.mac_address,
        "mac_address_type": "locally_administered"
        if is_randomized_mac(device.mac_address)
        else "globally_administered",
        "wifi_metadata": load_metadata(device.wifi_metadata),
        "device_type": device.device_type,
        "vendor": device.vendor,
        "device_name": device.device_name,
        "ssid": device.ssid,
        "hostname": device.hostname,
        "ip_address": device.ip_address,
        "ping_rtt_ms": device.ping_rtt_ms,
        "ping_rtt_upper_bound": device.ping_rtt_upper_bound,
        "ping_checked_at": device.ping_checked_at.isoformat() if device.ping_checked_at else None,
        "ping_attempts": device.ping_attempts,
        "ping_replies": device.ping_replies,
        "ping_loss_percent": device.ping_loss_percent,
        "ping_statistics_started_at": (
            device.ping_statistics_started_at.isoformat() if device.ping_statistics_started_at else None
        ),
        "open_ports": [{"port": p.port, "service": p.service} for p in decode_open_ports(device.open_ports)],
        "ports_scanned": device.open_ports is not None,
        "port_scan_pending": device.port_scan_requested_at is not None,
        "category": device.category,
        "is_whitelisted": device.is_whitelisted,
        "reconnect_count": device.reconnect_count,
        "label": device.label,
        "notes": device.notes,
        "photo_path": device.photo_path,
        "created_at": device.created_at.isoformat() if device.created_at else None,
        "updated_at": device.updated_at.isoformat() if device.updated_at else None,
    }


def _serialize_window(window: VisibilityWindow) -> dict[str, Any]:
    """Serialize a VisibilityWindow to a dict."""
    return {
        "id": window.id,
        "mac_address": window.mac_address,
        "first_seen": window.first_seen.isoformat() if window.first_seen else None,
        "last_seen": window.last_seen.isoformat() if window.last_seen else None,
        "signal_strength_dbm": window.signal_strength_dbm,
        "min_signal_dbm": window.min_signal_dbm,
        "max_signal_dbm": window.max_signal_dbm,
        "scan_count": window.scan_count,
        "ping_attempts": window.ping_attempts,
        "ping_replies": window.ping_replies,
        "ping_loss_percent": window.ping_loss_percent,
        "ping_statistics_started_at": (
            window.ping_statistics_started_at.isoformat() if window.ping_statistics_started_at else None
        ),
    }


def _build_timeline_api_entries(windows: list[VisibilityWindow], gap_threshold_seconds: int) -> list[dict[str, Any]]:
    """Build window and gap entries for the timeline API response.

    Args:
        windows: Ordered list of visibility windows.
        gap_threshold_seconds: Minimum gap duration to report as a gap entry.

    Returns:
        List of dicts with ``type`` of ``"window"`` or ``"gap"``.
    """
    entries: list[dict[str, Any]] = []
    for i, w in enumerate(windows):
        entries.append({"type": "window", **_serialize_window(w)})
        if i + 1 < len(windows):
            next_w = windows[i + 1]
            gap_seconds = (next_w.first_seen - w.last_seen).total_seconds()
            if gap_seconds >= gap_threshold_seconds:
                entries.append(
                    {
                        "type": "gap",
                        "gap_start": w.last_seen.isoformat() if w.last_seen else None,
                        "gap_end": next_w.first_seen.isoformat() if next_w.first_seen else None,
                        "gap_seconds": int(gap_seconds),
                    }
                )
    return entries
