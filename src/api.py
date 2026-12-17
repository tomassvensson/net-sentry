"""FastAPI application for Net Sentry device dashboard and REST API.

Provides:
- Dependency-free live web dashboard at /
- REST API at /api/v1/ for device history and management
- Prometheus metrics at /metrics (protected when authentication is enabled)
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
import re
import secrets
import stat
import uuid
from collections.abc import AsyncGenerator, Generator
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    FastAPI,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    UploadFile,
)
from fastapi import Path as PathParam
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.docs import get_redoc_html, get_swagger_ui_html
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from markupsafe import Markup
from prometheus_client import generate_latest
from pydantic import BaseModel, Field, StrictBool
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session, aliased
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import Request as StarletteRequest
from starlette.responses import Response as StarletteResponse
from starlette.types import ASGIApp

from src.auth import (
    ACCESS_COOKIE_NAME,
    authenticate_user,
    configure_auth,
    get_jwt_expire_minutes,
    is_auth_enabled,
    is_cookie_secure,
    issue_access_token,
    require_auth,
    require_ui_auth,
)
from src.categorizer import CATEGORY_LABELS, get_category_icon, get_category_label
from src.database import get_session, init_database, purge_old_windows
from src.device_addresses import addresses_by_mac, shown_addresses
from src.device_filter import DeviceFilter, hidden_condition
from src.device_filter import options as filter_options
from src.device_filter import requested as filter_requested
from src.device_status import TRUST_STATUSES, TrustStatusKey, get_trust_status
from src.events.catalogue import (
    ARP_SPOOFING,
    BY_KEY,
    DNS_CHANGED,
    EVIL_TWIN,
    GROUPS,
    KIND_PREFIX,
    SECOND_DHCP,
    SPECS,
    is_hidden_ssid,
)
from src.events.engine import ROUTER_PARTS
from src.events.store import forget, general_setting, resolve, save_event, save_general
from src.events.wifi import LEVEL_NAMES, security_level
from src.export_utils import sanitize_csv_value
from src.history import queries as history
from src.identity import describe as identity_rows
from src.models import (
    Device,
    EventState,
    NearbyDevice,
    NearbyScan,
    NearbyWatch,
    Notification,
    PresenceWatch,
    RadioCapture,
    RadioEvent,
    SavedFilter,
    VisibilityWindow,
)
from src.nearby_notifications import ANY_DEVICE, create_nearby_test, display_name, is_muted
from src.notification_channels import (
    CHANNEL_LABELS,
    CHANNELS,
    NTFY,
    NTFY_TOPIC_PATTERN,
    TOAST,
    channel_status,
    decode_channels,
    deliver,
    deliver_pending,
    effective_topic,
    encode_channels,
    format_results,
    outgoing,
    valid_timezone,
)
from src.notifications import (
    EVALUATE_INTERVAL_SECONDS,
    NotificationBatch,
    clock_marker,
    create_test_notification,
    evaluate_notifications,
    initialise_watch,
    serialize_notification,
)
from src.number_format import compact_loss, compact_number
from src.oui_lookup import is_randomized_mac
from src.port_scanner import decode_open_ports
from src.presence_calendar import as_naive_utc, device_presence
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
templates.env.filters["trust_status"] = get_trust_status
templates.env.filters["identity_rows"] = identity_rows
templates.env.filters["compact_number"] = compact_number
templates.env.globals["compact_loss"] = compact_loss


def _static_text(relative_path: str) -> Markup:
    """Inline a small trusted file from src/static (avoids render-blocking requests)."""
    path = (Path(__file__).parent / "static" / relative_path).resolve()
    if not path.is_relative_to((Path(__file__).parent / "static").resolve()):
        raise ValueError("static_text only reads files inside src/static")
    return Markup(path.read_text(encoding="utf-8"))  # noqa: S704 - project file, not user input


templates.env.globals["static_text"] = _static_text


def _utc_value(value: datetime) -> datetime:
    """Database timestamps are naive UTC."""
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _local_time(value: datetime | None, style: str = "datetime") -> Markup:
    """A <time> element the browser rewrites in its own time zone (see static/js/local-time.js).

    The server-rendered text is UTC and only shows if JavaScript does not run.
    """
    if value is None:
        return Markup("—")
    utc = _utc_value(value).replace(microsecond=0)
    fallback = utc.strftime("%Y-%m-%d %H:%M:%S UTC" if style == "datetime" else "%Y-%m-%d %H:%M UTC")
    return Markup('<time class="local-time" datetime="{}" data-style="{}">{}</time>').format(
        utc.isoformat(), style, fallback
    )


def _time_marker(value: datetime | None) -> str:
    """``{t:ISO}`` marker for attribute text; elements with ``data-local-title`` get it localised."""
    return "{t:" + _utc_value(value).replace(microsecond=0).isoformat() + "}" if value else "unknown time"


templates.env.filters["local_time"] = _local_time
templates.env.filters["time_marker"] = _time_marker
templates.env.filters["epoch"] = lambda value: _utc_value(value).timestamp()
templates.env.filters["iso_utc"] = lambda value: _utc_value(value).isoformat()
templates.env.filters["port_label"] = lambda port: port.label


def _span(value: timedelta | None) -> str:
    """A length of time in words: "45 s", "12 min", "3 h 5 min", "2 d 4 h"."""
    if value is None:
        return "–"
    seconds = int(value.total_seconds())
    if seconds < 60:
        return f"{max(0, seconds)} s"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes} min"
    hours = minutes // 60
    if hours < 48:
        return f"{hours} h" + (f" {minutes % 60} min" if minutes % 60 else "")
    return f"{hours // 24} d" + (f" {hours % 24} h" if hours % 24 else "")


templates.env.filters["span"] = _span
templates.env.globals["TRUST_STATUSES"] = TRUST_STATUSES

# Module-level engine reference (set during lifespan)
_engine = None
_runtime_config: Any = None
_app_configured = False
_cors_origins = ["http://localhost", "http://127.0.0.1"]
_allowed_hosts = ["localhost", "127.0.0.1", "testserver"]
_PHOTOS_DIR = Path("data/photos")
# Background presence-notification checks; tests sharing one in-memory connection switch them off.
NOTIFICATIONS_ENABLED = True

# Shared string constants
_DEVICE_NOT_FOUND = "Device not found"
_NEARBY_NOT_FOUND = "Nearby device not found"
_ALERT_NOT_FOUND = "Unknown alert"
_MAX_LISTED_ACCESS_POINTS = 1000
_DASHBOARD_PAGE_SIZE = 50
_NOT_MERGED = Device.merged_into.is_(None)
DashboardSort = Literal[
    "recent",
    "mac",
    "ip",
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
    "status",
]
_MAX_PRESENCE_RANGE = timedelta(days=371)

# Rate limiter (key by client IP)
limiter = Limiter(key_func=get_remote_address)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Add HTTP security headers to every response."""

    def __init__(self, app: ASGIApp) -> None:
        """Initialise middleware."""
        super().__init__(app)

    async def dispatch(self, request: StarletteRequest, call_next: Any) -> StarletteResponse:
        """Add security headers to the response."""
        nonce = secrets.token_urlsafe(18)
        request.state.csp_nonce = nonce
        response: StarletteResponse = await call_next(request)
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        if request.url.path.startswith(("/docs", "/redoc")):
            script_policy = "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net"
            style_policy = "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net"
        else:
            script_policy = f"script-src 'self' 'nonce-{nonce}'"
            style_policy = "style-src 'self' 'unsafe-inline'"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            f"{script_policy}; "
            f"{style_policy}; "
            "img-src 'self' data: https://fastapi.tiangolo.com; "
            "font-src 'self' data:; "
            "connect-src 'self'; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'none'; "
            "form-action 'self'"
        )
        if request.url.path.startswith("/media/photos/"):
            response.headers.setdefault("Cache-Control", "private, max-age=3600")
        elif request.url.path.startswith("/static/"):
            # Revalidate (cheap 304 via ETag) so browsers never keep stale scripts or styles after an upgrade.
            response.headers.setdefault("Cache-Control", "no-cache")
        else:
            response.headers.setdefault("Cache-Control", "no-store")
        if request.url.scheme == "https":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response


class RequestIdMiddleware(BaseHTTPMiddleware):
    """Inject a correlation ID into every request/response as X-Request-ID."""

    async def dispatch(self, request: StarletteRequest, call_next: Any) -> StarletteResponse:
        """Read or generate a request ID and add it to the response."""
        supplied_id = request.headers.get("X-Request-ID", "")
        request_id = supplied_id if re.fullmatch(r"[A-Za-z0-9._-]{1,128}", supplied_id) else str(uuid.uuid4())
        request.state.request_id = request_id
        response: StarletteResponse = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        return response


_CSRF_COOKIE_NAME = "csrftoken"
_CSRF_HEADER_NAME = "X-CSRFToken"
_CSRF_PROTECTED_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_CSRF_EXEMPT_PATHS = {"/api/v1/auth/token"}


class CSRFMiddleware(BaseHTTPMiddleware):
    """Double-submit cookie CSRF protection for mutating API endpoints."""

    async def dispatch(self, request: StarletteRequest, call_next: Any) -> StarletteResponse:
        """Validate CSRF token on mutating requests, set cookie on all responses."""
        if request.method == "POST" and request.url.path == "/login":
            origin = request.headers.get("Origin")
            expected_origin = f"{request.url.scheme}://{request.headers.get('host', '')}"
            if origin and not _constant_time_compare(origin.rstrip("/"), expected_origin.rstrip("/")):
                return StarletteResponse(
                    content='{"detail":"Cross-origin login rejected"}',
                    status_code=403,
                    media_type="application/json",
                )

        bearer_auth = request.headers.get("Authorization", "").lower().startswith("bearer ")
        protected_path = request.url.path.startswith("/api/v1/") or request.url.path == "/logout"
        requires_csrf = (
            request.method in _CSRF_PROTECTED_METHODS
            and protected_path
            and request.url.path not in _CSRF_EXEMPT_PATHS
            and not bearer_auth
        )
        if requires_csrf:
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
            response.set_cookie(
                _CSRF_COOKIE_NAME,
                token,
                httponly=False,
                secure=is_cookie_secure(),
                samesite="strict",
                path="/",
            )
        return response


class ConfigurableCORSMiddleware:
    """CORS wrapper whose policy can be updated before or during lifespan startup."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app
        self._signature: tuple[str, ...] = ()
        self._middleware: ASGIApp | None = None

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        signature = tuple(_cors_origins)
        if self._middleware is None or signature != self._signature:
            self._signature = signature
            self._middleware = CORSMiddleware(
                self.app,
                allow_origins=list(signature),
                allow_credentials=True,
                allow_methods=["GET", "POST", "PATCH", "DELETE"],
                allow_headers=["Authorization", "Content-Type", _CSRF_HEADER_NAME],
            )
        middleware = self._middleware
        await middleware(scope, receive, send)


class ConfigurableTrustedHostMiddleware:
    """Trusted-host wrapper whose allowlist follows runtime configuration."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app
        self._signature: tuple[str, ...] = ()
        self._middleware: ASGIApp | None = None

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        signature = tuple(_allowed_hosts)
        if self._middleware is None or signature != self._signature:
            self._signature = signature
            self._middleware = TrustedHostMiddleware(
                self.app,
                allowed_hosts=list(signature),
                www_redirect=False,
            )
        middleware = self._middleware
        await middleware(scope, receive, send)


def _constant_time_compare(a: str, b: str) -> bool:
    """Compare two strings in constant time to prevent timing attacks."""
    import hmac

    return hmac.compare_digest(a.encode(), b.encode())


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None]:
    """Application lifespan: initialize DB, start background jobs on startup."""
    import asyncio

    global _engine  # noqa: PLW0603
    owned_engine = None
    if not _app_configured:
        from src.config import load_config

        configure_app(load_config())

    if _engine is None:
        database_url = _runtime_config.database.url if _runtime_config is not None else None
        owned_engine = init_database(database_url)
        _engine = owned_engine
    logger.info("API server started, database initialized")

    # Start background data-retention/vacuum job and the notification evaluator
    task = asyncio.create_task(_retention_task())
    notifier = asyncio.create_task(_notification_task() if NOTIFICATIONS_ENABLED else asyncio.sleep(0))

    try:
        yield
    finally:
        for background in (task, notifier):
            background.cancel()
            with suppress(asyncio.CancelledError):
                await background
        if owned_engine is not None:
            owned_engine.dispose()
            if _engine is owned_engine:
                _engine = None
        logger.info("API server shutting down")


def _evaluate_notifications_once() -> None:
    if _engine is None:
        return
    with get_session(_engine) as session:
        evaluate_notifications(session)
    deliver_pending(_engine, _notification_config())


def _notification_config() -> Any:
    from src.config import AppConfig

    return _runtime_config if _runtime_config is not None else AppConfig()


async def _notification_task() -> None:
    """Background task: check watched devices and collector health every 30 seconds."""
    import asyncio

    while True:
        try:
            await asyncio.to_thread(_evaluate_notifications_once)
        except Exception:
            logger.warning("Notification check failed.", exc_info=True)
        await asyncio.sleep(EVALUATE_INTERVAL_SECONDS)


async def _retention_task() -> None:
    """Background task: purge old visibility windows once per day."""
    import asyncio

    _interval_seconds = 86_400  # run once per day
    while True:
        await asyncio.sleep(_interval_seconds)
        if _engine is None:
            continue
        try:
            cfg = _runtime_config
            if cfg is None:
                continue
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
    global _allowed_hosts, _app_configured, _cors_origins, _runtime_config, _PHOTOS_DIR  # noqa: PLW0603

    from src.config import validate_config

    validate_config(config)
    configure_auth(
        enabled=config.api.auth_enabled,
        secret=config.api.jwt_secret,
        algorithm=config.api.jwt_algorithm,
        expire_minutes=config.api.jwt_expire_minutes,
        users=config.api.api_users,
        cookie_secure=config.api.cookie_secure,
    )
    _cors_origins = list(config.api.cors_origins or ["http://localhost", "http://127.0.0.1"])
    _allowed_hosts = list(config.api.allowed_hosts)
    _PHOTOS_DIR = Path(config.api.photo_directory).expanduser().resolve()
    _runtime_config = config
    _app_configured = True
    instrument_fastapi(app, enabled=config.tracing.enabled)
    logger.info("CORS origins: %s", _cors_origins)


app = FastAPI(
    title="Net Sentry Device Tracker",
    description="Track WiFi and Bluetooth device visibility over time",
    version="0.1.0",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

# Register rate-limit exceeded handler
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)  # type: ignore[arg-type]

# Reject untrusted Host headers before requests reach application routes.
app.add_middleware(ConfigurableTrustedHostMiddleware)
# Add security headers middleware
app.add_middleware(SecurityHeadersMiddleware)
# Add correlation ID middleware
app.add_middleware(RequestIdMiddleware)
# Add CSRF protection middleware
app.add_middleware(CSRFMiddleware)
# Add runtime-configurable CORS as the outermost application middleware
app.add_middleware(ConfigurableCORSMiddleware)

# Serve static files if directory exists
_STATIC_DIR = Path(__file__).parent / "static"
if _STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")


def get_db() -> Generator[Session]:
    """Dependency: provide a database session."""
    if _engine is None:
        raise RuntimeError("Database not initialized")
    with get_session(_engine) as session:
        yield session


# Reusable dependency type aliases (Annotated pattern — FastAPI best practice)
DbSession = Annotated[Session, Depends(get_db)]
AuthUser = Annotated[str | None, Depends(require_auth)]
NearbyIdentity = Annotated[str, PathParam(pattern=r"^[0-9a-f]{64}$")]
UiAuthUser = Annotated[str | None, Depends(require_ui_auth)]


# ---------------------------------------------------------------------------
# Auth-aware API documentation
# ---------------------------------------------------------------------------
@app.get("/openapi.json", include_in_schema=False)
def openapi_schema(_user: str | None = Depends(require_auth)) -> JSONResponse:
    """Serve the API schema only to authorized users when auth is enabled."""
    return JSONResponse(app.openapi())


@app.get("/docs", include_in_schema=False)
def swagger_docs(_user: str | None = Depends(require_auth)) -> HTMLResponse:
    """Serve Swagger UI behind the same authentication policy as the API."""
    return get_swagger_ui_html(openapi_url="/openapi.json", title=f"{app.title} - Swagger UI")


@app.get("/redoc", include_in_schema=False)
def redoc_docs(_user: str | None = Depends(require_auth)) -> HTMLResponse:
    """Serve ReDoc behind the same authentication policy as the API."""
    return get_redoc_html(openapi_url="/openapi.json", title=f"{app.title} - ReDoc")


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
    mac_address: Annotated[list[str] | None, Query(description="Devices to scan; all devices when left out.")] = None,
    full: Annotated[bool, Query(description="Scan all 65,535 TCP ports of the given devices.")] = False,
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Queue a scan of the given known devices, or of all devices with usable IPs.

    With ``full=true`` (given devices only), every TCP port is probed instead of the configured shortlist, one device
    after the other; progress over all of them is reported in ``ports_done``/``ports_total``.
    """
    if full and not mac_address:
        raise HTTPException(status_code=422, detail="A full port scan needs the devices to scan (mac_address)")
    query = session.query(Device)
    query = query.filter(Device.mac_address.in_(mac_address)) if mac_address else query.filter(_NOT_MERGED)
    devices = query.all()
    if mac_address and not devices:
        raise HTTPException(status_code=404, detail=_DEVICE_NOT_FOUND)
    return _queue_port_scan(session, devices, full, background_tasks)


def _queue_port_scan(
    session: Session, devices: list[Device], full: bool, background_tasks: BackgroundTasks
) -> dict[str, Any]:
    """Reserve the one port-scan job for the devices with a usable IP address and start it after the response."""
    from src.config import load_config

    scannable = [d for d in devices if d.ip_address and can_scan(d.ip_address)]
    targets = [(d.mac_address, d.ip_address) for d in scannable if d.ip_address]
    if not targets:
        raise HTTPException(status_code=422, detail="No devices with a usable IP address to scan")
    config = load_config()
    settings = config.port_scan
    if _engine is None:
        raise HTTPException(status_code=503, detail="Database not initialized")
    try:
        status = _web_port_scan.reserve(len(targets), full=full)
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if full:
        background_tasks.add_task(_web_port_scan.run_full, _engine, targets, settings, config.scan.gap_seconds)
        return status
    requested_at = datetime.now(UTC)
    for device in scannable:
        device.port_scan_requested_at = requested_at
        device.keep_activity_time()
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
_HistoryHours = Annotated[int, Query(ge=1, le=2160, description="How many hours back.")]
_HistoryRouter = Annotated[str, Query(min_length=1, max_length=128)]


@v1.get("/history/line")
def line_history_api(
    session: DbSession, router: _HistoryRouter, hours: _HistoryHours = 24, _user: AuthUser = None
) -> dict[str, Any]:
    """Line quality, throughput and outages from the router's history."""
    return history.line_history(session, router, hours, datetime.now(UTC))


@v1.get("/history/traffic")
def traffic_history_api(
    session: DbSession, router: _HistoryRouter, hours: _HistoryHours = 24, _user: AuthUser = None
) -> dict[str, Any]:
    """Internet traffic per device and in total."""
    return history.traffic_history(session, router, hours, datetime.now(UTC))


@v1.get("/history/priority")
def priority_history_api(
    session: DbSession, router: _HistoryRouter, hours: _HistoryHours = 24, _user: AuthUser = None
) -> dict[str, Any]:
    """Upload per priority class, and the periods in which devices were prioritized."""
    return history.priority_history(session, router, hours, datetime.now(UTC))


StatisticsPart = Literal["presence", "signal", "connections", "roaming", "traffic", "scanner"]


@v1.get("/statistics/{part}")
def statistics_api(
    session: DbSession,
    part: StatisticsPart,
    hours: _HistoryHours = 24,
    tz: Annotated[str | None, Query(max_length=64, description="The browser's IANA time zone.")] = None,
    mac_address: Annotated[str | None, Query(max_length=17)] = None,
    _user: AuthUser = None,
) -> dict[str, Any]:
    """One section of the statistics page: presence, signal (vs ping), connections, roaming, traffic or scanner."""
    from src.history import insights

    now = datetime.now(UTC)
    if part == "presence":
        return insights.presence(session, hours, now, insights.zone(tz))
    if part == "signal":
        return insights.signal_vs_ping(session, hours, now, mac_address)
    if part == "connections":
        return insights.connections(session, hours, now)
    if part == "roaming":
        return insights.roaming(session, hours, now)
    if part == "traffic":
        return insights.traffic(session, hours, now, insights.zone(tz))
    return insights.scanner(session, hours, now)


@v1.get("/history/devices/{mac_address}")
def device_history_api(
    session: DbSession, mac_address: str, hours: _HistoryHours = 24, _user: AuthUser = None
) -> dict[str, Any]:
    """One device's Wi-Fi signal, link rate and traffic."""
    return history.device_history(session, mac_address, hours, datetime.now(UTC))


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
                count = session.query(func.count(Device.id)).filter(_NOT_MERGED).scalar()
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
def prometheus_metrics(_user: str | None = Depends(require_auth)) -> str:
    """Expose Prometheus metrics.

    Returns:
        Prometheus text-format metrics.
    """
    return generate_latest().decode("utf-8")


# ---------------------------------------------------------------------------
# Browser authentication
# ---------------------------------------------------------------------------
def _safe_local_redirect(value: str | None) -> str:
    """Return a fixed browser route after login."""
    if value == "/radio":
        return "/radio"
    if value == "/nearby":
        return "/nearby"
    if value == "/alerts":
        return "/alerts"
    if value == "/internet":
        return "/internet"
    return "/"


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, next_url: str = Query("/", alias="next")) -> StarletteResponse:
    """Render the browser login page."""
    if not is_auth_enabled():
        return RedirectResponse(url="/", status_code=303)
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"next_url": _safe_local_redirect(next_url), "error": None},
    )


@app.post("/login", response_class=HTMLResponse)
@limiter.limit("5/minute")
def browser_login(
    request: Request,
    username: str = Form(..., max_length=128),
    password: str = Form(..., max_length=1024),
    next_url: str = Form("/", alias="next"),
) -> StarletteResponse:
    """Authenticate a browser user and issue an HttpOnly session cookie."""
    if not is_auth_enabled():
        return RedirectResponse(url="/", status_code=303)
    if not authenticate_user(username, password):
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={"next_url": _safe_local_redirect(next_url), "error": "Incorrect username or password"},
            status_code=401,
        )

    token = issue_access_token(username)
    response = RedirectResponse(url=_safe_local_redirect(next_url), status_code=303)
    response.set_cookie(
        ACCESS_COOKIE_NAME,
        token,
        max_age=get_jwt_expire_minutes() * 60,
        httponly=True,
        secure=is_cookie_secure(),
        samesite="strict",
        path="/",
    )
    return response


@app.post("/logout")
def browser_logout(
    request: Request,
    _user: str | None = Depends(require_ui_auth),
) -> RedirectResponse:
    """Clear the browser session cookie."""
    response = RedirectResponse(url="/login", status_code=303)
    response.delete_cookie(ACCESS_COOKIE_NAME, path="/", secure=is_cookie_secure(), samesite="strict")
    return response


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
    query = session.query(Device).filter(_NOT_MERGED)
    if device_type:
        query = query.filter(Device.device_type == device_type)

    total = query.count()
    devices = query.order_by(Device.updated_at.desc()).offset((page - 1) * page_size).limit(page_size).all()

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": (total + page_size - 1) // page_size if page_size else 0,
        "devices": _serialize_devices(session, devices),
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
        raise HTTPException(status_code=404, detail=_DEVICE_NOT_FOUND)

    latest_window = (
        session.query(VisibilityWindow)
        .filter_by(mac_address=mac_address)
        .order_by(VisibilityWindow.last_seen.desc())
        .first()
    )

    result = _serialize_devices(session, [device])[0]
    result["latest_window"] = _serialize_window(latest_window) if latest_window else None
    return result


@v1.post("/devices/{mac_address}/ble-inspection")
@limiter.limit("4/minute")
async def inspect_ble_device(
    request: Request,
    mac_address: str,
    session: DbSession,
    confirmed: Annotated[bool, Form()],
    _user: AuthUser = None,
) -> JSONResponse:
    """Inspect one known BLE device on demand. No readings are saved."""
    from src.ble_inspection import InspectionBusyError, InspectionError, inspect_device

    if request.scope.get("synthetic_demo") or (_runtime_config and not _runtime_config.scan.ble_enabled):
        raise HTTPException(403, "BLE inspection is disabled.")
    if not confirmed:
        raise HTTPException(422, "Confirm that you own this device or have permission to inspect it.")
    device = session.query(Device).filter(_NOT_MERGED, Device.mac_address == mac_address).first()
    if device is None:
        raise HTTPException(404, _DEVICE_NOT_FOUND)
    if device.device_type != "bluetooth" or not device.ble_metadata:
        raise HTTPException(422, "A BLE advertisement for this address is required.")
    try:
        services = await inspect_device(mac_address)
    except InspectionBusyError as exc:
        raise HTTPException(409, str(exc)) from exc
    except InspectionError as exc:
        raise HTTPException(503, str(exc)) from exc
    return JSONResponse({"services": services}, headers={"Cache-Control": "no-store"})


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
    label: Annotated[str | None, Form(max_length=255)] = None,
    notes: Annotated[str | None, Form(max_length=4096)] = None,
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
        device.label = label or None
    if notes is not None:
        device.notes = notes or None
    device.keep_activity_time()
    session.commit()
    return {"mac_address": mac_address, "label": device.label, "notes": device.notes}


@v1.patch("/devices/{mac_address}/status", responses={404: {"description": "Device not found"}})
@limiter.limit("60/minute")
def update_device_status(
    request: Request,
    mac_address: str,
    status: Annotated[TrustStatusKey, Form(description="Operator assessment of the device.")],
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Set the operator's trust status for a device (shown as an icon in the device table)."""
    device = session.query(Device).filter_by(mac_address=mac_address).first()
    if device is None:
        raise HTTPException(status_code=404, detail=_DEVICE_NOT_FOUND)
    device.trust_status = status
    device.keep_activity_time()
    session.commit()
    info = get_trust_status(status)
    return {
        "mac_address": mac_address,
        "trust_status": info.key,
        "label": info.label,
        "icon": info.icon,
        "description": info.description,
        "tone": info.tone,
    }


def _serialize_watch(watch: PresenceWatch | None) -> dict[str, Any] | None:
    if watch is None:
        return None
    return {
        "mac_address": watch.mac_address,
        "notify_leave": watch.notify_leave,
        "leave_after_minutes": watch.leave_after_minutes,
        "notify_arrive": watch.notify_arrive,
        "arrive_after_minutes": watch.arrive_after_minutes,
        "cooldown_minutes": watch.cooldown_minutes,
        "channels": decode_channels(watch.channels)[0],
        "ntfy_topic": decode_channels(watch.channels)[1],  # None = default from config.yaml
        "timezone": watch.timezone,
    }


def _channel_spec(channels: list[str], ntfy_topic: str | None) -> str:
    """Validate a channel selection from a form and encode it; 422 on problems."""
    chosen = [channel for channel in CHANNELS if channel in channels]
    unknown = set(channels) - set(CHANNELS)
    if unknown:
        raise HTTPException(status_code=422, detail=f"Unknown channel(s): {', '.join(sorted(unknown))}")
    if not chosen:
        raise HTTPException(status_code=422, detail="Choose at least one way to notify")
    status = channel_status(_notification_config())
    for channel in chosen:
        if not status[channel].available:
            raise HTTPException(
                status_code=422, detail=f"{CHANNEL_LABELS[channel]} is not set up: {status[channel].reason}"
            )
    topic = (ntfy_topic or "").strip()
    if NTFY in chosen and topic and not NTFY_TOPIC_PATTERN.fullmatch(topic):
        raise HTTPException(
            status_code=422, detail="ntfy topic: 1-64 letters, digits, '-' or '_' (as subscribed in the ntfy app)"
        )
    if NTFY in chosen and not effective_topic(topic, _notification_config()):
        raise HTTPException(
            status_code=422, detail="Enter an ntfy topic (or set notifications.ntfy_default_topic in config.yaml)"
        )
    # An empty topic means "use the default from config.yaml", so changing the default applies everywhere.
    return encode_channels(chosen, (topic or None) if NTFY in chosen else None)


@v1.get("/devices/{mac_address}/watch", responses={404: {"description": "Device not found"}})
def get_device_watch(
    mac_address: str,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Return the presence notification settings of a device (``watch`` is null when not watched)."""
    if session.query(Device.id).filter_by(mac_address=mac_address).first() is None:
        raise HTTPException(status_code=404, detail=_DEVICE_NOT_FOUND)
    return {"watch": _serialize_watch(session.query(PresenceWatch).filter_by(mac_address=mac_address).first())}


@v1.put("/devices/{mac_address}/watch", responses={404: {"description": "Device not found"}})
@limiter.limit("60/minute")
def put_device_watch(
    request: Request,
    mac_address: str,
    notify_leave: Annotated[bool, Form()] = False,
    leave_after_minutes: Annotated[int, Form(ge=1, le=10080)] = 15,
    notify_arrive: Annotated[bool, Form()] = False,
    arrive_after_minutes: Annotated[int, Form(ge=1, le=43200)] = 60,
    cooldown_minutes: Annotated[int, Form(ge=0, le=1440)] = 30,
    channels: Annotated[list[str] | None, Form(description="toast, ntfy, webhook and/or mqtt")] = None,
    ntfy_topic: Annotated[str | None, Form(max_length=64)] = None,
    timezone: Annotated[str | None, Form(max_length=64, description="Browser time zone, e.g. Europe/Berlin")] = None,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Create or update presence notifications for a device.

    A new watch starts from the device's current state, so saving never
    triggers a notification by itself.
    """
    if not notify_leave and not notify_arrive:
        raise HTTPException(status_code=422, detail="Choose at least one notification, or remove the watch")
    spec = _channel_spec(channels or [TOAST], ntfy_topic)
    if session.query(Device.id).filter_by(mac_address=mac_address).first() is None:
        raise HTTPException(status_code=404, detail=_DEVICE_NOT_FOUND)
    watch = session.query(PresenceWatch).filter_by(mac_address=mac_address).first()
    created = watch is None
    if watch is None:
        watch = PresenceWatch(mac_address=mac_address, suppressed_count=0)
        session.add(watch)
    watch.notify_leave = notify_leave
    watch.leave_after_minutes = leave_after_minutes
    watch.notify_arrive = notify_arrive
    watch.arrive_after_minutes = arrive_after_minutes
    watch.cooldown_minutes = cooldown_minutes
    watch.channels = spec
    watch.timezone = valid_timezone(timezone) or watch.timezone
    if created:
        initialise_watch(session, watch)
    session.commit()
    return {"watch": _serialize_watch(watch)}


@v1.delete("/devices/{mac_address}/watch")
@limiter.limit("60/minute")
def delete_device_watch(
    request: Request,
    mac_address: str,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Stop presence notifications for a device."""
    session.query(PresenceWatch).filter_by(mac_address=mac_address).delete()
    session.commit()
    return {"watch": None}


@v1.post("/devices/{mac_address}/watch/test", responses={404: {"description": "Device not found"}})
@limiter.limit("20/minute")
def send_test_notification(
    request: Request,
    mac_address: str,
    channels: Annotated[list[str] | None, Form(description="Channels to test; default: the saved ones")] = None,
    ntfy_topic: Annotated[str | None, Form(max_length=64)] = None,
    timezone: Annotated[str | None, Form(max_length=64)] = None,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Send a test notification now to the given (or saved) channels and report each channel's result.

    The selection can be tested before it is saved.
    """
    if session.query(Device.id).filter_by(mac_address=mac_address).first() is None:
        raise HTTPException(status_code=404, detail=_DEVICE_NOT_FOUND)
    watch = session.query(PresenceWatch).filter_by(mac_address=mac_address).first()
    saved = watch.channels if watch else TOAST
    spec = _channel_spec(channels, ntfy_topic) if channels else saved
    zone = valid_timezone(timezone) or (watch.timezone if watch else None)
    notification = create_test_notification(session, mac_address, spec, zone)
    session.commit()
    results = deliver(outgoing(notification), _notification_config())
    notification.delivery = format_results(results)
    session.commit()
    return {**serialize_notification(notification), "results": results}


def _serialize_nearby_watch(watch: NearbyWatch | None) -> dict[str, Any] | None:
    if watch is None:
        return None
    channels, topic = decode_channels(watch.channels)
    return {
        "notify_new": watch.notify_new,
        "notify_return": watch.notify_return,
        "away_minutes": watch.away_minutes,
        "cooldown_minutes": watch.cooldown_minutes,
        "channels": channels,
        "ntfy_topic": topic,  # None = default from config.yaml
        "timezone": watch.timezone,
    }


@v1.get("/nearby/notifications")
def get_nearby_notifications(
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Return the notification settings for nearby devices (``watch`` is null when switched off)."""
    return {"watch": _serialize_nearby_watch(session.get(NearbyWatch, ANY_DEVICE))}


@v1.put("/nearby/notifications")
@limiter.limit("60/minute")
def put_nearby_notifications(
    request: Request,
    notify_new: Annotated[bool, Form()] = False,
    notify_return: Annotated[bool, Form()] = False,
    away_minutes: Annotated[int, Form(ge=0, le=1440)] = 5,
    cooldown_minutes: Annotated[int, Form(ge=0, le=1440)] = 0,
    channels: Annotated[list[str] | None, Form(description="toast, ntfy, webhook and/or mqtt")] = None,
    ntfy_topic: Annotated[str | None, Form(max_length=64)] = None,
    timezone: Annotated[str | None, Form(max_length=64, description="Browser time zone, e.g. Europe/Berlin")] = None,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Switch on or change notifications for any nearby device becoming visible."""
    if not notify_new and not notify_return:
        raise HTTPException(status_code=422, detail="Choose at least one notification, or turn notifications off")
    spec = _channel_spec(channels or [TOAST], ntfy_topic)
    watch = session.get(NearbyWatch, ANY_DEVICE)
    if watch is None:
        watch = NearbyWatch(identity=ANY_DEVICE, suppressed_count=0)
        session.add(watch)
    watch.notify_new = notify_new
    watch.notify_return = notify_return
    watch.away_minutes = away_minutes
    watch.cooldown_minutes = cooldown_minutes
    watch.channels = spec
    watch.timezone = valid_timezone(timezone) or watch.timezone
    session.commit()
    return {"watch": _serialize_nearby_watch(watch)}


@v1.delete("/nearby/notifications")
@limiter.limit("60/minute")
def delete_nearby_notifications(
    request: Request,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Switch off notifications for nearby devices."""
    session.query(NearbyWatch).filter_by(identity=ANY_DEVICE).delete()
    session.commit()
    return {"watch": None}


@v1.post("/nearby/notifications/test")
@limiter.limit("20/minute")
def send_nearby_test_notification(
    request: Request,
    channels: Annotated[list[str] | None, Form(description="Channels to test; default: the saved ones")] = None,
    ntfy_topic: Annotated[str | None, Form(max_length=64)] = None,
    timezone: Annotated[str | None, Form(max_length=64)] = None,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Send a nearby test notification to the given (or saved) channels and report each result."""
    return _send_nearby_test(session, session.get(NearbyWatch, ANY_DEVICE), channels, ntfy_topic, timezone)


def _send_nearby_test(
    session: Session,
    watch: NearbyWatch | None,
    channels: list[str] | None,
    ntfy_topic: str | None,
    timezone: str | None,
    device: NearbyDevice | None = None,
) -> dict[str, Any]:
    saved = watch.channels if watch else TOAST
    spec = _channel_spec(channels, ntfy_topic) if channels else saved
    zone = valid_timezone(timezone) or (watch.timezone if watch else None)
    notification = create_nearby_test(session, datetime.now(UTC), spec, zone, device)
    session.commit()
    results = deliver(outgoing(notification), _notification_config())
    notification.delivery = format_results(results)
    session.commit()
    return {**serialize_notification(notification), "results": results}


def _nearby_device(session: Session, identity: str) -> NearbyDevice:
    device = session.get(NearbyDevice, identity)
    if device is None:
        raise HTTPException(status_code=404, detail=_NEARBY_NOT_FOUND)
    return device


def _nearby_mode(watch: NearbyWatch | None) -> str:
    """``default`` (follow the any-device setting), ``own`` or ``never``."""
    if watch is None:
        return "default"
    return "never" if is_muted(watch) else "own"


@v1.get("/nearby/devices/{identity}/notifications", responses={404: {"description": "Nearby device not found"}})
def get_nearby_device_notifications(
    identity: NearbyIdentity,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Return one nearby device's setting: ``mode`` is default, own or never."""
    _nearby_device(session, identity)
    watch = session.get(NearbyWatch, identity)
    mode = _nearby_mode(watch)
    return {"mode": mode, "watch": _serialize_nearby_watch(watch) if mode == "own" else None}


@v1.put("/nearby/devices/{identity}/notifications", responses={404: {"description": "Nearby device not found"}})
@limiter.limit("60/minute")
def put_nearby_device_notifications(
    request: Request,
    identity: NearbyIdentity,
    mode: Annotated[Literal["default", "own", "never"], Form()],
    away_minutes: Annotated[int, Form(ge=0, le=1440)] = 5,
    cooldown_minutes: Annotated[int, Form(ge=0, le=1440)] = 0,
    channels: Annotated[list[str] | None, Form(description="toast, ntfy, webhook and/or mqtt")] = None,
    ntfy_topic: Annotated[str | None, Form(max_length=64)] = None,
    timezone: Annotated[str | None, Form(max_length=64, description="Browser time zone, e.g. Europe/Berlin")] = None,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Let one nearby device follow the any-device setting, use its own, or never notify."""
    _nearby_device(session, identity)
    watch = session.get(NearbyWatch, identity)
    if mode == "default":
        if watch is not None:
            session.delete(watch)
        session.commit()
        return {"mode": mode, "watch": None}
    spec = _channel_spec(channels or [TOAST], ntfy_topic) if mode == "own" else TOAST
    if watch is None:
        watch = NearbyWatch(identity=identity, suppressed_count=0)
        session.add(watch)
    watch.notify_new = False  # a listed device has been seen before
    watch.notify_return = mode == "own"
    watch.away_minutes = away_minutes
    watch.cooldown_minutes = cooldown_minutes
    watch.channels = spec
    watch.timezone = valid_timezone(timezone) or watch.timezone
    session.commit()
    return {"mode": mode, "watch": _serialize_nearby_watch(watch) if mode == "own" else None}


@v1.post("/nearby/devices/{identity}/notifications/test", responses={404: {"description": "Nearby device not found"}})
@limiter.limit("20/minute")
def send_nearby_device_test_notification(
    request: Request,
    identity: NearbyIdentity,
    channels: Annotated[list[str] | None, Form(description="Channels to test; default: the saved ones")] = None,
    ntfy_topic: Annotated[str | None, Form(max_length=64)] = None,
    timezone: Annotated[str | None, Form(max_length=64)] = None,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Send a test notification naming one nearby device."""
    device = _nearby_device(session, identity)
    watch = session.get(NearbyWatch, identity) or session.get(NearbyWatch, ANY_DEVICE)
    return _send_nearby_test(session, watch, channels, ntfy_topic, timezone, device)


# ---------------------------------------------------------------------------
# Alerts (src/events)
# ---------------------------------------------------------------------------
class AlertsGeneralUpdate(BaseModel):
    """Settings for all alerts; what is left out stays as it is."""

    enabled: StrictBool | None = None
    channels: list[str] | None = Field(default=None, max_length=len(CHANNELS))
    ntfy_topic: str | None = Field(default=None, max_length=64)
    timezone: str | None = Field(default=None, max_length=64)


class AlertUpdate(AlertsGeneralUpdate):
    """One alert. ``channels`` [] = use the default channels."""

    options: dict[str, Any] = Field(default_factory=dict)


class AlertTest(BaseModel):
    """Channels to test; left out or empty = the saved ones."""

    channels: list[str] | None = Field(default=None, max_length=len(CHANNELS))
    ntfy_topic: str | None = Field(default=None, max_length=64)
    timezone: str | None = Field(default=None, max_length=64)


def _known_alert(key: str) -> str:
    if key not in BY_KEY:
        raise HTTPException(status_code=404, detail=_ALERT_NOT_FOUND)
    return key


def _channels_value(spec: str | None) -> dict[str, Any] | None:
    if spec is None:
        return None
    channels, topic = decode_channels(spec)
    return {"channels": channels, "ntfy_topic": topic}


def _serialize_alert(session: Session, key: str) -> dict[str, Any]:
    setting = resolve(session, key)
    return {
        "key": key,
        "title": setting.spec.title,
        "enabled": setting.enabled,
        "options": setting.options,
        "own_channels": _channels_value(setting.own_channels),
    }


@v1.get("/wifi/access-points")
def list_access_points(
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Access points seen so far, most recent first, for choosing your own networks on the Alerts page."""
    last_seen = func.max(VisibilityWindow.last_seen)
    rows = (
        session.query(Device, last_seen)
        .outerjoin(VisibilityWindow, VisibilityWindow.mac_address == Device.mac_address)
        .filter(_NOT_MERGED, Device.device_type == "wifi_ap")
        .group_by(Device.id)
        .order_by(last_seen.is_(None), last_seen.desc(), Device.id)
        .limit(_MAX_LISTED_ACCESS_POINTS)
        .all()
    )
    found = []
    for device, seen in rows:
        level = security_level(device.authentication, device.encryption)
        hidden = is_hidden_ssid(device.ssid)
        found.append(
            {
                "mac_address": device.mac_address,
                "ssid": None if hidden else device.ssid,
                "hidden": hidden,
                "vendor": device.vendor,
                "channel": device.channel,
                "security": LEVEL_NAMES[level] if level is not None else None,
                "status": get_trust_status(device.trust_status).label if device.trust_status != "not_set" else None,
                "last_seen": _utc_value(seen).isoformat() if seen else None,
            }
        )
    return {"access_points": found}


@v1.get("/alerts")
def list_alerts(
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Every alert with its settings."""
    enabled, channels, _ = general_setting(session)
    return {
        "enabled": enabled,
        "default_channels": _channels_value(channels),
        "alerts": [_serialize_alert(session, spec.key) for spec in SPECS],
    }


@v1.put("/alerts/settings")
@limiter.limit("60/minute")
def put_alert_settings(
    request: Request,
    update: AlertsGeneralUpdate,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Pause or resume all alerts, and set the default channels."""
    enabled, channels, _ = general_setting(session)
    if update.channels is not None:
        channels = _channel_spec(update.channels, update.ntfy_topic)
    if update.enabled is not None:
        enabled = update.enabled
    save_general(session, enabled, channels, valid_timezone(update.timezone))
    session.commit()
    return {"enabled": enabled, "default_channels": _channels_value(channels)}


@v1.put("/alerts/events/{key}", responses={404: {"description": "Unknown alert"}})
@limiter.limit("120/minute")
def put_alert(
    request: Request,
    key: str,
    update: AlertUpdate,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Switch one alert on or off and change its options."""
    current = resolve(session, _known_alert(key))
    enabled = current.enabled if update.enabled is None else update.enabled
    channels = current.own_channels
    if update.channels is not None:
        channels = _channel_spec(update.channels, update.ntfy_topic) if update.channels else None
    try:
        save_event(session, key, enabled, update.options, channels, valid_timezone(update.timezone))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    session.commit()
    return _serialize_alert(session, key)


@v1.delete("/alerts/events/{key}/memory", responses={404: {"description": "Unknown alert"}})
@limiter.limit("30/minute")
def reset_alert_memory(
    request: Request,
    key: str,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Make an alert forget what it learned (e.g. the trusted access points)."""
    forget(session, _known_alert(key))
    session.commit()
    return {"forgotten": key}


@v1.post("/alerts/events/{key}/test", responses={404: {"description": "Unknown alert"}})
@limiter.limit("30/minute")
def send_alert_test(
    request: Request,
    key: str,
    test: AlertTest,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Send a sample of one alert and report each channel's result."""
    setting = resolve(session, _known_alert(key))
    spec = _channel_spec(test.channels, test.ntfy_topic) if test.channels else setting.channels
    batch = NotificationBatch(session, datetime.now(UTC))
    batch.add(
        setting.spec.kind,
        f"Test: {setting.spec.title}",
        f"Sent at {clock_marker(batch.now)}. This is only a test. The real alert means: {setting.spec.summary}",
        event_at=batch.now,
        channels=spec,
        timezone=valid_timezone(test.timezone) or setting.timezone,
        priority=setting.options["priority"],
    )
    notification = batch.created[0]
    session.commit()
    results = deliver(outgoing(notification), _notification_config())
    notification.delivery = format_results(results)
    session.commit()
    return {**serialize_notification(notification), "results": results}


@v1.get("/notifications")
@limiter.limit("240/minute")
def list_notifications(
    request: Request,
    unread: Annotated[bool, Query(description="Only notifications not dismissed yet.")] = True,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Newest notifications first, plus whether the collector is currently running."""
    query = session.query(Notification)
    if unread:
        query = query.filter(Notification.read_at.is_(None))
    items = query.order_by(Notification.id.desc()).limit(limit).all()
    return {
        "notifications": [serialize_notification(item) for item in items],
        "unread": session.query(Notification.id).filter(Notification.read_at.is_(None)).count(),
    }


@v1.post("/notifications/read")
@limiter.limit("120/minute")
def mark_notifications_read(
    request: Request,
    ids: Annotated[str, Form(description="Comma-separated ids, or 'all'.", max_length=4000)],
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Dismiss notifications so their toasts are not shown again."""
    query = session.query(Notification).filter(Notification.read_at.is_(None))
    if ids != "all":
        try:
            wanted = [int(value) for value in ids.split(",") if value.strip()]
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="ids must be numbers or 'all'") from exc
        query = query.filter(Notification.id.in_(wanted))
    count = query.update({Notification.read_at: as_naive_utc(datetime.now(UTC))}, synchronize_session=False)
    session.commit()
    return {"marked": count}


@v1.get(
    "/devices/{mac_address}/presence",
    responses={404: {"description": "Device not found"}, 422: {"description": "Invalid range"}},
)
@limiter.limit("100/minute")
def get_device_presence(
    request: Request,
    mac_address: str,
    start: Annotated[datetime, Query(description="Range start, ISO 8601 with time zone.")],
    end: Annotated[datetime, Query(description="Range end, ISO 8601 with time zone.")],
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Classify a device's presence over a time range for the calendar view.

    States: ``present``, ``absent`` (collector running, device not seen),
    ``collector_off`` (no collector running) and ``no_data`` (before collector
    uptime was first recorded). Times after now are not classified.
    """
    if start.tzinfo is None or end.tzinfo is None:
        raise HTTPException(status_code=422, detail="start and end must include a time zone")
    if not timedelta(0) < end - start <= _MAX_PRESENCE_RANGE:
        raise HTTPException(status_code=422, detail="end must be after start and the range at most 53 weeks")
    if session.query(Device.id).filter_by(mac_address=mac_address).first() is None:
        raise HTTPException(status_code=404, detail=_DEVICE_NOT_FOUND)
    now = datetime.now(UTC)
    segments = device_presence(session, mac_address, start, end, now)
    return {
        "mac_address": mac_address,
        "start": start.astimezone(UTC).isoformat(),
        "end": end.astimezone(UTC).isoformat(),
        "now": now.isoformat(),
        "segments": [segment.as_dict() for segment in segments],
    }


_MAX_PHOTO_BYTES = 10 * 1024 * 1024  # 10 MB
_PHOTO_MEDIA_TYPES = {
    ".jpg": "image/jpeg",
    ".png": "image/png",
    ".gif": "image/gif",
    ".webp": "image/webp",
}


def _detect_image_extension(header: bytes) -> str | None:
    """Identify supported image formats from file signatures."""
    if header.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if header.startswith((b"GIF87a", b"GIF89a")):
        return ".gif"
    if len(header) >= 12 and header[:4] == b"RIFF" and header[8:12] == b"WEBP":
        return ".webp"
    return None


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

    Stores the file under the configured data directory using a UUID filename.
    Content is validated by file signature rather than trusting its extension.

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

    first_chunk = await photo.read(65536)
    suffix = _detect_image_extension(first_chunk)
    if suffix is None:
        raise HTTPException(status_code=415, detail="Uploaded content is not a supported JPEG, PNG, GIF, or WebP image")

    supplied_suffix = Path(photo.filename or "").suffix.lower()
    if supplied_suffix == ".jpeg":
        supplied_suffix = ".jpg"
    if supplied_suffix and supplied_suffix != suffix:
        raise HTTPException(status_code=415, detail="Filename extension does not match the uploaded image content")

    _PHOTOS_DIR.mkdir(parents=True, exist_ok=True)
    safe_filename = f"{uuid.uuid4()}{suffix}"
    dest = _PHOTOS_DIR / safe_filename

    bytes_written = len(first_chunk)
    if bytes_written > _MAX_PHOTO_BYTES:
        raise HTTPException(status_code=413, detail="Photo exceeds 10 MB limit")
    with dest.open("wb") as out_file:
        out_file.write(first_chunk)
        while chunk := await photo.read(65536):
            bytes_written += len(chunk)
            if bytes_written > _MAX_PHOTO_BYTES:
                dest.unlink(missing_ok=True)
                raise HTTPException(status_code=413, detail="Photo exceeds 10 MB limit")
            out_file.write(chunk)

    # Remove old photo if it exists
    if device.photo_path:
        old_file = (_PHOTOS_DIR / Path(device.photo_path).name).resolve()
        if old_file.exists() and old_file.is_relative_to(_PHOTOS_DIR):
            old_file.unlink(missing_ok=True)

    relative_url = f"/media/photos/{safe_filename}"
    device.photo_path = relative_url
    device.keep_activity_time()
    session.commit()
    return {"photo_url": relative_url}


@app.get("/media/photos/{filename}", response_class=FileResponse)
def get_device_photo(
    filename: str,
    _user: str | None = Depends(require_ui_auth),
) -> FileResponse:
    """Serve an uploaded photo only to authenticated dashboard users."""
    if not re.fullmatch(r"[0-9a-fA-F-]{36}\.(?:jpg|png|gif|webp)", filename):
        raise HTTPException(status_code=404, detail="Photo not found")
    photos = StaticFiles(directory=_PHOTOS_DIR, check_dir=False)
    path, info = photos.lookup_path(filename)
    if info is None or not stat.S_ISREG(info.st_mode):
        raise HTTPException(status_code=404, detail="Photo not found")
    return FileResponse(path, stat_result=info, media_type=_PHOTO_MEDIA_TYPES[Path(filename).suffix.lower()])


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
    total_devices = session.query(func.count(Device.id)).filter(_NOT_MERGED).scalar() or 0

    # Count by type
    type_counts: dict[str, int] = {}
    rows = (
        session.query(Device.device_type, func.count(Device.id)).filter(_NOT_MERGED).group_by(Device.device_type).all()
    )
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
# Dashboard
# ---------------------------------------------------------------------------
def _ping_loss_order(model: type[Device] | type[VisibilityWindow], order: str) -> tuple[Any, ...]:
    """Sort measured loss globally, with unknown outcomes last in both directions."""
    loss = 100.0 * (model.ping_attempts - model.ping_replies) / func.nullif(model.ping_attempts, 0)
    return ((model.ping_attempts > 0).desc(), loss.asc() if order == "asc" else loss.desc(), model.id.asc())


def _ip_sorted_page(session: Session, query: Any, page: int, order: str) -> list[int]:
    """Device ids of one page in numeric address order: IPv4, then IPv6, then missing or invalid addresses.

    Sorted here because SQLite has no address type, and as text 192.0.2.10 comes before 192.0.2.2.
    """
    valid: list[tuple[int, int, int]] = []
    unknown: list[int] = []
    stored = addresses_by_mac(session)
    devices = query.with_entities(Device.id, Device.mac_address, Device.ip_address).order_by(Device.id)
    for device_id, mac, primary in devices:
        try:
            address = ip_address(shown_addresses(primary, stored.get(mac, [])).first or "")
        except ValueError:
            unknown.append(device_id)
        else:
            valid.append((address.version, int(address), device_id))
    valid.sort(key=lambda item: item[1], reverse=order == "desc")
    valid.sort(key=lambda item: item[0])  # stable: the families stay grouped in both directions
    start = (page - 1) * _DASHBOARD_PAGE_SIZE
    return ([item[2] for item in valid] + unknown)[start : start + _DASHBOARD_PAGE_SIZE]


def _dashboard_context(
    session: Session, page: int, sort: str, order: str, device_filter: DeviceFilter | None = None
) -> dict[str, Any]:
    """Share filtering, ordering and pagination between full-page and fragment rendering."""
    device_filter = device_filter or DeviceFilter()
    now = datetime.now(UTC)
    total = session.query(func.count(Device.id)).filter(_NOT_MERGED).scalar() or 0
    base, latest = _devices_with_latest(session)
    query = device_filter.apply(base, latest, now)
    shown = query.order_by(None).count()
    hidden = base.filter(hidden_condition(latest)).order_by(None).count()
    if sort == "ip":
        ids = _ip_sorted_page(session, query, page, order)
        position = {device_id: index for index, device_id in enumerate(ids)}
        devices = sorted(query.filter(Device.id.in_(ids)).all(), key=lambda row: position[row[0].id])
    else:
        if sort == "ping_loss":
            ordering = _ping_loss_order(Device, order)
        elif sort == "recent":
            ordering = (Device.updated_at.desc(), Device.id.asc())
        else:
            ordering = _device_column_order(latest, sort, order)
        devices = query.order_by(*ordering).offset((page - 1) * _DASHBOARD_PAGE_SIZE).limit(_DASHBOARD_PAGE_SIZE).all()
    macs = [device.mac_address for device, _ in devices]
    stored = addresses_by_mac(session, macs)
    # Decide across the whole dashboard, so pagination cannot hide a second AP.
    wifi_now = history.current_wifi(session, None, now)
    probe_now = history.current_probe_signal(session, macs, now)
    rows = [
        {
            "device": device,
            "window": window,
            "addresses": shown_addresses(device.ip_address, stored.get(device.mac_address, [])),
            "wifi_now": wifi_now.get(device.mac_address),
            "probe_now": probe_now.get(device.mac_address),
            "hidden": device.hidden_at is not None and (window is None or window.first_seen <= device.hidden_at),
        }
        for device, window in devices
    ]
    has_default = session.query(SavedFilter.id).filter_by(is_default=True).first() is not None
    filter_query = device_filter.query_string() or ("show=all" if has_default else "")
    return {
        "total_devices": total,
        "shown_devices": shown,
        "hidden_devices": hidden,
        "devices": rows,
        "show_ap_names": len({sample.via for sample in wifi_now.values() if sample.via}) > 1,
        "page": page,
        "pages": (shown + _DASHBOARD_PAGE_SIZE - 1) // _DASHBOARD_PAGE_SIZE,
        "device_filter": device_filter,
        # Prefix for the table's own links, so sorting and paging keep the filter.
        "filter_prefix": filter_query + "&" if filter_query else "",
        "sort": sort,
        "order": order,
        "loss_sort_order": "asc" if sort == "ping_loss" and order == "desc" else "desc",
        "now": datetime.now(UTC),
        "watched_macs": {mac for (mac,) in session.query(PresenceWatch.mac_address).all()},
    }


def _devices_with_latest(session: Session) -> tuple[Any, Any]:
    """Devices that are not merged into another, each with its latest visibility window (or None)."""
    latest = aliased(VisibilityWindow)
    latest_id = (
        select(VisibilityWindow.id)
        .where(VisibilityWindow.mac_address == Device.mac_address)
        .order_by(VisibilityWindow.last_seen.desc(), VisibilityWindow.id.desc())
        .limit(1)
        .correlate(Device)
        .scalar_subquery()
    )
    query = session.query(Device, latest).outerjoin(latest, latest.id == latest_id).filter(_NOT_MERGED)
    return query, latest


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
        "status": case(
            *((Device.trust_status == item.key, index) for index, item in enumerate(TRUST_STATUSES)),
            else_=0,
        ),
    }
    value = values[sort]
    direction = value.asc() if order == "asc" else value.desc()
    ordering = [value.is_not(None).desc(), direction, Device.id.asc()]
    if sort == "signal":
        # Milliseconds and dBm are different measurements, so keep their units grouped.
        ordering.insert(1, case((Device.device_type == "network", 0), else_=1).asc())
    return tuple(ordering)


@app.get("/", response_class=HTMLResponse)
def dashboard(
    request: Request,
    page: Annotated[int, Query(ge=1)] = 1,
    sort: DashboardSort = "recent",
    order: Literal["asc", "desc"] = "desc",
    session: DbSession = None,  # type: ignore[assignment]
    _user: UiAuthUser = None,
) -> StarletteResponse:
    """Render the live dashboard, filtered as asked or by the saved default filter.

    Args:
        request: FastAPI request.
        session: Database session.

    Returns:
        Rendered HTML dashboard.
    """
    if not filter_requested(request.query_params):
        default = session.query(SavedFilter).filter_by(is_default=True).first()
        if default is not None and (query := DeviceFilter.from_query_string(default.query).query_string()):
            ordering = "" if sort == "recent" and order == "desc" else f"&sort={sort}&order={order}"
            return RedirectResponse(url=f"/?{query}{ordering}", status_code=303)
    device_filter = DeviceFilter.from_params(request.query_params)
    saved = session.query(SavedFilter).order_by(func.lower(SavedFilter.name)).all()
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            **_dashboard_context(session, page, sort, order, device_filter),
            "auth_enabled": is_auth_enabled(),
            "filter_options": filter_options(session),
            "saved_filters": saved,
            "current_saved": next((f for f in saved if f.query == device_filter.query_string()), None),
        },
    )


@v1.get("/devices-table", response_class=HTMLResponse)
def devices_table_fragment(
    request: Request,
    page: Annotated[int, Query(ge=1)] = 1,
    sort: DashboardSort = "recent",
    order: Literal["asc", "desc"] = "desc",
    session: DbSession = None,  # type: ignore[assignment]
    _user: UiAuthUser = None,
) -> HTMLResponse:
    """HTML fragment: device table rows for live updates.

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
        context=_dashboard_context(session, page, sort, order, DeviceFilter.from_params(request.query_params)),
    )


# ---------------------------------------------------------------------------
# Bulk actions on devices selected in the device table
# ---------------------------------------------------------------------------
BulkAction = Literal["hide", "unhide", "delete", "port_scan", "full_port_scan", "ble_inspection"]


class BulkRequest(BaseModel):
    """Devices by MAC address, or every device matching a device-table filter (its query string)."""

    action: BulkAction
    macs: list[Annotated[str, Field(max_length=17)]] = Field(default_factory=list, max_length=5000)
    filter: str | None = Field(default=None, max_length=2000)
    # Bluetooth inspection only: the operator owns the devices or may inspect them.
    confirmed: StrictBool = False


def _bulk_devices(session: Session, body: BulkRequest) -> list[Device]:
    if body.filter is not None:
        query, latest = _devices_with_latest(session)
        rows = DeviceFilter.from_query_string(body.filter).apply(query, latest, datetime.now(UTC)).all()
        return [device for device, _ in rows]
    if not body.macs:
        return []
    return session.query(Device).filter(_NOT_MERGED, Device.mac_address.in_(set(body.macs))).all()


@v1.post("/devices/bulk", responses={403: {"description": "Not allowed here"}, 409: {"description": "A scan runs"}})
@limiter.limit("30/minute")
async def bulk_devices(
    request: Request,
    response: StarletteResponse,
    body: BulkRequest,
    background_tasks: BackgroundTasks,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Hide, show again, delete or scan the selected devices.

    ``hide`` keeps a device out of the table until it appears again; ``delete`` removes it with all its history.
    The scans return the status of the one shared job: ``GET /port-scan`` or ``GET /ble-inspection`` follow it.
    """
    from src.ble_inspection import InspectionBusyError, inspection_job
    from src.device_removal import delete_devices, hide_devices, unhide_devices

    devices = _bulk_devices(session, body)
    if not devices:
        raise HTTPException(status_code=422, detail="No devices selected.")
    macs = [device.mac_address for device in devices]
    demo = bool(request.scope.get("synthetic_demo"))
    if body.action in ("hide", "unhide", "delete"):
        if body.action == "hide":
            count = hide_devices(session, macs, datetime.now(UTC))
        elif body.action == "unhide":
            count = unhide_devices(session, macs)
        else:
            count = delete_devices(session, macs)
        session.commit()
        return {"action": body.action, "count": count}
    if body.action == "ble_inspection":
        if demo or (_runtime_config and not _runtime_config.scan.ble_enabled):
            raise HTTPException(403, "BLE inspection is disabled.")
        if not body.confirmed:
            raise HTTPException(422, "Confirm that you own these devices or have permission to inspect them.")
        targets = [
            (d.mac_address, d.device_name or d.hostname or d.mac_address)
            for d in devices
            if d.device_type == "bluetooth" and d.ble_metadata
        ]
        if not targets:
            raise HTTPException(422, "None of the selected devices has a BLE advertisement to inspect.")
        try:
            owner = secrets.token_urlsafe(32)
            status = inspection_job.start(targets, owner)
            response.set_cookie(
                "ble_job",
                owner,
                httponly=True,
                samesite="strict",
                secure=request.url.scheme == "https",
                path="/api/v1/ble-inspection",
            )
        except InspectionBusyError as exc:
            raise HTTPException(409, str(exc)) from exc
        return {"action": body.action, "count": len(targets), "skipped": len(devices) - len(targets), "job": status}
    if demo:
        raise HTTPException(403, "Port scans are disabled in the demo.")
    status = _queue_port_scan(session, devices, body.action == "full_port_scan", background_tasks)
    return {"action": body.action, "count": status["total"], "skipped": len(devices) - status["total"], "job": status}


class MergeRequest(BaseModel):
    """Records to merge into the device: the same physical device under other (random) addresses."""

    sources: list[Annotated[str, Field(max_length=17)]] = Field(min_length=1, max_length=500)


@v1.post("/devices/{mac_address}/merge", responses={409: {"description": "The evidence rules the merge out"}})
@limiter.limit("30/minute")
def merge_devices(
    request: Request,
    mac_address: str,
    body: MergeRequest,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Merge the records into this device: their sightings move here and the records leave the device table.

    Refused when any two of them were seen at the same time, which proves they are different devices.
    """
    from src.ble_lookalikes import MergeRefusedError, merge_into

    try:
        count = merge_into(session, mac_address, body.sources)
    except MergeRefusedError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    session.commit()
    return {"merged": count, "into": mac_address}


@v1.get("/ble-inspection")
def ble_inspection_status(request: Request, _user: AuthUser = None) -> JSONResponse:
    """Progress and results of the current or last Bluetooth inspection of several devices; never stored."""
    from src.ble_inspection import InspectionError, inspection_job

    try:
        job = inspection_job.status(request.cookies.get("ble_job", ""))
    except InspectionError as exc:
        raise HTTPException(404, str(exc)) from exc
    return JSONResponse(job, headers={"Cache-Control": "no-store"})


# ---------------------------------------------------------------------------
# Saved filters of the device table
# ---------------------------------------------------------------------------
class SavedFilterIn(BaseModel):
    """A filter to save; an existing name is overwritten."""

    name: str = Field(min_length=1, max_length=80)
    query: str = Field(max_length=2000)
    default: StrictBool = False


class SavedFilterUpdate(BaseModel):
    """Make a saved filter the default, or stop it being the default."""

    default: StrictBool


def _serialize_filter(saved: SavedFilter) -> dict[str, Any]:
    return {"id": saved.id, "name": saved.name, "query": saved.query, "default": saved.is_default}


def _make_default(session: Session, saved: SavedFilter, default: bool) -> None:
    if default:
        session.query(SavedFilter).filter(SavedFilter.id != saved.id).update({"is_default": False})
    saved.is_default = default


@v1.get("/filters")
def list_saved_filters(
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> list[dict[str, Any]]:
    """The saved filters of the device table, by name."""
    return [_serialize_filter(f) for f in session.query(SavedFilter).order_by(func.lower(SavedFilter.name))]


@v1.post("/filters", responses={422: {"description": "Empty name or filter"}})
@limiter.limit("60/minute")
def save_filter(
    request: Request,
    body: SavedFilterIn,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Save the filter under a name; saving under an existing name replaces that filter."""
    name = " ".join(body.name.split())
    query = DeviceFilter.from_query_string(body.query).query_string()
    if not name:
        raise HTTPException(status_code=422, detail="Give the filter a name.")
    if not query:
        raise HTTPException(status_code=422, detail="Choose something to filter before saving.")
    saved = session.query(SavedFilter).filter(func.lower(SavedFilter.name) == name.lower()).first()
    if saved is None:
        saved = SavedFilter(name=name, query=query)
        session.add(saved)
    saved.name, saved.query = name, query
    session.flush()
    if body.default:
        _make_default(session, saved, True)
    session.commit()
    return _serialize_filter(saved)


@v1.patch("/filters/{filter_id}", responses={404: {"description": "Filter not found"}})
@limiter.limit("60/minute")
def update_saved_filter(
    request: Request,
    filter_id: int,
    body: SavedFilterUpdate,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Make the filter the one the device table opens with, or not."""
    saved = session.get(SavedFilter, filter_id)
    if saved is None:
        raise HTTPException(status_code=404, detail="Filter not found")
    _make_default(session, saved, body.default)
    session.commit()
    return _serialize_filter(saved)


@v1.delete("/filters/{filter_id}", responses={404: {"description": "Filter not found"}})
@limiter.limit("60/minute")
def delete_saved_filter(
    request: Request,
    filter_id: int,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, int]:
    """Delete a saved filter."""
    saved = session.get(SavedFilter, filter_id)
    if saved is None:
        raise HTTPException(status_code=404, detail="Filter not found")
    session.delete(saved)
    session.commit()
    return {"deleted": filter_id}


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


def _watch_channels(session: Session, mac: str) -> dict[str, Any]:
    """Saved channels for the form (new watches: pop-up only) and the default ntfy topic."""
    watch = session.query(PresenceWatch).filter_by(mac_address=mac).first()
    channels, topic = decode_channels(watch.channels) if watch else ([TOAST], None)
    return {
        "channels": channels,
        "ntfy_topic": topic or "",
        "default_topic": effective_topic(None, _notification_config()) or "",
    }


@app.get("/devices/{mac_address}", response_class=HTMLResponse)
def device_detail_page(
    request: Request,
    mac_address: str,
    page: Annotated[int, Query(ge=1)] = 1,
    sort: Literal["recent", "ping_loss"] = "recent",
    order: Literal["asc", "desc"] = "desc",
    session: DbSession = None,  # type: ignore[assignment]
    _user: UiAuthUser = None,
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
    from src.device_match import find_similar_devices, last_seen_by_mac
    from src.observations import evidence_context

    similar = find_similar_devices(session, device)
    lookalikes = None
    if device.device_type == "bluetooth" and not device.merged_into:
        from src import ble_lookalikes

        lookalikes = ble_lookalikes.find(session, device)

    return templates.TemplateResponse(
        request=request,
        name="device_detail.html",
        context={
            "device": device,
            "presence": evidence_context(device),
            "ble_enabled": _runtime_config is None or _runtime_config.scan.ble_enabled,
            "similar_devices": similar,
            "lookalikes": lookalikes,
            "addresses": addresses_by_mac(session, [device.mac_address]).get(device.mac_address, []),
            "merged_records": session.query(Device)
            .filter_by(merged_into=device.mac_address)
            .order_by(Device.updated_at.desc())
            .limit(20)
            .all(),
            "merged_count": session.query(func.count(Device.id)).filter_by(merged_into=device.mac_address).scalar(),
            "alias_days": _runtime_config.bluetooth_merge.alias_days if _runtime_config else 7,
            "similar_last_seen": last_seen_by_mac(session, [s.mac_address for s in similar]),
            "wifi": _wifi_context(device, session),
            "has_history": history.has_device_history(session, device.mac_address),
            "watch": session.query(PresenceWatch).filter_by(mac_address=device.mac_address).first(),
            "channel_labels": CHANNEL_LABELS,
            "channel_status": channel_status(_notification_config()),
            "watch_channels": _watch_channels(session, device.mac_address),
            "sort": sort,
            "order": order,
            "loss_sort_order": "asc" if sort == "ping_loss" and order == "desc" else "desc",
            "windows": windows,
            "page": page,
            "pages": pages,
            "total_windows": total_windows,
            "mac_address": device.mac_address,
            "show_ping_stats": device.device_type == "network" or bool(device.ping_attempts),
            "now": datetime.now(UTC),
            "auth_enabled": is_auth_enabled(),
        },
    )


@app.get("/devices/{mac_address}/timeline", response_class=HTMLResponse)
def device_timeline_page(
    request: Request,
    mac_address: str,
    gap_minutes: Annotated[int, Query(ge=1, le=10080, description="Gap threshold in minutes.")] = 60,
    session: DbSession = None,  # type: ignore[assignment]
    _user: UiAuthUser = None,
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
            "auth_enabled": is_auth_enabled(),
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
    _user: UiAuthUser = None,
) -> HTMLResponse:
    """HTML fragment: visibility windows table rows for a device.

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
    username: Annotated[str, Form(max_length=128)],
    password: Annotated[str, Form(max_length=1024)],
) -> dict[str, Any]:
    """Obtain a JWT access token (OAuth2 password flow).

    Only available when ``api.auth_enabled=true``.

    Args:
        request: FastAPI request (required by rate limiter).
        username: API username.
        password: Plain-text password.

    Returns:
        ``{"access_token": "...", "token_type": "bearer"}``
    """
    if not is_auth_enabled():
        raise HTTPException(status_code=404, detail="Authentication is disabled")
    if not authenticate_user(username, password):
        raise HTTPException(
            status_code=401,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token = issue_access_token(username)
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
    data = _serialize_devices(session, devices)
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
    _user: UiAuthUser = None,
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
    watch = session.get(NearbyWatch, ANY_DEVICE)
    identities = [device.identity for device in devices]
    own = session.query(NearbyWatch).filter(NearbyWatch.identity.in_(identities))
    return templates.TemplateResponse(
        request=request,
        name="nearby.html",
        context={
            "devices": devices,
            "latest": latest,
            "total": total,
            "page": page,
            "pages": pages,
            "watch": watch,
            "modes": {setting.identity: _nearby_mode(setting) for setting in own},
            **_nearby_form_context(watch),
        },
    )


def _nearby_form_context(watch: NearbyWatch | None) -> dict[str, Any]:
    """Values for templates/nearby_notify_fields.html."""
    channels, topic = decode_channels(watch.channels) if watch else ([TOAST], None)
    config = _notification_config()
    return {
        "settings": watch,
        "channels": channels,
        "ntfy_topic": topic or "",
        "default_topic": effective_topic(None, config) or "",
        "channel_labels": CHANNEL_LABELS,
        "channel_status": channel_status(config),
    }


@app.get("/nearby/{identity}", response_class=HTMLResponse)
def nearby_device_page(
    request: Request,
    identity: NearbyIdentity,
    session: DbSession,
    _user: UiAuthUser = None,
) -> HTMLResponse:
    """One nearby device and its notification setting."""
    device = session.get(NearbyDevice, identity)
    if device is None:
        return HTMLResponse(content="<h1>Nearby device not found</h1>", status_code=404)
    general = session.get(NearbyWatch, ANY_DEVICE)
    own = session.get(NearbyWatch, identity)
    mode = _nearby_mode(own)
    return templates.TemplateResponse(
        request=request,
        name="nearby_device.html",
        context={
            "device": device,
            "name": display_name(device),
            "mode": mode,
            "general": general,
            # Choosing "own settings" starts from what applies to the device now.
            **_nearby_form_context(own if mode == "own" else general),
        },
    )


def _alert_warnings(config: Any) -> dict[str, str]:
    """What in config.yaml stops an alert from working as expected."""
    from src.routers.asus_status import ASUS_PARTS
    from src.routers.status import RESOURCES

    warnings: dict[str, str] = {}
    if not config.port_scan.enabled:
        warnings["new_port"] = "port_scan.enabled is off, so only scans you start by hand are checked."
    if not config.scan.arp_enabled:
        warnings["arp_spoofing"] = "scan.arp_enabled is off, so this cannot work."
    if not (config.scan.wifi_enabled or config.scan.monitor_mode_enabled):
        warnings["evil_twin"] = "Wi-Fi scanning is off (scan.wifi_enabled), so this cannot work."
    if not config.scan.windows_nearby_enabled:
        message = "Nearby discovery is off (scan.windows_nearby_enabled; needs Windows), so this cannot work."
        warnings["nearby_lingers"] = warnings["nearby_leaves"] = message
    router_types = {router.type for router in config.routers}
    for key, part in ROUTER_PARTS.items():
        fritz_ready = "fritzbox" in router_types and part != RESOURCES
        asus_ready = "asuswrt" in router_types and part in ASUS_PARTS
        if not (fritz_ready or asus_ready):
            if key == DNS_CHANGED:
                warnings[key] = "Only this computer's DNS is checked until a supported router is configured."
            else:
                if part == RESOURCES:
                    supported = "an ASUS router"
                elif part in ASUS_PARTS:
                    supported = "an ASUS or FRITZ!Box router"
                else:
                    supported = "a FRITZ!Box router"
                warnings[key] = f"This alert requires {supported} under routers in config.yaml."
    if not config.identification.dhcp_listen:
        warnings[SECOND_DHCP] = "identification.dhcp_listen is off, so this cannot work."
    if not config.scan.network_ping_enabled:
        warnings["ping_degraded"] = "scan.network_ping_enabled is off, so this cannot work."
    return warnings


def _alert_learned(session: Session) -> dict[str, list[str]]:
    """What the alerts with a list of trusted addresses have learned, for showing on the Alerts page."""
    learned: dict[str, list[str]] = {ARP_SPOOFING: [], EVIL_TWIN: [], DNS_CHANGED: [], SECOND_DHCP: []}
    for row in session.query(EventState).filter(EventState.key.in_(list(learned))).order_by(EventState.subject):
        data = json.loads(row.data)
        if row.key == ARP_SPOOFING and row.subject.startswith("gateway|"):
            learned[row.key].append(f"Gateway {row.subject.partition('|')[2]}: {data['mac']}")
        elif row.key == EVIL_TWIN and row.subject.startswith("ssid|"):
            learned[row.key].append(f"{data['ssid']}: {', '.join(sorted(data['aps'])) or 'none'}")
        elif row.key == DNS_CHANGED and "servers" in data:
            learned[row.key].append(f"{data['what']}: {', '.join(data['servers'])}")
        elif row.key == SECOND_DHCP and row.subject == "servers" and data["known"]:
            learned[row.key].append(f"DHCP server: {', '.join(data['known'])}")
    return learned


@app.get("/alerts", response_class=HTMLResponse)
def alerts_page(request: Request, session: DbSession, _user: UiAuthUser = None) -> HTMLResponse:
    """Switch alerts on and off and configure them."""
    enabled, channels, _ = general_setting(session)
    settings = [resolve(session, spec.key) for spec in SPECS]
    recent = (
        session.query(Notification)
        .filter(Notification.kind.startswith(KIND_PREFIX, autoescape=True))
        .order_by(Notification.id.desc())
        .limit(20)
        .all()
    )
    config = _notification_config()
    return templates.TemplateResponse(
        request=request,
        name="alerts.html",
        context={
            "general_enabled": enabled,
            "default_channels": decode_channels(channels),
            "settings": settings,
            "groups": [(title, [s for s in settings if s.spec.group == group]) for group, title in GROUPS],
            "active": sum(setting.enabled for setting in settings) if enabled else 0,
            "own": {s.spec.key: decode_channels(s.own_channels) for s in settings if s.own_channels},
            "learned": _alert_learned(session),
            "warnings": _alert_warnings(config),
            "recent": [{"item": item, "text": _with_local_times(item.message)} for item in recent],
            "channel_labels": CHANNEL_LABELS,
            "channel_status": channel_status(config),
            "default_topic": effective_topic(None, config) or "",
        },
    )


def _with_local_times(text: str) -> Markup:
    """Message text with its time markers as <time> elements; everything else is escaped."""
    parts = Markup("")
    for index, part in enumerate(re.split(r"\{t:([^}]+)\}", text)):
        if index % 2:
            try:
                parts += _local_time(datetime.fromisoformat(part))
                continue
            except ValueError:
                pass
        parts += part
    return parts


@app.get("/internet", response_class=HTMLResponse)
def internet_page(request: Request, session: DbSession, _user: UiAuthUser = None) -> HTMLResponse:
    """Line, traffic and traffic prioritization history."""
    config = _runtime_config
    router_types: dict[str, str] = {}
    for router in config.routers if config else ():
        label = router.label if router.label not in router_types else f"{router.label} at {router.url}"
        router_types[label[:128]] = router.type
    return templates.TemplateResponse(
        request=request,
        name="internet.html",
        context={
            "routers": history.routers(session),
            "configured": bool(router_types),
            "router_types": router_types,
            "enabled": bool(config and config.router_history.enabled),
        },
    )


@app.get("/statistics", response_class=HTMLResponse)
def statistics_page(request: Request, _user: UiAuthUser = None) -> HTMLResponse:
    """Charts across all devices: presence, connection quality, Wi-Fi roaming, traffic and the scanner."""
    return templates.TemplateResponse(request=request, name="statistics.html", context={})


@app.get("/radio", response_class=HTMLResponse)
def radio_diagnostics_page(request: Request, session: DbSession, _user: UiAuthUser = None) -> HTMLResponse:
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
def _serialize_devices(session: Session, devices: list[Device]) -> list[dict[str, Any]]:
    """Serialize devices with all their stored addresses."""
    macs = [device.mac_address for device in devices]
    stored = addresses_by_mac(session, macs if len(macs) <= 500 else None)  # avoid a huge IN list for exports
    return [
        {
            **_serialize_device(device),
            "ip_addresses": [
                {
                    "address": row.address,
                    "source": row.source,
                    "first_seen": row.first_seen.isoformat(),
                    "last_seen": row.last_seen.isoformat(),
                }
                for row in stored.get(device.mac_address, [])
            ],
        }
        for device in devices
    ]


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
        "merged_into": device.merged_into,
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
        "quick_port_scan_at": device.quick_port_scan_at.isoformat() if device.quick_port_scan_at else None,
        "full_port_scan_at": device.full_port_scan_at.isoformat() if device.full_port_scan_at else None,
        "category": device.category,
        "is_whitelisted": device.is_whitelisted,
        "trust_status": get_trust_status(device.trust_status).key,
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
