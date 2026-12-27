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

import hashlib
import json
import logging
import platform
import re
import secrets
import stat
import uuid
from collections import Counter
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime, timedelta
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
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.docs import get_redoc_html, get_swagger_ui_html
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
)
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from markupsafe import Markup
from prometheus_client import generate_latest
from pydantic import BaseModel, Field, StrictBool
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from sqlalchemy import func
from sqlalchemy.orm import Session
from starlette.datastructures import URL
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import Request as StarletteRequest
from starlette.responses import Response as StarletteResponse
from starlette.types import ASGIApp

from src import (
    android_share,
    device_groups,
    device_settings,
    filter_routes,
    history_routes,
    network_tools,
    operations_routes,
    security_routes,
)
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
from src.categorizer import categorize_device, get_category_icon, get_category_label
from src.dashboard_query import _NOT_MERGED as _NOT_MERGED
from src.dashboard_query import _dashboard_context as _dashboard_context
from src.dashboard_query import _ping_loss_order as _ping_loss_order
from src.dashboard_query import sort_query
from src.database import get_session, init_database, purge_old_windows
from src.device_addresses import addresses_by_mac
from src.device_filter import DeviceFilter
from src.device_filter import options as filter_options
from src.device_filter import requested as filter_requested
from src.device_query import devices_with_latest
from src.device_serialization import _build_timeline_api_entries as _build_timeline_api_entries
from src.device_serialization import _serialize_device as _serialize_device
from src.device_serialization import _serialize_devices as _serialize_devices
from src.device_serialization import _serialize_window as _serialize_window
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
from src.events.engine import ROUTER_PARTS, evaluate_events
from src.events.facts import CycleFacts
from src.events.store import forget, general_setting, resolve, save_event, save_general
from src.events.wifi import LEVEL_NAMES, security_level
from src.history import queries as history
from src.history.record import TOTAL as TRAFFIC_TOTAL
from src.identity import describe as identity_rows
from src.models import (
    Device,
    DeviceGroup,
    EventState,
    NearbyDevice,
    NearbyScan,
    NearbyWatch,
    Notification,
    PresenceWatch,
    RadioCapture,
    RadioEvent,
    SavedFilter,
    TrafficCounter,
    TrafficHour,
    VisibilityWindow,
)
from src.nearby_diagnostics import nearby_test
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
    device_display_name,
    evaluate_notifications,
    initialise_watch,
    serialize_notification,
)
from src.number_format import compact_loss, compact_number
from src.operations import monitor
from src.oui_lookup import is_randomized_mac, mac_label
from src.port_scanner import decode_open_ports
from src.presence_calendar import as_naive_utc, as_utc, device_presence
from src.probe_history import history as probe_history
from src.radio_diagnostics import capture_series
from src.service_probe import split_services
from src.tracing import instrument_fastapi
from src.udp_scanner import decode_udp_ports
from src.web_dependencies import _DEVICE_NOT_FOUND, AuthUser, DbSession, NearbyIdentity, UiAuthUser, limiter
from src.web_dependencies import get_db as get_db
from src.web_port_scan import can_scan
from src.web_port_scan import web_port_scan as _web_port_scan
from src.wifi_metadata import load_metadata
from src.windows_nearby import windows_host

logger = logging.getLogger(__name__)

# Template directory
_TEMPLATE_DIR = Path(__file__).parent / "templates"
templates = Jinja2Templates(directory=str(_TEMPLATE_DIR))
templates.env.filters["presence_decision"] = device_settings.decision
templates.env.filters["open_ports"] = decode_open_ports
templates.env.filters["udp_ports"] = decode_udp_ports
templates.env.filters["tcp_services"] = lambda found: split_services(found)[0]
templates.env.filters["udp_services"] = lambda found: split_services(found)[1]
templates.env.filters["can_scan"] = can_scan
templates.env.filters["category_label"] = get_category_label
templates.env.filters["category_icon"] = get_category_icon
templates.env.filters["trust_status"] = get_trust_status
templates.env.filters["identity_rows"] = identity_rows
templates.env.filters["compact_number"] = compact_number
templates.env.globals["mac_label"] = mac_label
templates.env.globals["compact_loss"] = compact_loss


def _static_text(relative_path: str) -> Markup:
    """Inline a small trusted file from src/static (avoids render-blocking requests)."""
    path = (Path(__file__).parent / "static" / relative_path).resolve()
    if not path.is_relative_to((Path(__file__).parent / "static").resolve()):
        raise ValueError("static_text only reads files inside src/static")
    return Markup(path.read_text(encoding="utf-8"))  # noqa: S704  # nosec B704 - project file, not user input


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


def _inspection_default() -> bool:
    """scan.ble_inspection_allowed_by_default: devices without their own decision count as allowed."""
    return bool(_runtime_config and _runtime_config.scan.ble_inspection_allowed_by_default)


templates.env.globals["inspection_default"] = _inspection_default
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
_NEARBY_NOT_FOUND = "Nearby device not found"
_ALERT_NOT_FOUND = "Unknown alert"
_MAX_LISTED_ACCESS_POINTS = 1000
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
    app.state.engine = _engine
    logger.info("API server started, database initialized")

    if await asyncio.to_thread(android_share.update_flag().is_file):
        try:
            await android_share.share.set_updates(True)
        except OSError:
            logger.warning("Android update listener unavailable", exc_info=True)

    from src.syslog_store import History

    history = History(_engine)
    if NOTIFICATIONS_ENABLED:
        await asyncio.to_thread(history.restore)
    writer = asyncio.create_task(history.run() if NOTIFICATIONS_ENABLED else asyncio.sleep(0))
    # Start background data-retention/vacuum job and the notification evaluator
    task = asyncio.create_task(_retention_task())
    notifier = asyncio.create_task(_notification_task() if NOTIFICATIONS_ENABLED else asyncio.sleep(0))

    try:
        yield
    finally:
        from src import inbound, security_feed

        security_feed.configure(None)
        inbound.shutdown()
        await android_share.share.close()
        for background in (task, notifier, writer):
            background.cancel()
            with suppress(asyncio.CancelledError):
                await background
        if NOTIFICATIONS_ENABLED:
            await asyncio.to_thread(history.flush)
        if owned_engine is not None:
            owned_engine.dispose()
            if _engine is owned_engine:
                _engine = None
        logger.info("API server shutting down")


def _evaluate_notifications_once() -> None:
    from src import inbound, security_feed
    from src.events.catalogue import INBOUND, SECURITY

    if _engine is None:
        return
    with get_session(_engine) as session:
        setting = resolve(session, INBOUND)
        enabled = setting.enabled and general_setting(session)[0]
        rule = resolve(session, SECURITY)
        monitor = rule.enabled and general_setting(session)[0]
    security_feed.resize_preview(rule.options["syslog_rows"])
    security_feed.configure(security_feed.settings(rule.options) if monitor else None)
    if monitor:
        now = datetime.now(UTC)
        evaluate_events(_engine, CycleFacts(now, now, _notification_config(), security_tick=True), only=SECURITY)
    else:
        security_feed.snapshot()
    incidents = inbound.background(setting.options if enabled else None)
    if incidents:
        now = datetime.now(UTC)
        facts = CycleFacts(now, now, _notification_config(), inbound=incidents)
        evaluate_events(_engine, facts, only=INBOUND)
    with get_session(_engine) as session:
        evaluate_notifications(session)
    deliver_pending(_engine, _notification_config())
    config = _notification_config()
    if config.mqtt.enabled:
        with get_session(_engine) as session:
            messages = device_groups.mqtt_messages(session, config, datetime.now(UTC))
        device_groups.publish(config, messages)


def _notification_config() -> Any:
    from src.config import AppConfig

    return _runtime_config if _runtime_config is not None else AppConfig()


async def _notification_task() -> None:
    """Background task: check watched devices and collector health every 30 seconds."""
    import asyncio

    while True:
        try:
            with monitor.track("notifications"):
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
                deleted = await asyncio.to_thread(purge_old_windows, _engine, retention_days)
                logger.info("Retention job: purged %d windows (retention=%d days)", deleted, retention_days)
        except Exception:
            logger.exception("Retention task encountered an error")


def set_engine(engine: Any) -> None:
    """Set the database engine (used in tests and from main)."""
    global _engine  # noqa: PLW0603
    _engine = engine
    app.state.engine = engine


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
    app.state.runtime_config = config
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
templates.env.globals["app_version"] = app.version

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
    identify: Annotated[
        bool, Query(description="Read what answers on the open TCP ports of the given devices instead of scanning.")
    ] = False,
    udp: Annotated[
        bool, Query(description="Probe UDP ports (the shortlist, or all with full=true) instead of TCP.")
    ] = False,
    mode: Annotated[
        Literal["replace", "merge"],
        Query(description="replace: the scan result replaces the stored ports; merge: keep the ports found earlier."),
    ] = "replace",
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Queue a scan of the given known devices, or of all devices with usable IPs.

    With ``full=true`` (given devices only), every TCP port is probed instead of the configured shortlist, one device
    after the other; progress over all of them is reported in ``ports_done``/``ports_total``.
    """
    if full and not mac_address:
        raise HTTPException(status_code=422, detail="A full port scan needs the devices to scan (mac_address)")
    if identify:
        query = session.query(Device).filter(_NOT_MERGED)
        if mac_address:
            query = query.filter(Device.mac_address.in_(mac_address))
        return _queue_identify(query.all(), background_tasks)
    query = session.query(Device)
    query = query.filter(Device.mac_address.in_(mac_address)) if mac_address else query.filter(_NOT_MERGED)
    devices = query.all()
    if mac_address and not devices:
        raise HTTPException(status_code=404, detail=_DEVICE_NOT_FOUND)
    return _queue_port_scan(session, devices, full, background_tasks, merge=mode == "merge", udp=udp)


def _queue_identify(devices: list[Device], background_tasks: BackgroundTasks) -> dict[str, Any]:
    """Reserve the one job for reading what answers on the open TCP ports of the devices that have some."""
    from src.config import load_config

    targets = [
        (d.mac_address, d.ip_address)
        for d in devices
        if d.ip_address and (d.open_ports or d.open_udp_ports) and can_scan(d.ip_address)
    ]
    if not targets:
        raise HTTPException(status_code=422, detail="No devices with open ports to look at. Scan their ports first.")
    config = load_config()
    if _engine is None:
        raise HTTPException(status_code=503, detail="Database not initialized")
    try:
        status = _web_port_scan.reserve(len(targets), kind="identify")
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    background_tasks.add_task(_web_port_scan.run_identify, _engine, targets, config.port_scan, config.scan.gap_seconds)
    return status


def _queue_port_scan(
    session: Session,
    devices: list[Device],
    full: bool,
    background_tasks: BackgroundTasks,
    merge: bool = False,
    udp: bool = False,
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
        status = _web_port_scan.reserve(len(targets), full=full, udp=udp)
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if full:
        background_tasks.add_task(
            _web_port_scan.run_full, _engine, targets, settings, config.scan.gap_seconds, merge, udp
        )
        return status
    if udp:  # UDP scans are not retried after a restart
        background_tasks.add_task(_web_port_scan.run, _engine, targets, settings, config.scan.gap_seconds, merge, True)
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
    background_tasks.add_task(_web_port_scan.run, _engine, targets, settings, config.scan.gap_seconds, merge)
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
    if value == "/groups":
        return "/groups"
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
    confirmed: Annotated[bool, Form()] = False,
    _user: AuthUser = None,
) -> JSONResponse:
    """Inspect one known BLE device on demand. Only enrolled battery levels are retained.

    The operator confirms that they own the device or may inspect it, unless that is already remembered for it
    (or allowed by default). Confirming is remembered.
    """
    from src.ble_inspection import (
        InspectionBusyError,
        InspectionError,
        inspect_device,
        inspection_allowed,
        inspection_message,
    )

    if request.scope.get("synthetic_demo") or (_runtime_config and not _runtime_config.scan.ble_enabled):
        raise HTTPException(403, "BLE inspection is disabled.")
    device = session.query(Device).filter(_NOT_MERGED, Device.mac_address == mac_address).first()
    if device is None:
        raise HTTPException(404, _DEVICE_NOT_FOUND)
    if not confirmed and not inspection_allowed(device, _inspection_default()):
        raise HTTPException(422, "Confirm that you own this device or have permission to inspect it.")
    if device.device_type != "bluetooth" or not device.ble_metadata:
        raise HTTPException(422, "A BLE advertisement for this address is required.")
    try:
        services = await inspect_device(mac_address)
    except InspectionBusyError:
        raise HTTPException(409, "A BLE inspection is already running. Try again when it finishes.") from None
    except InspectionError as exc:
        raise HTTPException(503, inspection_message(exc)) from None
    session.refresh(device)
    if confirmed:
        device.inspection_allowed = True
    device_settings.store_battery(session, device, services)
    return JSONResponse({"services": services}, headers={"Cache-Control": "no-store"})


class InspectionPermission(BaseModel):
    """Whether the operator owns the device or may inspect it; null goes back to the configured default."""

    allowed: StrictBool | None


@v1.put("/devices/{mac_address}/inspection-permission", responses={404: {"description": "Device not found"}})
@limiter.limit("60/minute")
def set_inspection_permission(
    request: Request,
    mac_address: str,
    body: InspectionPermission,
    session: DbSession,
    _user: AuthUser = None,
) -> dict[str, bool | None]:
    """Remember (or forget) that this device may be inspected over Bluetooth."""
    device = session.query(Device).filter(_NOT_MERGED, Device.mac_address == mac_address).first()
    if device is None:
        raise HTTPException(404, _DEVICE_NOT_FOUND)
    device.inspection_allowed = body.allowed
    return {"allowed": body.allowed}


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
    status: Annotated[TrustStatusKey, Form(description="Device tag.")],
    selected: Annotated[bool | None, Form(description="Add or remove this tag. Omit to replace all tags.")] = None,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Update device tags. Selecting Not set resets the entire selection."""
    device = session.query(Device).filter_by(mac_address=mac_address).first()
    if device is None:
        raise HTTPException(status_code=404, detail=_DEVICE_NOT_FOUND)
    if selected is None or status == "not_set":
        device.tags = [status]
    elif selected:
        device.tags = [*device.tags, status]
    else:
        device.tags = [tag for tag in device.tags if tag != status]
    tags = device.tags
    device.keep_activity_time()
    session.commit()
    info = get_trust_status(tags[0])
    return {
        "mac_address": mac_address,
        "trust_status": info.key,
        "tags": tags,
        "labels": [get_trust_status(tag).label for tag in tags],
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
        "automatic_until": as_utc(watch.automatic_until).isoformat() if watch.automatic_until else None,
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
    watch.automatic_until = None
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


@v1.get("/nearby/test")
def nearby_test_status(_user: AuthUser = None) -> dict[str, Any]:
    """Progress and report of the current or most recent discovery test."""
    return nearby_test.status()


@v1.post("/nearby/test", status_code=202)
@limiter.limit("10/minute")
def start_nearby_test(
    request: Request,
    background_tasks: BackgroundTasks,
    bluetooth: Annotated[bool, Query(description="Also listen for Classic Bluetooth (Windows).")] = False,
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Listen for nearby devices once and report everything seen. Stores nothing."""
    if request.scope.get("synthetic_demo"):
        raise HTTPException(403, "Discovery tests are disabled in the demo.")
    if not nearby_test.reserve():
        raise HTTPException(409, "A discovery test is already running.")
    background_tasks.add_task(
        nearby_test.run,
        bluetooth=bluetooth,
        linux_interface=_notification_config().scan.linux_nearby_interface,
    )
    return nearby_test.status()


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
# Alerts (see src/events)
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
                "status": ", ".join(get_trust_status(key).label for key in device.tags if key != "not_set") or None,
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


class AlertPreview(BaseModel):
    options: dict[str, Any] = Field(default_factory=dict)
    days: int = Field(default=1, ge=1, le=30)


@v1.post("/alerts/events/{key}/preview")
@limiter.limit("6/minute")
def preview_alert(
    request: Request, key: str, update: AlertPreview, session: DbSession, _user: AuthUser = None
) -> dict[str, Any]:
    from src.events.preview import preview

    current = resolve(session, _known_alert(key))
    try:
        return preview(session, current, update.options, update.days)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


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
    through_id: Annotated[int | None, Form(ge=1, le=9223372036854775807)] = None,
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> dict[str, Any]:
    """Dismiss notifications so their toasts are not shown again."""
    query = session.query(Notification).filter(Notification.read_at.is_(None))
    # Do not dismiss newer alerts that arrived between the last poll and the click.
    if through_id is not None:
        query = query.filter(Notification.id <= through_id)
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
def upload_device_photo(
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

    first_chunk = photo.file.read(65536)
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

    previous = device.photo_path
    relative_url = f"/media/photos/{safe_filename}"
    committed = False
    created = False
    try:
        with dest.open("xb") as out_file:
            created = True
            bytes_written = 0
            chunk = first_chunk
            while chunk:
                bytes_written += len(chunk)
                if bytes_written > _MAX_PHOTO_BYTES:
                    raise HTTPException(status_code=413, detail="Photo exceeds 10 MB limit")
                out_file.write(chunk)
                chunk = photo.file.read(65536)
        device.photo_path = relative_url
        device.keep_activity_time()
        session.commit()
        committed = True
    finally:
        # Windows requires the handle to be closed before unlinking.
        if created and not committed:
            _remove_photo(dest)

    if previous and re.fullmatch(r"/media/photos/[0-9a-fA-F-]{36}\.(?:jpg|png|gif|webp)", previous):
        _remove_photo(_PHOTOS_DIR / Path(previous).name)
    return {"photo_url": relative_url}


def _remove_photo(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError:
        logger.warning("Could not remove a superseded or incomplete device photo.")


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
    rows = (
        session.query(Device.device_type, func.count(Device.id)).filter(_NOT_MERGED).group_by(Device.device_type).all()
    )
    type_counts = {row[0]: row[1] for row in rows}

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
def _dashboard_sorts(
    sort: Annotated[list[DashboardSort] | None, Query()] = None,
    order: Annotated[list[Literal["asc", "desc"]] | None, Query()] = None,
) -> dict[str, str]:
    """Pair repeated sort/order parameters, retaining the original single-column URLs."""
    keys = sort or ["recent"]
    directions = order or ["desc"] * len(keys)
    if len(keys) != len(directions) or len(set(keys)) != len(keys) or ("recent" in keys and len(keys) > 1):
        raise HTTPException(status_code=422, detail="Choose distinct sort columns with one direction each.")
    return {} if keys == ["recent"] else dict(zip(keys, directions, strict=True))


@app.get("/network-tools", response_class=HTMLResponse)
def network_tools_page(request: Request, session: DbSession, _user: UiAuthUser) -> HTMLResponse:
    return templates.TemplateResponse(request=request, name="network_tools.html", context=network_tools.review(session))


@v1.post("/network-tool")
@limiter.limit("90/minute")
def run_network_tool(
    request: Request,
    session: DbSession,
    _user: AuthUser,
    tool: Literal[
        "dns", "ping", "wake", "route", "redirect", "certificate", "headers", "watch", "activity", "stopwatch"
    ],
    host: str = "",
    device: int | None = None,
) -> dict[str, Any]:
    if not request.client or request.client.host not in {"127.0.0.1", "::1"}:
        raise HTTPException(403, "Run diagnostics from the collector computer")
    try:
        return network_tools.diagnose(session, tool, host, device)
    except (ValueError, OSError) as exc:
        raise HTTPException(400, "Check the address, network connection or system tool availability.") from exc


@app.get("/android", response_class=HTMLResponse)
def android_page(request: Request, _user: UiAuthUser = None) -> HTMLResponse:
    """Offer the local build and a temporary wireless transfer."""
    return templates.TemplateResponse(
        request=request,
        name="android.html",
        context={"available": android_share.APK.is_file(), "feed": android_share.share},
    )


@app.get("/android/NetSentry.apk", response_class=FileResponse)
def android_download(_user: UiAuthUser = None) -> FileResponse:
    """Download only the published Android package."""
    if not android_share.APK.is_file():
        raise HTTPException(404, "No Android build published")
    return FileResponse(
        android_share.APK,
        media_type=android_share.MIME,
        filename="NetSentry.apk",
        headers={"Cache-Control": "no-store"},
    )


@v1.post("/android-share")
async def share_android(request: Request, _user: AuthUser = None) -> dict[str, str]:
    """Rotate the download link or stop the APK listener."""
    if not request.client or request.client.host not in {"127.0.0.1", "::1"}:
        raise HTTPException(403, "Open the dashboard on the collector computer.")
    if request.query_params.get("stop") == "1":
        await android_share.share.stop_qr()
        return {}
    try:
        if request.query_params.get("updates") in {"on", "off"}:
            await android_share.share.set_updates(request.query_params["updates"] == "on")
            return {"host": android_share.share.host if android_share.share.updates else ""}
        return await android_share.share.start()
    except OSError as exc:
        raise HTTPException(503, "Check the APK, private network connection and port 8785.") from exc


@app.get("/", response_class=HTMLResponse)
def dashboard(
    request: Request,
    sorts: Annotated[dict[str, str], Depends(_dashboard_sorts)],
    page: Annotated[int, Query(ge=1)] = 1,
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
            ordering = "&" + sort_query(sorts) if sorts else ""
            return RedirectResponse(url=URL("/").replace(query=query + ordering), status_code=303)
    device_filter = DeviceFilter.from_params(request.query_params)
    saved = session.query(SavedFilter).order_by(func.lower(SavedFilter.name)).all()
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            **_dashboard_context(session, page, sorts, device_filter),
            "auth_enabled": is_auth_enabled(),
            "filter_options": filter_options(session),
            "saved_filters": saved,
            "current_saved": next((f for f in saved if f.query == device_filter.query_string()), None),
        },
    )


@v1.get("/devices-table", response_class=HTMLResponse)
def devices_table_fragment(
    request: Request,
    sorts: Annotated[dict[str, str], Depends(_dashboard_sorts)],
    page: Annotated[int, Query(ge=1)] = 1,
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
        context=_dashboard_context(
            session,
            page,
            sorts,
            DeviceFilter.from_params(request.query_params),
            restore=request.query_params.get("restore", ""),
        ),
    )


# ---------------------------------------------------------------------------
# Bulk actions on devices selected in the device table
# ---------------------------------------------------------------------------
BulkAction = Literal[
    "hide",
    "unhide",
    "delete",
    "port_scan",
    "full_port_scan",
    "udp_scan",
    "full_udp_scan",
    "identify_services",
    "ble_inspection",
    "inspection_allow",
    "inspection_ask",
    "merge_review",
]


class BulkRequest(BaseModel):
    """Devices by MAC address, or every device matching a device-table filter (its query string)."""

    action: BulkAction
    macs: list[Annotated[str, Field(max_length=17)]] = Field(default_factory=list, max_length=5000)
    filter: str | None = Field(default=None, max_length=2000)
    # Bluetooth inspection and allowing it: the operator owns the devices or may inspect them.
    confirmed: StrictBool = False
    # Port scans: whether the result replaces the stored open ports or is added to them.
    ports: Literal["replace", "merge"] = "replace"


def _bulk_devices(session: Session, body: BulkRequest) -> list[Device]:
    if body.filter is not None:
        query, latest = devices_with_latest(session)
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
    from src.ble_inspection import InspectionBusyError, inspection_allowed, inspection_job
    from src.device_removal import delete_devices, hide_devices, unhide_devices

    devices = _bulk_devices(session, body)
    if not devices:
        raise HTTPException(status_code=422, detail="No devices selected.")
    macs = [device.mac_address for device in devices]
    demo = bool(request.scope.get("synthetic_demo"))
    if body.action == "merge_review":
        from src.ble_lookalikes import MAX_LISTED

        bluetooth = {d.mac_address for d in devices if d.device_type == "bluetooth"}
        if not 2 <= len(bluetooth) <= MAX_LISTED:
            raise HTTPException(422, f"Select between 2 and {MAX_LISTED} Bluetooth records to compare.")
        ordered = dict.fromkeys(body.macs) if body.filter is None else sorted(bluetooth)
        return {"action": body.action, "macs": [mac for mac in ordered if mac in bluetooth]}
    if body.action in ("hide", "unhide", "delete"):
        if body.action == "hide":
            count = hide_devices(session, macs, datetime.now(UTC))
        elif body.action == "unhide":
            count = unhide_devices(session, macs)
        else:
            count = delete_devices(session, macs)
        session.commit()
        return {"action": body.action, "count": count}
    if body.action in ("inspection_allow", "inspection_ask"):
        allow = body.action == "inspection_allow"
        if allow and not body.confirmed:
            raise HTTPException(422, "Confirm that you own these devices or have permission to inspect them.")
        bluetooth_devices = [d for d in devices if d.device_type == "bluetooth"]
        if not bluetooth_devices:
            raise HTTPException(422, "None of the selected devices is a Bluetooth device.")
        for device in bluetooth_devices:
            device.inspection_allowed = allow
        session.commit()
        return {
            "action": body.action,
            "count": len(bluetooth_devices),
            "skipped": len(devices) - len(bluetooth_devices),
        }
    if body.action == "ble_inspection":
        if demo or (_runtime_config and not _runtime_config.scan.ble_enabled):
            raise HTTPException(403, "BLE inspection is disabled.")
        default = _inspection_default()
        candidates = [d for d in devices if d.device_type == "bluetooth" and d.ble_metadata]
        # Without a confirmation only the devices already allowed (remembered or by default) are read.
        permitted = candidates if body.confirmed else [d for d in candidates if inspection_allowed(d, default)]
        if not body.confirmed and not permitted:
            raise HTTPException(422, "Confirm that you own these devices or have permission to inspect them.")
        if not candidates:
            raise HTTPException(422, "None of the selected devices has a BLE advertisement to inspect.")
        if body.confirmed:
            for device in permitted:
                device.inspection_allowed = True
            session.commit()
        targets = [(d.mac_address, d.device_name or d.hostname or d.mac_address) for d in permitted]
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
        except InspectionBusyError:
            raise HTTPException(409, "A BLE inspection is already running. Try again when it finishes.") from None
        return {"action": body.action, "count": len(targets), "skipped": len(devices) - len(targets), "job": status}
    if demo:
        raise HTTPException(403, "Port scans are disabled in the demo.")
    if body.action == "identify_services":
        status = _queue_identify(devices, background_tasks)
        return {
            "action": body.action,
            "count": status["total"],
            "skipped": len(devices) - status["total"],
            "job": status,
        }
    status = _queue_port_scan(
        session,
        devices,
        body.action in ("full_port_scan", "full_udp_scan"),
        background_tasks,
        merge=body.ports == "merge",
        udp=body.action in ("udp_scan", "full_udp_scan"),
    )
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
    except InspectionError:
        raise HTTPException(404, "No current inspection for this browser.") from None
    return JSONResponse(job, headers={"Cache-Control": "no-store"})


# ---------------------------------------------------------------------------
# Device details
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
    if (
        device is None
        and mac_address != TRAFFIC_TOTAL
        and session.query(TrafficHour.subject).filter_by(subject=mac_address).first()
    ):
        # A router may count traffic for a client the scanner has never observed.
        name = (
            session.query(TrafficCounter.name)
            .filter(TrafficCounter.subject == mac_address, TrafficCounter.name.isnot(None))
            .order_by(TrafficCounter.at.desc())
            .limit(1)
            .scalar()
        )
        return templates.TemplateResponse(
            request=request,
            name="router_client.html",
            context={"device": {"mac_address": mac_address, "name": mac_label(mac_address, name)}},
        )
    if device is None:
        return HTMLResponse(content="<h1>Device not found</h1>", status_code=404)

    page_size = 20
    windows_query = (
        session.query(VisibilityWindow)
        .filter_by(mac_address=mac_address)
        .order_by(
            *(
                (*_ping_loss_order(VisibilityWindow, order), VisibilityWindow.id.asc())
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

        compare = request.query_params.get("compare")
        selection = None
        if compare is not None:
            selection = set(compare.split(","))
            if device.mac_address not in selection or not 2 <= len(selection) <= ble_lookalikes.MAX_LISTED:
                raise HTTPException(422, "Choose Bluetooth records from the device table again.")
        lookalikes = ble_lookalikes.find(session, device, selection)

    from src.ble_inspection import inspection_allowed

    return templates.TemplateResponse(
        request=request,
        name="device_detail.html",
        context={
            "device": device,
            "presence": evidence_context(device),
            **device_settings.policy_context(session, device),
            "ble_enabled": _runtime_config is None or _runtime_config.scan.ble_enabled,
            "inspection_allowed": inspection_allowed(device, _inspection_default()),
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
                (*_ping_loss_order(VisibilityWindow, order), VisibilityWindow.id.asc())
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
# Randomized-MAC merge candidates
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


_LAN_SIGNALS = {"IPv4 neighbour", "IPv6 neighbour", "Ping reply", "Ping sweep", "NetBIOS reply", "mDNS", "SSDP"}
_LAN_LABELS = {"recent": "Recent LAN", "past": "Past LAN", "none": "No LAN evidence"}


def _probe_lan(device: Device, cutoff: float) -> tuple[str, datetime | None]:
    data = device.observations or {}
    boxes = list(data.get("routers", {}).values())
    signals = [at for source, at in data.get("signals", {}).items() if source in _LAN_SIGNALS]
    latest = max([0, *signals, *(b.get("confirmed", 0) for b in boxes), *(b.get("measured", 0) for b in boxes)])
    if not latest:
        return ("past" if device.device_type == "network" or device.ip_address else "none"), None
    offline = bool(boxes) and all(b.get("online") is False and b.get("checked", 0) >= latest for b in boxes)
    state = "recent" if latest >= cutoff and not offline else "past"
    return state, datetime.fromtimestamp(latest, UTC)


def _probe_class(device: Device, info: dict[str, Any]) -> tuple[str, str]:
    if "Probe response" in info.get("frame_types", []):
        return "Access point", "High · sent a probe response"
    if info.get("ap_evidence") or device.device_type == "wifi_ap":
        return "Access point", "High · access point frames"
    if info.get("wps_type"):
        return str(info["wps_type"]), "Medium · self-reported WPS type"
    model = device.model or info.get("model_name")
    for value, source in ((model, "model"), (device.hostname, "hostname"), (device.device_name, "name")):
        category = categorize_device(device_name=value)
        if category != "unknown":
            return get_category_label(category), f"Medium · {source} suggests this type"
    if device.category and device.category != "unknown":
        return get_category_label(device.category), "Low · saved category"
    return "Wi-Fi client", "Device type uncertain · sent a request"


def _probe_identity(device: Device, info: dict[str, Any]) -> dict[str, Any]:
    mac = device.mac_address
    name = device.label or device.device_name or device.hostname or info.get("device_name")
    if name and name.casefold() in {mac.casefold(), "unknown", "unnamed device", "-"}:
        name = None
    tags = set(device.tags)
    recognized = any(get_trust_status(tag).tone in {"good", "work"} for tag in tags)
    known = device.is_whitelisted or recognized or bool(tags & {"guest", "neighbour", "public"})
    known = known or bool(name and name != device.ssid and "unknown" not in tags)
    private = is_randomized_mac(mac)
    vendor = info.get("manufacturer") or device.vendor
    if vendor and vendor.casefold() in {"unknown", "unknown vendor", "n/a", "-"}:
        vendor = None
    if not vendor and not private:
        vendor = (mac_label(mac) or "").removesuffix(f" · {mac}")
    model = device.model or info.get("model_name")
    role = "Access point" if info.get("ap_evidence") or device.device_type == "wifi_ap" else "Wi-Fi client"
    parts = dict.fromkeys(part for part in (name, vendor, model) if part)
    return {
        "mac": mac,
        "title": " · ".join(parts) or device.ssid or role,
        "private": private,
        "classification": _probe_class(device, info),
        "identity": "known" if known else "unknown",
    }


def _network_key(name: str) -> str:
    # Keep raw, potentially sensitive SSIDs out of URLs and request logs.
    return "net_" + hashlib.sha256(name.encode()).hexdigest()[:20]


def _probe_networks(rows: list[dict[str, Any]], rules: dict[str, str]) -> dict[str, Any]:
    """Snapshot the visible choices so new names inherit the future rule on refresh."""
    names = {name for row in rows for name in row["networks"]}
    names.discard("Any network")
    choices = {
        "net_future": "All future networks",
        _network_key("Any network"): "Any network",
        "net_missing": "No network recorded",
    }
    choices.update((_network_key(name), name) for name in sorted(names, key=lambda n: (n.casefold(), n)))
    future = rules.get("net_future", "ignore")
    for key in choices:
        rules.setdefault(key, future if key not in {"net_missing", _network_key("Any network")} else "ignore")
    return {
        "choices": choices,
        "rules": rules,
        "include": "include" in rules.values(),
        "suffix": "".join(f"&{key}={mode}" for key, mode in rules.items()) if set(rules.values()) != {"ignore"} else "",
    }


def _network_matches(names: list[str], filters: dict[str, Any]) -> bool:
    keys = [_network_key(name) for name in names] or ["net_missing"]
    modes = {filters["rules"][key] for key in keys}
    return "exclude" not in modes and (not filters["include"] or "include" in modes)


_DATA_RATE = re.compile(r"([0-9.]+) Mbps")
_LISTED_CAPABILITIES = 10


def _capability_key(name: str) -> str:
    return "cap_" + hashlib.sha256(name.encode()).hexdigest()[:20]


def _capability_columns(traits: list[str]) -> dict[str, Any]:
    """Named capabilities, and the many data rates summed up as one range."""
    rates = sorted(float(found[1]) for trait in traits if (found := _DATA_RATE.fullmatch(trait)))
    return {
        "capabilities": [trait for trait in traits if not _DATA_RATE.fullmatch(trait)],
        "rates": " to ".join(dict.fromkeys(f"{rate:g}" for rate in (rates[0], rates[-1]))) + " Mbps" if rates else "",
    }


def _capability_filter(rows: list[dict[str, Any]], rules: dict[str, str]) -> dict[str, Any]:
    """The most common capabilities to choose from, and those already chosen."""
    counts = Counter(name for row in rows for name in set(row["capabilities"]))
    ranked = sorted(counts, key=lambda name: (-counts[name], name))
    choices = {
        _capability_key(name): (name, counts[name])
        for index, name in enumerate(ranked)
        if index < _LISTED_CAPABILITIES or _capability_key(name) in rules
    }
    active = {key: mode for key, mode in rules.items() if mode != "ignore"}
    return {
        "choices": choices,
        "rules": rules,
        "include": {key for key, mode in active.items() if mode == "include"},
        "exclude": {key for key, mode in active.items() if mode == "exclude"},
        "suffix": "".join(f"&{key}={mode}" for key, mode in active.items()),
    }


def _capability_matches(names: list[str], filters: dict[str, Any]) -> bool:
    keys = {_capability_key(name) for name in names}
    modes = {filters["rules"].get(key) for key in keys}
    if "exclude" in modes or (len(keys) == 1 and "exclude_only" in modes):
        return False
    required = filters["include"] or "include_only" in filters["rules"].values()
    return not required or "include" in modes or (len(keys) == 1 and "include_only" in modes)


def _probe_page(
    session: Session,
    number: int,
    identity: str,
    network: str,
    rules: dict[str, str],
    capability_rules: dict[str, str],
) -> dict[str, Any]:
    rows = []
    cutoff = (datetime.now(UTC) - timedelta(minutes=5)).timestamp()
    records = session.query(Device).filter(Device.wifi_metadata.isnot(None))
    for device in records:
        info = load_metadata(device.wifi_metadata)
        lan, seen = _probe_lan(device, cutoff)
        sender = _probe_identity(device, info)
        for key, label in (("probe_request", "Probe request"), ("probe_response", "Probe response")):
            sample = info.get(key, {})
            types = info.get("frame_types", [])
            if not sample and label not in types and key not in types:
                continue
            networks = sample.get("networks", [])
            if not sample and key == "probe_request":
                networks = (["Any network"] if info.get("wildcard_probe") else []) + info.get("probed_ssids", [])
            rows.append(
                {
                    **sender,
                    "lan": _LAN_LABELS[lan],
                    "lan_key": lan,
                    "seen": seen,
                    "label": label,
                    "at": datetime.fromisoformat(sample["at"]) if sample else None,
                    "networks": networks,
                    **_capability_columns(sample.get("traits", info.get("capabilities", []))),
                    "count": sample.get("count"),
                    "signal": sample.get("signal"),
                    "channel": sample.get("channel"),
                }
            )
    filters = _probe_networks(rows, rules)
    capabilities = _capability_filter(rows, capability_rules)
    rows = [
        row
        for row in rows
        if identity in ("all", row["identity"])
        and (network in ("all", row["lan_key"]) or (network == "seen" and row["lan_key"] != "none"))
        and _network_matches(row["networks"], filters)
        and _capability_matches(row["capabilities"], capabilities)
    ]
    rows.sort(key=lambda row: (row["at"].timestamp() if row["at"] else 0, row["mac"]), reverse=True)
    pages = max(1, (len(rows) + 49) // 50)
    number = min(number, pages)
    return {
        "rows": rows[(number - 1) * 50 : number * 50],
        "total": len(rows),
        "page": number,
        "pages": pages,
        "identity": identity,
        "network": network,
        "labels": _LAN_LABELS,
        "ssids": filters,
        "capabilities": capabilities,
    }


@app.get("/nearby", response_class=HTMLResponse)
def nearby_devices_page(
    request: Request,
    session: DbSession,
    page: int = Query(default=1, ge=1),
    probe_page: int = Query(default=1, ge=1),
    before: int = Query(default=0, ge=0),
    recognition: Literal["all", "known", "unknown"] = "all",
    lan: Literal["all", "seen", "recent", "past", "none"] = "all",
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
            "probes": _probe_page(
                session,
                probe_page,
                recognition,
                lan,
                {
                    key: value
                    for key, value in request.query_params.items()
                    if re.fullmatch(r"net_(?:future|missing|[a-f0-9]{20})", key)
                    and value in {"include", "exclude", "ignore"}
                },
                {
                    key: value
                    for key, value in request.query_params.items()
                    if re.fullmatch(r"cap_[a-f0-9]{20}", key)
                    and value in {"include", "exclude", "include_only", "exclude_only", "ignore"}
                },
            ),
            "radio": probe_history(session, before),
            "devices": devices,
            "latest": latest,
            "windows_host": windows_host(),
            "linux_host": platform.system() == "Linux" and not windows_host(),
            "windows_nearby": _notification_config().scan.windows_nearby_enabled,
            "bluetooth_enabled": _notification_config().scan.bluetooth_enabled,
            "linux_nearby": _notification_config().scan.linux_nearby_enabled,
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


def _group_view(group: DeviceGroup) -> dict[str, Any]:
    keys, topic = decode_channels(group.channels)
    state = group.state or {}
    status = "not checked yet"
    if state.get("active") is not None:
        here = sum(not member["away"] for member in state["members"].values())
        status = f"{'TRUE' if state['active'] else 'false'} · {here} of {len(state['members'])} here"
    columns = {column.name: getattr(group, column.name) for column in DeviceGroup.__table__.columns}
    return {**columns, "channel_keys": keys, "ntfy_topic": topic or "", "status": status}


@app.get("/groups", response_class=HTMLResponse)
def groups_page(request: Request, session: DbSession, _user: UiAuthUser = None) -> HTMLResponse:
    """Presence rules over groups of devices."""
    devices = session.query(Device).filter(Device.merged_into.is_(None), Device.device_type != "wifi_ap")
    return templates.TemplateResponse(
        request=request,
        name="groups.html",
        context={
            "groups": [_group_view(group) for group in session.query(DeviceGroup).order_by(DeviceGroup.name)],
            "devices": [
                (
                    d.mac_address,
                    device_display_name(d, d.mac_address),
                    d.vendor or "",
                    [get_trust_status(key).label for key in d.tags if key != "not_set"],
                )
                for d in devices
            ],
            "rules": device_groups.RULES,
            "mqtt_enabled": _notification_config().mqtt.enabled,
            **_nearby_form_context(None),
        },
    )


@v1.get("/groups/member-changes")
def group_member_changes(
    session: DbSession, _user: AuthUser, minutes: Annotated[int, Query(ge=1, le=1440)], days: Literal["1", "7"] = "7"
) -> dict[str, int]:
    return device_groups.member_changes(session, datetime.now(UTC), int(days), minutes)


class GroupForm(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    members: list[str] = Field(min_length=1, max_length=100)
    rule: Literal["any", "all", "none", "at_least", "majority"]
    at_least: int = Field(default=2, ge=1, le=100)
    away_after_minutes: int = Field(default=15, ge=1, le=1440)
    notify_on: bool = False
    notify_off: bool = False
    cooldown_minutes: int = Field(default=0, ge=0, le=1440)
    channels: list[str] = []
    ntfy_topic: str | None = Field(default=None, max_length=64)
    timezone: str | None = Field(default=None, max_length=64)


def _save_group(session: Session, group: DeviceGroup, form: GroupForm) -> dict[str, Any]:
    members = list(dict.fromkeys(form.members))
    if session.query(Device).filter(Device.mac_address.in_(members)).count() != len(members):
        raise HTTPException(status_code=422, detail="A chosen device no longer exists; reload the page")
    if form.rule == "at_least" and form.at_least > len(members):
        raise HTTPException(status_code=422, detail="N is larger than the number of chosen devices")
    spec = _channel_spec(form.channels, form.ntfy_topic)
    # A changed rule starts from the current state, without notifying.
    if (group.rule, group.at_least, group.members) != (form.rule, form.at_least, members):
        group.state = None
    group.name = form.name.strip()
    group.members, group.rule, group.at_least = members, form.rule, form.at_least
    group.away_after_minutes, group.cooldown_minutes = form.away_after_minutes, form.cooldown_minutes
    group.notify_on, group.notify_off = form.notify_on, form.notify_off
    group.channels = spec
    group.timezone = valid_timezone(form.timezone) or group.timezone
    session.add(group)
    session.commit()
    return {"id": group.id}


def _group_or_404(session: Session, group_id: int) -> DeviceGroup:
    group = session.get(DeviceGroup, group_id)
    if group is None:
        raise HTTPException(status_code=404, detail="Group not found")
    return group


@v1.post("/groups")
@limiter.limit("60/minute")
def create_group(
    request: Request, form: Annotated[GroupForm, Form()], session: DbSession, _user: AuthUser = None
) -> dict[str, Any]:
    """Add a device group."""
    return _save_group(session, DeviceGroup(), form)


@v1.put("/groups/{group_id}", responses={404: {"description": "Group not found"}})
@limiter.limit("60/minute")
def update_group(
    request: Request, group_id: int, form: Annotated[GroupForm, Form()], session: DbSession, _user: AuthUser = None
) -> dict[str, Any]:
    """Change a device group."""
    return _save_group(session, _group_or_404(session, group_id), form)


@v1.delete("/groups/{group_id}", responses={404: {"description": "Group not found"}})
@limiter.limit("60/minute")
def delete_group(request: Request, group_id: int, session: DbSession, _user: AuthUser = None) -> dict[str, Any]:
    """Delete a device group and remove its sensor from Home Assistant."""
    session.delete(_group_or_404(session, group_id))
    session.commit()
    config = _notification_config()
    topic = device_groups.discovery_topic(config, group_id)
    device_groups.publish(config, [{"topic": topic, "payload": "", "qos": 1, "retain": True}])
    return {"deleted": group_id}


@v1.post("/groups/{group_id}/test", responses={404: {"description": "Group not found"}})
@limiter.limit("20/minute")
def send_group_test(request: Request, group_id: int, session: DbSession, _user: AuthUser = None) -> dict[str, Any]:
    """Send a sample notification to the group's saved channels."""
    group = _group_or_404(session, group_id)
    batch = NotificationBatch(session, datetime.now(UTC))
    batch.add(
        device_groups.GROUP_TEST,
        f"Test notification for {group.name}",
        "Real notifications for this group arrive this way.",
        channels=group.channels,
        timezone=group.timezone,
    )
    session.flush()
    notification = batch.created[0]
    results = deliver(outgoing(notification), _notification_config())
    notification.delivery = format_results(results)
    session.commit()
    return {"results": results}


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
    if not (config.scan.windows_nearby_enabled or config.scan.linux_nearby_enabled):
        message = "Nearby discovery is off. Enable scan.windows_nearby_enabled or scan.linux_nearby_enabled."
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
        if row.key == ARP_SPOOFING and row.subject.startswith("gateway|") and data.get("mac"):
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
            "temporary_watches": (
                session.query(Device, PresenceWatch.automatic_until)
                .join(PresenceWatch, PresenceWatch.mac_address == Device.mac_address)
                .filter(Device.merged_into.is_(None), PresenceWatch.automatic_until > as_naive_utc(datetime.now(UTC)))
                .order_by(PresenceWatch.automatic_until)
                .all()
            ),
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


def _connectivity_context(session: Session) -> dict[str, Any]:
    from src.connectivity import snapshot

    return {
        "monitor": snapshot(session, datetime.now(UTC).replace(tzinfo=None)),
        "monitor_enabled": bool(_runtime_config and _runtime_config.scan.connectivity_enabled),
    }


@v1.get("/internet/quality")
def internet_quality(
    request: Request,
    session: DbSession,
    hours: int = 24,
    start: datetime | None = None,
    end: datetime | None = None,
    _user: AuthUser = None,
) -> dict[str, Any]:
    from src.adapters import adapters
    from src.link_quality import report

    now = datetime.now(UTC)
    if hours not in (1, 24, 168, 720) or (start is None) != (end is None):
        raise HTTPException(422, "Choose a preset or both start and end times.")
    if start is None or end is None:
        end = now
        start = end - timedelta(hours=hours)
    if start.tzinfo is None or end.tzinfo is None or not timedelta(0) < end - start <= timedelta(days=90):
        raise HTTPException(422, "Use a time zone and a positive range up to 90 days.")
    data = report(session, start.astimezone(UTC).replace(tzinfo=None), end.astimezone(UTC).replace(tzinfo=None))
    data["adapters"] = [] if request.scope.get("synthetic_demo") else adapters()
    return data


@app.get("/internet/connectivity", response_class=HTMLResponse)
def connectivity_panel(request: Request, session: DbSession, _user: UiAuthUser = None) -> HTMLResponse:
    return templates.TemplateResponse(request=request, name="connectivity.html", context=_connectivity_context(session))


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
            **_connectivity_context(session),
            "routers": history.routers(session),
            "configured": bool(router_types),
            "router_types": router_types,
            "vpn": device_settings.vpn_status(session),
            "enabled": bool(config and config.router_history.enabled),
        },
    )


@app.get("/operations", response_class=HTMLResponse)
def operations_page(request: Request, _user: UiAuthUser = None, partial: bool = False) -> HTMLResponse:
    return templates.TemplateResponse(
        request=request,
        name="operations_body.html" if partial else "operations.html",
        context={"ops": operations_routes.report(request)},
        headers={"Cache-Control": "no-store"},
    )


@app.get("/statistics", response_class=HTMLResponse)
def statistics_page(request: Request, _user: UiAuthUser = None) -> HTMLResponse:
    """Charts across all devices: presence, connection quality, Wi-Fi roaming, traffic and the scanner."""
    return templates.TemplateResponse(request=request, name="statistics.html", context={})


@app.get("/radio", response_class=HTMLResponse)
def radio_diagnostics_page(
    request: Request,
    session: DbSession,
    _user: UiAuthUser = None,
    page: Annotated[int, Query(ge=1)] = 1,
    through: Annotated[int | None, Query(ge=1, le=2**63 - 1)] = None,
    minutes: Annotated[int, Query(ge=1, le=2160 * 60)] = 60,
) -> HTMLResponse:
    """Show observed capture indicators separately from router-reported radar events."""
    size = 25
    through = through or session.query(func.max(RadioCapture.id)).scalar() or 0
    end = datetime.now(UTC)
    since = end - timedelta(minutes=minutes)
    in_period = RadioCapture.started_at >= since.replace(tzinfo=None)
    query = session.query(RadioCapture).filter(RadioCapture.id <= through, in_period)
    total = query.count()
    pages = max(1, (total + size - 1) // size)
    page = min(page, pages)
    captures = (
        query.order_by(RadioCapture.started_at.desc(), RadioCapture.id.desc())
        .offset((page - 1) * size)
        .limit(size)
        .all()
    )
    events = session.query(RadioEvent).order_by(RadioEvent.imported_at.desc(), RadioEvent.id.desc()).limit(100).all()
    return templates.TemplateResponse(
        request=request,
        name="radio.html",
        context={
            "captures": captures,
            "events": events,
            "series": {
                **capture_series(
                    session.query(*RadioCapture.__table__.columns).filter(in_period).yield_per(5000), minutes
                ),
                "start": since.isoformat(),
                "end": end.isoformat(),
            },
            "minutes": minutes,
            "page": page,
            "pages": pages,
            "total": total,
            "through": through,
        },
    )


@app.get("/security", response_class=HTMLResponse)
def security_page(request: Request, session: DbSession, _user: UiAuthUser) -> HTMLResponse:
    from src.events.arp import history
    from src.events.security import dashboard

    return templates.TemplateResponse(
        request=request,
        name="security.html",
        context={
            **dashboard(session),
            "arp_history": history(session),
            "arp_enabled": general_setting(session)[0] and resolve(session, ARP_SPOOFING).enabled,
        },
    )


# Register all v1 routes with the app
v1.include_router(device_settings.router)
v1.include_router(history_routes.router)
v1.include_router(filter_routes.router)
v1.include_router(security_routes.router)
v1.include_router(operations_routes.router)
app.include_router(v1)
