"""Authenticated operational status, independent of the liveness endpoint."""

import sys
import time
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Request, Response
from sqlalchemy.exc import SQLAlchemyError

from src import security_feed
from src.config import AppConfig
from src.database import get_session
from src.operations import STREAMS, Monitor, monitor
from src.operations_report import rollup
from src.web_dependencies import AuthUser

router = APIRouter()


def age(now: float, timestamp: float | None) -> str:
    if timestamp is None:
        return "—"
    seconds = max(0, int(now - timestamp))
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m {seconds % 60}s"
    return f"{seconds // 3600}h {seconds // 60 % 60}m"


def _status(info: dict[str, Any], elapsed: float, limit: int | None, disabled: bool) -> tuple[str, str]:
    if disabled:
        return "Off", "muted"
    if info.get("failed", 0) > info.get("ok", 0):
        return ("Retrying" if info.get("pending") else "Failed"), "danger"
    if info.get("pending"):
        return "Pending", "review"
    if limit is not None and elapsed > limit:
        return "Overdue", "review"
    if info.get("ok"):
        return "Saved", "ok"
    return ("Waiting" if limit else "Idle"), "muted"


def _streams(live: dict[str, Any], now: float, config: AppConfig, receiver: str) -> list[dict[str, Any]]:
    scan = config.scan
    cycle = max(180, 3 * scan.interval_seconds)
    limits = {
        "connectivity": 25,
        "radio": 3 * config.monitor_mode.capture_duration_seconds + 15,
        "nearby": 150,
        "observations": cycle,
        "history": cycle,
        "notifications": 120,
    }
    enabled = {
        "radio": scan.monitor_mode_enabled,
        "connectivity": scan.connectivity_enabled,
        "nearby": scan.windows_nearby_enabled and sys.platform == "win32",
        "syslog": bool(receiver),
    }
    rows = []
    for key, name in STREAMS.items():
        info = live["streams"][key]
        elapsed = now - info.get("ok", live["started"])
        disabled = not enabled.get(key, True) and not info
        status, tone = _status(info, elapsed, limits.get(key), disabled)
        if key == "syslog" and receiver.startswith("Cannot bind"):
            status, tone = "Bind failed", "danger"
        if status == "Saved" and key in ("delivery", "notifications"):
            status = "Sent" if key == "delivery" else "Checked"
        rows.append(
            {
                "name": name,
                "status": status,
                "tone": tone,
                "key": key,
                "success_at": info.get("ok"),
                "success_age": age(now, info.get("ok")),
                "failures": live["counts"].get(f"{key}_failed", 0),
                "pending": info.get("pending", 0) if key in ("connectivity", "syslog", "delivery") else None,
                "oldest": info.get("oldest"),
                "waiting": age(now, info.get("oldest")),
            }
        )
    return rows


def report(request: Request) -> dict[str, Any]:
    now = time.time()
    demo = bool(request.scope.get("synthetic_demo"))
    state = request.app.state
    live = (Monitor() if demo else monitor).live()
    config = AppConfig() if demo else getattr(state, "runtime_config", None) or AppConfig()
    receiver = "" if demo else security_feed.status().get("Receiver", "")
    history = None
    engine = getattr(state, "engine", None)
    if engine is not None:
        try:
            with get_session(engine) as session:
                history = rollup(session, datetime.fromtimestamp(now, UTC).replace(tzinfo=None))
        except SQLAlchemyError:
            # Preserve the in-memory counters even if a database read fails.
            history = None
    rows = _streams(live, now, config, receiver)
    latest = history["last_cycle"] if history else None
    return {
        "updated": datetime.fromtimestamp(now, UTC).strftime("%H:%M:%S UTC"),
        "uptime": age(now, live["started"]),
        "active": live["active"],
        "elapsed": live["elapsed"],
        "history": history,
        "cycle_age": age(now, latest),
        "stale": latest is not None and now - latest > max(180, 3 * config.scan.interval_seconds),
        "streams": rows,
        "pending": sum(row["pending"] or 0 for row in rows),
        "locks": live["counts"].get("locks", 0),
        "log_errors": live["counts"].get("log_errors", 0),
        "dropped": live["counts"].get("dropped", 0),
    }


@router.get("/operations")
def operations(request: Request, response: Response, _user: AuthUser = None) -> dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    return report(request)
