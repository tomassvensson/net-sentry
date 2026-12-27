"""Read the syslog preview and import security and radio events."""

import json
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Form, HTTPException, Query, Request
from starlette.responses import Response as StarletteResponse

from src.radio_diagnostics import import_radar_events
from src.web_dependencies import AuthUser, DbSession, limiter

router = APIRouter()


@router.get("/security/syslog")
def security_syslog(
    request: Request, _user: AuthUser = None, after: Annotated[str, Query(max_length=32)] = ""
) -> StarletteResponse:
    import gzip

    from src.security_feed import updates

    rows, capacity, resumed = updates(after)
    headers = {
        "Cache-Control": "no-store",
        "Vary": "Accept-Encoding",
        "X-Syslog-Capacity": str(capacity),
        "X-Syslog-Resumed": "1" if resumed else "0",
    }
    body = json.dumps(rows, separators=(",", ":")).encode()
    if len(body) > 4096 and "gzip" in request.headers.get("accept-encoding", "").lower().replace(" ", "").split(","):
        body = gzip.compress(body, compresslevel=1)
        headers["Content-Encoding"] = "gzip"
    return StarletteResponse(body, media_type="application/json", headers=headers)


@router.post("/security/import")
@limiter.limit("5/minute")
def import_security(
    request: Request,
    session: DbSession,
    log_text: Annotated[str, Form(max_length=200000)],
    source: Annotated[str, Form(max_length=32)],
    _user: AuthUser = None,
) -> dict[str, int]:
    from src.events.security import import_log

    if source not in ("AiProtection", "ASUS", "Synology") or len(log_text.splitlines()) > 2000:
        raise HTTPException(422, "Choose a supported source and up to 2,000 lines")
    return {"imported": import_log(session, source, log_text, datetime.now(UTC))}


@router.post("/radio/events/import")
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
