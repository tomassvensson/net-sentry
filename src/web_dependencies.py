"""Common request dependencies and shared API rate limits."""

from collections.abc import Generator
from typing import Annotated

from fastapi import (
    Depends,
    Request,
)
from fastapi import Path as PathParam
from slowapi import Limiter
from slowapi.util import get_remote_address
from sqlalchemy.orm import Session

from src.auth import (
    require_auth,
    require_ui_auth,
)
from src.database import get_session


def get_db(request: Request) -> Generator[Session]:
    """Dependency: provide a database session."""
    engine = request.app.state.engine
    if engine is None:
        raise RuntimeError("Database not initialized")
    with get_session(engine) as session:
        yield session


# Reusable dependency type aliases (Annotated pattern — FastAPI best practice)
DbSession = Annotated[Session, Depends(get_db)]
AuthUser = Annotated[str | None, Depends(require_auth)]
NearbyIdentity = Annotated[str, PathParam(pattern=r"^[0-9a-f]{64}$")]
UiAuthUser = Annotated[str | None, Depends(require_ui_auth)]


limiter = Limiter(key_func=get_remote_address)


_DEVICE_NOT_FOUND = "Device not found"
