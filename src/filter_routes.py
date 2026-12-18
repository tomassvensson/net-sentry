"""Saved dashboard filter endpoints."""

from typing import Any

from fastapi import (
    APIRouter,
    HTTPException,
    Request,
)
from pydantic import BaseModel, Field, StrictBool
from sqlalchemy import func
from sqlalchemy.orm import Session

from src.device_filter import DeviceFilter
from src.models import (
    SavedFilter,
)
from src.web_dependencies import AuthUser, DbSession, limiter

router = APIRouter()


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


@router.get("/filters")
def list_saved_filters(
    session: DbSession = None,  # type: ignore[assignment]
    _user: AuthUser = None,
) -> list[dict[str, Any]]:
    """The saved filters of the device table, by name."""
    return [_serialize_filter(f) for f in session.query(SavedFilter).order_by(func.lower(SavedFilter.name))]


@router.post("/filters", responses={422: {"description": "Empty name or filter"}})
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


@router.patch("/filters/{filter_id}", responses={404: {"description": "Filter not found"}})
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


@router.delete("/filters/{filter_id}", responses={404: {"description": "Filter not found"}})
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
