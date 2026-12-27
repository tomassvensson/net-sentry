"""One indexed latest-window lookup per device in a single database round trip."""

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, aliased

from src.models import Device, VisibilityWindow


def devices_with_latest(session: Session, *, include_merged: bool = False) -> tuple[Any, Any]:
    """Devices, each with its latest visibility window (or None)."""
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
    if not include_merged:
        query = query.filter(Device.merged_into.is_(None))
    return query, latest
