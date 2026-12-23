"""Reconcile partial router firmware readings for alerts and historical displays."""

from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from src.models import LineSample


def observe(state: dict[str, Any], value: str | None) -> bool:
    """Keep the most detailed baseline. Confirm a change only on its second consecutive poll."""
    version = (value or "").strip()
    current = state.get("firmware")
    pending = state.pop("pending_firmware", None)
    if not version or version == current:
        return False
    if not current or version.startswith(current + "."):
        state["firmware"] = version
        return False
    if current.startswith(version + "."):
        return False
    if version != pending:
        state["pending_firmware"] = version
        return False
    state["firmware"] = version
    return True


def history(session: Session, router: str | None = None, until: datetime | None = None) -> dict[str, dict[str, Any]]:
    """Replay raw readings, including older observations saved before confirmation was introduced."""
    rows = session.query(LineSample.router, LineSample.firmware, LineSample.at)
    if router is not None:
        rows = rows.filter(LineSample.router == router)
    if until is not None:
        rows = rows.filter(LineSample.at <= until)
    states: dict[str, dict[str, Any]] = {}
    result: dict[str, dict[str, Any]] = {}
    for name, value, at in rows.order_by(LineSample.router, LineSample.at, LineSample.id).yield_per(1000):
        state = states.setdefault(name, {})
        previous = state.get("firmware")
        changed = observe(state, value)
        if not value or state.get("firmware") != value:
            continue
        item = result.setdefault(name, {"router": name, "previous": None})
        if changed:
            item["previous"] = previous
        item.update(version=value, at=at)
    return result
