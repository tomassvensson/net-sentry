"""Which devices a FRITZ!Box prioritizes, from its host list.

``X_AVM-DE_Priority`` is the real-time priority set for a device. ``X_AVM-DE_TrafficPrioritizationActive``
says since when a device is prioritized right now, and ``X_AVM-DE_TrafficPrioritizationList`` has the periods
of the last 24 hours. Times are UTC. The list comes as child elements or as escaped XML, and its entries are
not always inside a ``History`` element, so entries are taken wherever they are in it.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from src.oui_lookup import normalize_mac
from src.routers import RouterError, fritzbox

if TYPE_CHECKING:
    from xml.etree import ElementTree as ET

    from src.config import RouterConfig


@dataclass(frozen=True)
class DevicePriority:
    """One device's prioritization right now and in the last 24 hours."""

    mac: str
    name: str | None = None
    rule: bool | None = None  # None = not reported
    since: datetime | None = None
    active_reported: bool = False
    periods: tuple[tuple[datetime, datetime], ...] = ()


def moment(value: str | None) -> datetime | None:
    """A time as naive UTC; None for the "never" values of 1970 and 0001."""
    try:
        parsed = datetime.fromisoformat((value or "").strip())
    except ValueError:
        return None
    if parsed.year <= 1970:
        return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(UTC).replace(tzinfo=None)
    return parsed.replace(microsecond=0)


def _past_periods(router: RouterConfig, element: ET.Element) -> tuple[tuple[datetime, datetime], ...]:
    root = element
    text = (element.text or "").strip()
    if not len(element) and text.startswith("<"):
        try:
            root = fritzbox._parse_xml(router, f"<list>{text}</list>".encode())
        except RouterError:
            return ()
    found = set()
    for entry in root.iter():
        if fritzbox._local(entry.tag) != "HistoryEntry":
            continue
        fields = {fritzbox._local(child.tag): child.text for child in entry}
        start, end = moment(fields.get("Start")), moment(fields.get("End"))
        if start and end and end > start:
            found.add((start, end))
    return tuple(sorted(found))


def priorities_from_hosts(router: RouterConfig, items: list[ET.Element]) -> list[DevicePriority] | None:
    """Every device's prioritization; None if this firmware does not report it."""
    result = []
    reported = False
    for item in items:
        fields = {fritzbox._local(child.tag): child for child in item}
        flag = fields.get("X_AVM-DE_Priority")
        active = fields.get("X_AVM-DE_TrafficPrioritizationActive")
        listed = fields.get("X_AVM-DE_TrafficPrioritizationList")
        if flag is None and active is None and listed is None:
            continue
        reported = True
        try:
            mac = normalize_mac((fields["MACAddress"].text or "").strip())
        except (KeyError, ValueError):
            continue
        host_name = fields.get("HostName")
        flag_value = (flag.text or "").strip() if flag is not None else ""
        result.append(
            DevicePriority(
                mac=mac,
                name=((host_name.text or "").strip()[:80] or None) if host_name is not None else None,
                rule=flag_value == "1" if flag_value in ("0", "1") else None,
                since=moment(active.text) if active is not None else None,
                active_reported=active is not None,
                periods=_past_periods(router, listed) if listed is not None else (),
            )
        )
    return result if reported else None
