"""Combine identification evidence from many sources into a device's name, OS, model and category.

Devices with private (randomized) MAC addresses have no manufacturer prefix, so other sources have to
identify them: the router's client list, DHCP requests, DNS, mDNS, LLMNR, NetBIOS, WS-Discovery, open
ports and the ping TTL. Each source reports an :class:`Evidence`. Evidence is stored per device and source
(``Device.identity``, JSON) so a name learned once — e.g. from a DHCP request when the device joined — is
kept after the source goes quiet, and the device page can show where each detail came from.
"""

from __future__ import annotations

import json
import logging
from dataclasses import asdict, dataclass, fields
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from src.models import Device

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Evidence:
    """What one source says about one device. Empty fields mean "no opinion"."""

    source: str  # a key of SOURCE_LABELS
    name: str | None = None
    os: str | None = None  # e.g. "Android 14", "iOS/iPadOS", "Windows"
    model: str | None = None  # e.g. "iPhone15,2", "FRITZ!Repeater 6000"
    vendor: str | None = None  # manufacturer, when the source knows it
    category: str | None = None  # a src.categorizer CATEGORY_* value
    detail: str | None = None  # short human-readable explanation, e.g. "open port 62078 (iPhone sync)"


SOURCE_LABELS: dict[str, str] = {
    "ha": "Home Assistant",
    "router": "Router client list",
    "wsd": "WS-Discovery",
    "mdns": "mDNS (asked directly)",
    "dhcp": "DHCP request",
    "netbios": "NetBIOS",
    "llmnr": "LLMNR",
    "dns": "Reverse DNS",
    "ports": "Open TCP ports",
    "ttl": "Ping TTL",
}
# Most trusted first. Names a person typed (Home Assistant, router nicknames) beat names devices report.
NAME_PRIORITY = ("ha", "router", "wsd", "mdns", "dhcp", "netbios", "llmnr", "dns")
OS_PRIORITY = ("mdns", "wsd", "dhcp", "router", "ports", "ttl")
MODEL_PRIORITY = ("mdns", "wsd", "router", "dhcp", "ports")
VENDOR_PRIORITY = ("wsd", "router", "mdns", "dhcp", "ports")
CATEGORY_PRIORITY = ("wsd", "mdns", "ports", "router", "dhcp")
_FIELDS = ("name", "os", "model", "vendor", "category", "detail")
_MAX_TEXT = 200


@dataclass(frozen=True)
class Identity:
    """The combined view: best value per field, and the evidence it came from."""

    name: str | None
    os: str | None
    model: str | None
    vendor: str | None
    category: str | None
    sources: dict[str, dict[str, Any]]


def _clean(value: object) -> str | None:
    """Trimmed printable text, or None; device-reported strings are untrusted and may be long."""
    if value is None:
        return None
    text = "".join(ch for ch in str(value) if ch.isprintable()).strip()
    return text[:_MAX_TEXT] or None


def load(raw: str | None) -> dict[str, dict[str, Any]]:
    """Stored evidence by source; tolerates empty or malformed JSON."""
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except ValueError:
        return {}
    if not isinstance(data, dict):
        return {}
    return {key: value for key, value in data.items() if key in SOURCE_LABELS and isinstance(value, dict)}


def merge(stored: dict[str, dict[str, Any]], evidence: list[Evidence], now: datetime) -> dict[str, dict[str, Any]]:
    """Replace each reporting source's entry with its new evidence; keep other sources' older entries."""
    merged = dict(stored)
    for item in evidence:
        if item.source not in SOURCE_LABELS:
            logger.debug("Ignoring evidence from unknown source %r", item.source)
            continue
        values = {key: _clean(getattr(item, key)) for key in _FIELDS}
        if not any(values.values()):
            continue
        entry = {key: value for key, value in values.items() if value}
        entry["seen"] = now.astimezone(UTC).replace(microsecond=0).isoformat()
        merged[item.source] = entry
    return merged


def _first(sources: dict[str, dict[str, Any]], key: str, priority: tuple[str, ...]) -> str | None:
    for source in priority:
        value = sources.get(source, {}).get(key)
        if value:
            return str(value)
    return None


def combine(sources: dict[str, dict[str, Any]]) -> Identity:
    """Pick the best name, OS, model, vendor and category from stored evidence."""
    return Identity(
        name=_first(sources, "name", NAME_PRIORITY),
        os=_first(sources, "os", OS_PRIORITY),
        model=_first(sources, "model", MODEL_PRIORITY),
        vendor=_first(sources, "vendor", VENDOR_PRIORITY),
        category=_first(sources, "category", CATEGORY_PRIORITY),
        sources=sources,
    )


def apply(
    device: Device, evidence: list[Evidence], now: datetime | None = None, clear: tuple[str, ...] = ()
) -> Identity:
    """Store new evidence on the device and update its name, OS, model, vendor and category.

    - The name replaces the current one (evidence names are better than the MAC-derived fallbacks).
    - The vendor is only filled in when the MAC lookup found none (randomized MACs).
    - The category is only set while it is unknown, so whitelist categories are never overwritten.

    ``clear`` drops stored evidence of those sources first (e.g. "ports" after a scan matched no rule).
    """
    stored = {key: value for key, value in load(device.identity).items() if key not in clear}
    sources = merge(stored, evidence, now or datetime.now(UTC))
    result = combine(sources)
    serialized = json.dumps(sources, sort_keys=True, ensure_ascii=False) if sources else None
    if serialized != device.identity:
        device.identity = serialized
    if result.name and device.device_name != result.name:
        device.device_name = result.name
    if result.os != device.os_guess:
        device.os_guess = result.os
    if result.model != device.model:
        device.model = result.model
    if result.vendor and not device.vendor:
        device.vendor = result.vendor
    if result.category and device.category in (None, "unknown"):
        device.category = result.category
    return result


def describe(raw: str | None) -> list[dict[str, Any]]:
    """Rows for the device page: one per source, in trust order, with a readable source label."""
    sources = load(raw)
    order = {key: index for index, key in enumerate(SOURCE_LABELS)}
    rows = []
    for key in sorted(sources, key=lambda source: order[source]):
        entry = sources[key]
        row: dict[str, Any] = {"source": key, "label": SOURCE_LABELS[key]}
        row.update({name: entry.get(name) for name in _FIELDS})
        row["seen"] = entry.get("seen")
        rows.append(row)
    return rows


def evidence_from_dict(data: dict[str, Any]) -> Evidence:
    """Build Evidence from a mapping (e.g. demo data), ignoring unknown keys."""
    names = {item.name for item in fields(Evidence)}
    return Evidence(**{key: value for key, value in data.items() if key in names})


def evidence_to_dict(item: Evidence) -> dict[str, Any]:
    """Mapping form of Evidence without empty fields."""
    return {key: value for key, value in asdict(item).items() if value is not None}
