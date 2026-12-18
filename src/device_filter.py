"""Filters for the device table: parsed from the page's query string, applied in SQL, and saved under a name."""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol
from urllib.parse import parse_qsl, urlencode

from sqlalchemy import String, and_, cast, exists, func, or_
from sqlalchemy.orm import Query, Session

from src.categorizer import get_category_label as category_label
from src.device_status import TRUST_STATUSES
from src.models import Device, DeviceAddress, PresenceWatch

# "within" keeps devices seen in the period; "away" keeps devices not seen in it, including never seen.
SEEN: dict[str, tuple[str, str, timedelta]] = {
    "15m": ("Seen in the last 15 minutes", "within", timedelta(minutes=15)),
    "1h": ("Seen in the last hour", "within", timedelta(hours=1)),
    "24h": ("Seen in the last 24 hours", "within", timedelta(hours=24)),
    "7d": ("Seen in the last 7 days", "within", timedelta(days=7)),
    "away1h": ("Not seen for an hour", "away", timedelta(hours=1)),
    "away1d": ("Not seen for a day", "away", timedelta(days=1)),
    "away7d": ("Not seen for 7 days", "away", timedelta(days=7)),
    "away30d": ("Not seen for 30 days", "away", timedelta(days=30)),
}
PORTS = {"open": "Open TCP or UDP ports", "none": "No open ports found", "unscanned": "Not port-scanned"}
ADDRESS = {"yes": "Has an IP address", "no": "No IP address"}
# Without this, hidden devices are left out: hiding is not a filter, but it is undone the same way.
HIDDEN = {"include": "Including hidden devices", "only": "Only hidden devices"}
FILTER_KEYS = ("q", "status", "type", "category", "seen", "ports", "ip", "watched", "hidden")
# An explicit "no filter", so that a saved default filter is not applied.
SHOW_ALL = "show"
_STATUS_KEYS = {status.key for status in TRUST_STATUSES}
_MAX_WORDS = 8
_MAX_TEXT = 200


class _Params(Protocol):
    def getlist(self, key: str) -> list[str]: ...

    def keys(self) -> Any: ...


@dataclass(frozen=True)
class DeviceFilter:
    """What the device table shows; an empty filter shows every device."""

    q: str = ""
    status: tuple[str, ...] = ()
    type: tuple[str, ...] = ()
    category: tuple[str, ...] = ()
    seen: str = ""
    ports: str = ""
    ip: str = ""
    watched: bool = False
    hidden: str = ""

    @classmethod
    def from_params(cls, params: _Params) -> "DeviceFilter":
        """Read the query string; unknown values are dropped rather than refused, as saved links may be old."""

        def several(key: str, allowed: set[str] | None = None) -> tuple[str, ...]:
            values = (value.strip()[:50] for value in params.getlist(key))
            return tuple(sorted({value for value in values if value and (allowed is None or value in allowed)}))

        def one(key: str, allowed: Mapping[str, Any]) -> str:
            values = params.getlist(key)
            return values[-1] if values and values[-1] in allowed else ""

        texts = params.getlist("q")
        return cls(
            q=" ".join((texts[-1] if texts else "").split())[:_MAX_TEXT],
            status=several("status", _STATUS_KEYS),
            type=several("type"),
            category=several("category"),
            seen=one("seen", SEEN),
            ports=one("ports", PORTS),
            ip=one("ip", ADDRESS),
            hidden=one("hidden", HIDDEN),
            watched=bool(params.getlist("watched")) and params.getlist("watched")[-1] in ("1", "on", "true"),
        )

    @classmethod
    def from_query_string(cls, query: str) -> "DeviceFilter":
        """Read a stored query string."""
        return cls.from_params(_QueryParams(query))

    @property
    def active(self) -> bool:
        """Whether anything is filtered."""
        return self != DeviceFilter()

    def query_string(self) -> str:
        """The canonical query string: equal filters give equal strings, so a saved filter can be recognised."""
        pairs: list[tuple[str, str]] = []
        if self.q:
            pairs.append(("q", self.q))
        for key in ("status", "type", "category"):
            pairs.extend((key, value) for value in getattr(self, key))
        for key in ("seen", "ports", "ip", "hidden"):
            if value := getattr(self, key):
                pairs.append((key, value))  # noqa: PERF401  # the walrus filter reads better as a loop
        if self.watched:
            pairs.append(("watched", "1"))
        return urlencode(pairs)

    def describe(self) -> list[str]:
        """Short phrases for what is filtered, for the page."""
        labels = {status.key: status.label for status in TRUST_STATUSES}
        parts = []
        if self.q:
            parts.append(f"“{self.q}”")
        if self.status:
            parts.append("status " + ", ".join(labels.get(key, key) for key in self.status))
        if self.type:
            parts.append("type " + ", ".join(self.type))
        if self.category:
            parts.append("category " + ", ".join(category_label(key) for key in self.category))
        if self.seen:
            parts.append(SEEN[self.seen][0].lower())
        if self.ports:
            parts.append(PORTS[self.ports].lower())
        if self.ip:
            parts.append(ADDRESS[self.ip].lower())
        if self.watched:
            parts.append("notifications on")
        if self.hidden:
            parts.append(HIDDEN[self.hidden].lower())
        return parts

    def apply(self, query: Query[Any], latest: Any, now: datetime) -> Query[Any]:
        """Narrow a query over ``Device`` joined with its latest visibility window ``latest``."""
        for word in self.q.split()[:_MAX_WORDS]:
            negate = word.startswith("-") and len(word) > 1
            matches = _text_match(word[1:] if negate else word)
            query = query.filter(~matches if negate else matches)
        if self.status:
            query = query.filter(Device.trust_status.in_(self.status))
        if self.type:
            query = query.filter(Device.device_type.in_(self.type))
        if self.category:
            wanted = [Device.category.in_(self.category)]
            if "unknown" in self.category:
                wanted.append(Device.category.is_(None))
            query = query.filter(or_(*wanted))
        if self.seen:
            _, kind, span = SEEN[self.seen]
            since = now.astimezone(UTC).replace(tzinfo=None) - span
            if kind == "within":
                query = query.filter(latest.last_seen >= since)
            else:
                query = query.filter(or_(latest.last_seen.is_(None), latest.last_seen < since))
        if self.ports == "open":
            query = query.filter(
                or_(
                    func.coalesce(Device.open_ports, "") != "",
                    func.coalesce(Device.open_udp_ports, "") != "",
                )
            )
        elif self.ports == "none":
            query = query.filter(
                or_(Device.open_ports.is_not(None), Device.open_udp_ports.is_not(None)),
                func.coalesce(Device.open_ports, "") == "",
                func.coalesce(Device.open_udp_ports, "") == "",
            )
        elif self.ports == "unscanned":
            query = query.filter(Device.open_ports.is_(None), Device.open_udp_ports.is_(None))
        has_ip = or_(
            func.coalesce(Device.ip_address, "") != "",
            exists().where(DeviceAddress.mac_address == Device.mac_address),
        )
        if self.ip == "yes":
            query = query.filter(has_ip)
        elif self.ip == "no":
            query = query.filter(~has_ip)
        if self.watched:
            query = query.filter(exists().where(PresenceWatch.mac_address == Device.mac_address))
        if self.hidden == "only":
            query = query.filter(hidden_condition(latest))
        elif self.hidden != "include":
            query = query.filter(~hidden_condition(latest))
        return query


def hidden_condition(latest: Any) -> Any:
    """Hidden, and not seen again since: its latest visibility window started at or before the hiding.

    A device hidden while still in range stays hidden; one that goes away and comes back shows again.
    """
    return and_(
        Device.hidden_at.is_not(None),
        or_(latest.first_seen.is_(None), latest.first_seen <= Device.hidden_at),
    )


class _QueryParams:
    def __init__(self, query: str) -> None:
        self._pairs = parse_qsl(query, keep_blank_values=True)

    def getlist(self, key: str) -> list[str]:
        return [value for name, value in self._pairs if name == key]

    def keys(self) -> list[str]:
        return [name for name, _ in self._pairs]


def _like(text: str) -> str:
    escaped = text.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def _text_match(word: str) -> Any:
    """A word anywhere in the name, MAC, an IP address, vendor, model, OS guess or Bluetooth advertisement."""
    pattern = _like(word)
    columns = (
        Device.device_name,
        Device.hostname,
        Device.ssid,
        Device.label,
        Device.mac_address,
        Device.ip_address,
        Device.vendor,
        Device.os_guess,
        Device.model,
        cast(Device.ble_metadata, String),  # advertised companies, services and message types, e.g. "tile", "0xfeed"
    )
    return or_(
        # Empty columns as "", so that "-word" keeps devices without a vendor (NOT NULL would drop them).
        *(func.lower(func.coalesce(column, "")).like(pattern, escape="\\") for column in columns),
        exists().where(
            DeviceAddress.mac_address == Device.mac_address,
            func.lower(DeviceAddress.address).like(pattern, escape="\\"),
        ),
    )


def requested(params: _Params) -> bool:
    """Whether the request says what to filter, so a saved default filter is not applied."""
    keys = set(params.keys())
    return bool(keys & {*FILTER_KEYS, SHOW_ALL})


def options(session: Session) -> dict[str, list[tuple[str, str]]]:
    """Choices for the filter form, from what the database holds."""
    types = [value for (value,) in session.query(Device.device_type).distinct() if value]
    categories = {value or "unknown" for (value,) in session.query(Device.category).distinct()}
    return {
        "status": [(status.key, f"{status.icon} {status.label}") for status in TRUST_STATUSES],
        "type": [(value, value) for value in sorted(types)],
        "category": sorted(((value, category_label(value)) for value in categories), key=lambda item: item[1].lower()),
        "seen": [(key, label) for key, (label, _, _) in SEEN.items()],
        "ports": list(PORTS.items()),
        "ip": list(ADDRESS.items()),
        "hidden": list(HIDDEN.items()),
    }
