"""Suggest other device records that may be the same physical device under a different MAC address.

Phones, tablets and laptops can switch to a new private (randomized) MAC address, which makes them appear as
a new device. This module compares one device with the others and lists likely matches. Suggestions only:
nothing is merged.

How it scores:
- Each shared trait has a base weight, scaled by how rare the value is on this network: a TTL of 64 shared by
  80 devices counts for almost nothing, a TTL of 32 shared by three devices counts a lot.
- Devices that were ever online at the same time are excluded: they must be two different devices.
- A handover (one stopped being seen shortly before the other first appeared) adds to the score.
- At least one of the two MAC addresses must be randomized; hardware MACs do not change.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy import func

from src import identity
from src.models import Device, VisibilityWindow
from src.oui_lookup import is_randomized_mac
from src.port_scanner import decode_open_ports

if TYPE_CHECKING:
    from collections.abc import Callable

    from sqlalchemy.orm import Session

SHOW_FROM = 2.5  # minimum score to list a suggestion
LIKELY_FROM = 7.0
POSSIBLE_FROM = 4.5
HANDOVER_WITHIN = timedelta(hours=6)
HANDOVER_POINTS = 2.0
MAX_SUGGESTIONS = 5


@dataclass(frozen=True)
class Trait:
    """One comparable property: how to read it from a device, its weight, and how to describe a match."""

    key: str
    weight: float
    read: Callable[[Device, dict[str, dict[str, Any]]], str | None]
    describe: Callable[[str], str]


@dataclass
class Suggestion:
    """A device record that may be the same physical device."""

    mac_address: str
    name: str | None
    score: float
    reasons: list[str] = field(default_factory=list)

    @property
    def label(self) -> str:
        """Plain-language strength of the suggestion."""
        if self.score >= LIKELY_FROM:
            return "likely"
        if self.score >= POSSIBLE_FROM:
            return "possible"
        return "weak hint"


def _text(value: object) -> str | None:
    text = str(value).strip().lower() if value is not None else ""
    return text or None


def _ports(device: Device, _sources: dict[str, dict[str, Any]]) -> str | None:
    ports = sorted({port.port for port in decode_open_ports(device.open_ports)})
    return ",".join(map(str, ports)) or None  # "no open ports" is too common to identify anything


def _dhcp(_device: Device, sources: dict[str, dict[str, Any]]) -> str | None:
    entry = sources.get("dhcp", {})
    # The DHCP OS guess and option-list detail depend on the device model and OS, not the MAC address.
    parts = [entry.get("os"), entry.get("detail")]
    return _text(" | ".join(str(part) for part in parts if part)) if any(parts) else None


TRAITS: tuple[Trait, ...] = (
    Trait("ports", 4.0, _ports, lambda v: f"same open TCP ports ({v})"),
    Trait("dhcp", 4.0, _dhcp, lambda v: "same DHCP fingerprint"),
    Trait("model", 3.0, lambda d, s: _text(s.get("mdns", {}).get("model") or d.model), lambda v: f"same model ({v})"),
    Trait(
        "router_name", 3.0, lambda d, s: _text(s.get("router", {}).get("name")), lambda v: f"same name in router ({v})"
    ),
    Trait("name", 3.0, lambda d, s: _text(d.device_name), lambda v: f"same name ({v})"),
    Trait("hostname", 2.0, lambda d, s: _text(d.hostname), lambda v: f"same hostname ({v})"),
    Trait("ttl", 3.0, lambda d, s: str(d.ping_ttl) if d.ping_ttl else None, lambda v: f"same ping TTL ({v})"),
    Trait("ip", 1.5, lambda d, s: d.ip_address or None, lambda v: f"same IP address ({v})"),
    Trait("os", 1.0, lambda d, s: _text(d.os_guess), lambda v: f"same OS guess ({v})"),
    Trait("vendor", 1.0, lambda d, s: _text(d.vendor), lambda v: f"same vendor ({v})"),
)


def _rarity(count: int) -> float:
    """1.0 when only these two devices share the value, falling towards 0 as more devices share it."""
    return min(1.0, 2 / count) if count >= 2 else 0.0


def _features(device: Device) -> dict[str, str]:
    sources = identity.load(device.identity)
    values = {}
    for trait in TRAITS:
        value = trait.read(device, sources)
        if value:
            values[trait.key] = value
    return values


def _windows(session: Session, macs: list[str]) -> dict[str, list[tuple[datetime, datetime]]]:
    result: dict[str, list[tuple[datetime, datetime]]] = {mac: [] for mac in macs}
    rows = (
        session.query(VisibilityWindow.mac_address, VisibilityWindow.first_seen, VisibilityWindow.last_seen)
        .filter(VisibilityWindow.mac_address.in_(macs))
        .all()
    )
    for mac, first, last in rows:
        result[mac].append((first, last))
    return result


def _overlap(a: list[tuple[datetime, datetime]], b: list[tuple[datetime, datetime]]) -> bool:
    return any(a_first <= b_last and b_first <= a_last for a_first, a_last in a for b_first, b_last in b)


def _handover(
    a: list[tuple[datetime, datetime]], b: list[tuple[datetime, datetime]], names: tuple[str, str]
) -> str | None:
    """Describe a switch from one record to the other, if one ended shortly before the other began."""
    if not a or not b:
        return None
    for (earlier, later), (old, new) in (((a, b), names), ((b, a), names[::-1])):
        last_old = max(last for _, last in earlier)
        first_new = min(first for first, _ in later)
        if timedelta(0) <= first_new - last_old <= HANDOVER_WITHIN:
            minutes = int((first_new - last_old).total_seconds() // 60)
            return f"{old} stopped being seen {minutes} min before {new} first appeared"
    return None


def find_similar_devices(session: Session, device: Device) -> list[Suggestion]:
    """Other device records that may be this device under another MAC address, best first."""
    others = (
        session.query(Device)
        .filter(
            Device.device_type == device.device_type,
            Device.mac_address != device.mac_address,
            Device.merged_into.is_(None),
        )
        .all()
    )
    target = _features(device)
    if not target or not others:
        return []
    features = {other.mac_address: _features(other) for other in others}
    counts: dict[str, Counter[str]] = {trait.key: Counter() for trait in TRAITS}
    for values in [target, *features.values()]:
        for key, value in values.items():
            counts[key][value] += 1

    randomized = is_randomized_mac(device.mac_address)
    scored: list[Suggestion] = []
    for other in others:
        if not randomized and not is_randomized_mac(other.mac_address):
            continue
        score, reasons = 0.0, []
        for trait in TRAITS:
            mine = target.get(trait.key)
            if mine and features[other.mac_address].get(trait.key) == mine:
                points = trait.weight * _rarity(counts[trait.key][mine])
                if points >= 0.25:
                    score += points
                    reasons.append(trait.describe(mine))
        # A handover can add HANDOVER_POINTS later, so keep candidates that could still reach the threshold.
        if score + HANDOVER_POINTS >= SHOW_FROM and len(reasons) >= 1:
            scored.append(Suggestion(other.mac_address, other.device_name, score, reasons))
    if not scored:
        return []

    windows = _windows(session, [device.mac_address, *(s.mac_address for s in scored)])
    own = windows[device.mac_address]
    this_name = device.device_name or device.mac_address
    results = []
    for suggestion in scored:
        theirs = windows[suggestion.mac_address]
        if _overlap(own, theirs):
            continue  # seen at the same time: two different devices
        handover = _handover(own, theirs, (this_name, suggestion.name or suggestion.mac_address))
        if handover:
            suggestion.score += HANDOVER_POINTS
            suggestion.reasons.append(handover)
        elif own and theirs:
            suggestion.reasons.append("never online at the same time")
        if suggestion.score >= SHOW_FROM:
            suggestion.score = round(suggestion.score, 1)
            results.append(suggestion)
    results.sort(key=lambda s: -s.score)
    return results[:MAX_SUGGESTIONS]


def last_seen_by_mac(session: Session, macs: list[str]) -> dict[str, datetime]:
    """Latest sighting per MAC, for showing suggestions."""
    if not macs:
        return {}
    rows = (
        session.query(VisibilityWindow.mac_address, func.max(VisibilityWindow.last_seen))
        .filter(VisibilityWindow.mac_address.in_(macs))
        .group_by(VisibilityWindow.mac_address)
        .all()
    )
    return {mac: last for mac, last in rows if last is not None}
