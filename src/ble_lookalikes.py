"""Bluetooth devices that look alike: same name and vendor, their sightings side by side, and chains of addresses.

Many Bluetooth devices change their (random) address every few minutes, so one physical device leaves a trail
of records. This module lists the records that share the device's name and vendor (both may be empty), shows
how their advertisements compare, and chains records whose sightings hand over to each other: one address stops
being seen and, within minutes, another with the same advertisement and a similar signal starts.

Evidence, not proof: two records seen at the same time are certainly different devices; everything else is a
hint. The device page lets the operator merge (:func:`merge_into`); the collector follows new addresses with
:func:`predecessor` and merges stored chains with :func:`consolidate`, under stricter rules.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy import func, or_, update

from src.ble_metadata import merge_metadata
from src.models import Device, VisibilityWindow
from src.presence_calendar import as_naive_utc, as_utc

if TYPE_CHECKING:
    from collections.abc import Callable

    from sqlalchemy.orm import Session

HANDOVER_WITHIN = timedelta(minutes=10)  # address rotation leaves a gap of about one scan
SIGNAL_JUMP_DB = 15.0  # a larger change between two sightings is unlikely for one device that stayed put
MAX_LISTED = 100
MAX_SIGHTINGS = 400
_SIGNATURE_KEYS = ("companies", "services", "kinds")


@dataclass
class Sighting:
    """One visibility window of one record."""

    mac_address: str
    first_seen: datetime
    last_seen: datetime
    signal_dbm: float | None
    min_signal_dbm: float | None
    max_signal_dbm: float | None
    scans: int
    chain: int | None = None
    gap_before: timedelta | None = None  # since the previous sighting of the same chain ended


@dataclass
class Lookalike:
    """Another record with the same name and vendor."""

    mac_address: str
    name: str | None
    advertised: list[str]
    tx_power: int | None
    first_seen: datetime | None
    last_seen: datetime | None
    windows: int = 0
    same_advertisement: bool = False
    # Exactly the same, or one a part of the other: a short-lived address has had less time to send every message.
    compatible: bool = False
    shared: list[str] = field(default_factory=list)
    together: bool = False  # seen at the same time as this device: a different device
    handover: timedelta | None = None  # shortest gap between one stopping and the other starting
    chain: int | None = None


@dataclass
class Chain:
    """Records whose sightings follow each other, oldest first."""

    number: int
    links: list[dict[str, Any]]
    includes_device: bool


def signature(metadata: dict[str, Any] | None) -> tuple[str, ...]:
    """What a record advertised: company IDs, services and message types."""
    data = metadata or {}
    return tuple(sorted({value for key in _SIGNATURE_KEYS for value in data.get(key, [])}))


def _compatible(a: tuple[str, ...], b: tuple[str, ...]) -> bool:
    if a == b:
        return True
    return bool(a) and bool(b) and (set(a) <= set(b) or set(b) <= set(a))


def backlog_compatible(a: dict[str, Any] | None, b: dict[str, Any] | None) -> bool:
    """Alike enough for stored records: the same or a part of it, or messages from the same companies.

    A device that takes turns sending different messages (Apple's Nearby info, Handoff, AirDrop ...) left records
    that each hold whichever message came last, before advertisements were added up over scans.
    """
    if _compatible(signature(a), signature(b)):
        return True
    companies_a, companies_b = set((a or {}).get("companies", [])), set((b or {}).get("companies", []))
    return bool(companies_a) and companies_a == companies_b


def _normal(text: str | None) -> str | None:
    value = " ".join((text or "").split()).lower()
    return value or None


def _same(column: Any, value: str | None) -> Any:
    """Equal, ignoring case and spacing; or both empty."""
    if value is None:
        return or_(column.is_(None), func.trim(column) == "")
    return func.lower(func.trim(column)) == value


def _overlaps(a: list[Sighting], b: list[Sighting]) -> bool:
    return any(x.first_seen <= y.last_seen and y.first_seen <= x.last_seen for x in a for y in b)


def _handover(a: list[Sighting], b: list[Sighting]) -> timedelta | None:
    gaps = [
        later.first_seen - earlier.last_seen
        for x in a
        for y in b
        for earlier, later in ((x, y), (y, x))
        if later.first_seen >= earlier.last_seen
    ]
    return min(gaps) if gaps else None


def _timeline_record(name: str | None, vendor: str | None, metadata: dict[str, Any] | None) -> dict[str, Any]:
    """Only fields that the device page already displays, once per address."""
    data = metadata or {}
    return {
        "name": name,
        "vendor": vendor,
        "type": data.get("address_type"),
        "power": data.get("tx_power"),
        **{key: sorted(set(data.get(key) or [])) for key in _SIGNATURE_KEYS},
    }


def _timeline_window(s: Sighting) -> dict[str, Any]:
    return {
        "mac": s.mac_address,
        "start": as_utc(s.first_seen).isoformat(),
        "end": as_utc(s.last_seen).isoformat(),
        "signal": s.signal_dbm,
        "low": s.min_signal_dbm,
        "high": s.max_signal_dbm,
        "scans": s.scans,
        "chain": s.chain,
    }


def find(session: Session, device: Device, selection: set[str] | None = None) -> dict[str, Any]:
    """The look-alikes of a Bluetooth device, their sightings in time order and the chains among them."""
    name, vendor = _normal(device.device_name), _normal(device.vendor)
    own_signature = signature(device.ble_metadata)
    query = session.query(Device.mac_address, Device.device_name, Device.ble_metadata, Device.vendor).filter(
        Device.device_type == "bluetooth",
        Device.merged_into.is_(None),
        Device.mac_address != device.mac_address,
    )
    if selection is None:
        query = query.filter(_same(Device.device_name, name), _same(Device.vendor, vendor))
    else:
        query = query.filter(Device.mac_address.in_(selection))
    rows = query.all()
    seen = _first_last(session, [device.mac_address, *(row.mac_address for row in rows)])
    own_first = seen.get(device.mac_address, (None, None))[0]
    candidates = []
    for mac, other_name, metadata, _vendor in rows:
        advertised = signature(metadata)
        first, last = seen.get(mac, (None, None))
        candidates.append(
            Lookalike(
                mac_address=mac,
                name=other_name,
                advertised=list(advertised),
                tx_power=(metadata or {}).get("tx_power"),
                first_seen=first,
                last_seen=last,
                same_advertisement=advertised == own_signature,
                compatible=_compatible(advertised, own_signature),
                shared=sorted(set(advertised) & set(own_signature)),
            )
        )
    # Most alike first, then closest in time to this device.
    anchor = own_first or datetime.max  # noqa: DTZ901  # compared with naive UTC times from the database

    def closeness(item: Lookalike) -> float:
        if item.last_seen is None or own_first is None:
            return float("inf")
        return abs((item.last_seen - anchor).total_seconds())

    candidates.sort(
        key=lambda item: (not item.compatible, not item.same_advertisement, -len(item.shared), closeness(item))
    )
    listed = candidates[:MAX_LISTED]

    sightings = _sightings(session, [device.mac_address, *(item.mac_address for item in listed)])
    own = sightings.get(device.mac_address, [])
    for item in listed:
        theirs = sightings.get(item.mac_address, [])
        item.windows = len(theirs)
        item.together = _overlaps(own, theirs)
        item.handover = None if item.together else _handover(own, theirs)

    chains = _chains(
        device.mac_address, [device.mac_address, *(i.mac_address for i in listed if i.compatible)], sightings
    )
    numbers = {link["mac_address"]: chain.number for chain in chains for link in chain.links}
    for item in listed:
        item.chain = numbers.get(item.mac_address)
    # Grouped by chain (this device's first), newest first within a group.
    listed.sort(key=lambda item: item.last_seen or datetime.min, reverse=True)  # noqa: DTZ901  # naive UTC, like last_seen
    listed.sort(key=lambda item: (item.chain is None, item.chain or 0))
    every = sorted((s for found in sightings.values() for s in found), key=lambda s: (s.first_seen, s.mac_address))
    chain_end: dict[int, datetime] = {}
    for sighting in every:
        sighting.chain = numbers.get(sighting.mac_address)
        if sighting.chain is not None:
            if (end := chain_end.get(sighting.chain)) is not None:
                sighting.gap_before = sighting.first_seen - end
            chain_end[sighting.chain] = max(end or sighting.last_seen, sighting.last_seen)
    every = every[-MAX_SIGHTINGS:]
    names = {item.mac_address: item.name for item in listed}
    names[device.mac_address] = device.device_name
    records = {mac: _timeline_record(n, v, m) for mac, n, m, v in rows if mac in names}
    records[device.mac_address] = _timeline_record(device.device_name, device.vendor, device.ble_metadata)
    return {
        "timeline": {
            "records": records,
            "windows": [_timeline_window(s) for s in every],
            "gap": HANDOVER_WITHIN.total_seconds() * 1000,
            "jump": SIGNAL_JUMP_DB,
        },
        "review": selection is not None,
        "missing": len(selection) - len(rows) - 1 if selection else 0,
        "vendors": {row.mac_address: row.vendor for row in rows},
        "total": len(candidates),
        "lookalikes": listed,
        "sightings": every,
        "sightings_shown_all": sum(len(found) for found in sightings.values()) <= MAX_SIGHTINGS,
        "chains": chains,
        "names": names,
        "signature": list(own_signature),
        "same_advertisement": sum(item.same_advertisement for item in candidates),
        "compatible": sum(item.compatible for item in candidates),
        "together": sum(item.together for item in listed),
    }


def _first_last(session: Session, macs: list[str]) -> dict[str, tuple[datetime, datetime]]:
    found: dict[str, tuple[datetime, datetime]] = {}
    for start in range(0, len(macs), 500):
        rows = (
            session.query(
                VisibilityWindow.mac_address,
                func.min(VisibilityWindow.first_seen),
                func.max(VisibilityWindow.last_seen),
            )
            .filter(VisibilityWindow.mac_address.in_(macs[start : start + 500]))
            .group_by(VisibilityWindow.mac_address)
        )
        found.update({mac: (first, last) for mac, first, last in rows})
    return found


def _sightings(session: Session, macs: list[str]) -> dict[str, list[Sighting]]:
    found: dict[str, list[Sighting]] = defaultdict(list)
    rows = (
        session.query(VisibilityWindow)
        .filter(VisibilityWindow.mac_address.in_(macs))
        .order_by(VisibilityWindow.first_seen)
    )
    for row in rows:
        found[row.mac_address].append(
            Sighting(
                row.mac_address,
                row.first_seen,
                row.last_seen,
                row.signal_strength_dbm,
                row.min_signal_dbm,
                row.max_signal_dbm,
                row.scan_count,
            )
        )
    return found


def _chains(
    own_mac: str,
    macs: list[str],
    sightings: dict[str, list[Sighting]],
    handover: timedelta = HANDOVER_WITHIN,
    signal_db: float = SIGNAL_JUMP_DB,
    fits: Callable[[str, str], bool] | None = None,
) -> list[Chain]:
    """Follow handovers: each sighting joins the chain whose last sighting ended shortly before, at a similar signal.

    A record stays in one chain. Records seen at the same time can never share a chain.
    """
    windows = sorted((s for mac in macs for s in sightings.get(mac, [])), key=lambda s: s.first_seen)
    chains: list[dict[str, Any]] = []
    active: list[dict[str, Any]] = []  # chains that ended recently enough to be continued
    chain_of: dict[str, dict[str, Any]] = {}
    for window in windows:
        if (chain := chain_of.get(window.mac_address)) is not None:
            chain["end"] = max(chain["end"], window.last_seen)
            chain["signal"] = window.signal_dbm if window.signal_dbm is not None else chain["signal"]
            if chain not in active:
                active.append(chain)
            continue
        # Sightings come in time order: a chain that ended longer ago than a handover never takes a new address.
        active = [chain for chain in active if chain["end"] >= window.first_seen - handover]
        best, best_key = None, None
        for chain in active:
            if fits is not None and not fits(chain["macs"][-1], window.mac_address):
                continue
            gap = window.first_seen - chain["end"]
            if gap < timedelta(0) or gap > handover:
                continue
            jump = (
                abs(window.signal_dbm - chain["signal"])
                if window.signal_dbm is not None and chain["signal"] is not None
                else 0.0
            )
            if jump > signal_db:
                continue
            key = (gap, jump)
            if best_key is None or key < best_key:
                best, best_key = chain, key
        if best is None:
            best = {"macs": [], "end": window.last_seen, "signal": window.signal_dbm}
            chains.append(best)
            active.append(best)
        best["macs"].append(window.mac_address)
        best["end"] = max(best["end"], window.last_seen)
        best["signal"] = window.signal_dbm if window.signal_dbm is not None else best["signal"]
        chain_of[window.mac_address] = best
    found = [chain for chain in chains if len(chain["macs"]) > 1]
    found.sort(key=lambda chain: (own_mac not in chain["macs"], -len(chain["macs"])))
    result = []
    for number, chain in enumerate(found, start=1):
        links = []
        previous_end: datetime | None = None
        for mac in chain["macs"]:
            own = sightings[mac]
            first, last = own[0].first_seen, max(s.last_seen for s in own)
            signals = [s.signal_dbm for s in own if s.signal_dbm is not None]
            links.append(
                {
                    "mac_address": mac,
                    "first_seen": first,
                    "last_seen": last,
                    "windows": len(own),
                    "signal_dbm": round(sum(signals) / len(signals), 1) if signals else None,
                    "gap_before": first - previous_end if previous_end is not None else None,
                }
            )
            previous_end = last
        result.append(Chain(number, links, own_mac in chain["macs"]))
    return result


def _seen_together(sightings: dict[str, list[Sighting]]) -> tuple[str, str] | None:
    """Two records with sightings at the same time, found in one pass over all sightings in time order."""
    windows = sorted((s for found in sightings.values() for s in found), key=lambda s: (s.first_seen, s.last_seen))
    latest: Sighting | None = None  # the sighting reaching furthest so far
    for window in windows:
        if latest is not None and window.first_seen <= latest.last_seen and window.mac_address != latest.mac_address:
            return latest.mac_address, window.mac_address
        if latest is None or window.last_seen > latest.last_seen:
            latest = window
    return None


class MergeRefusedError(ValueError):
    """A merge the evidence rules out; the message says why."""


def merge_into(session: Session, target_mac: str, sources: list[str]) -> int:
    """Merge the given records into one device, as the operator decided; return how many were merged.

    Their sightings move to the target, their advertisements add to its own, and the records are kept,
    marked as merged, like automatic merges. Refused when any two of them were seen at the same time.
    """
    target = session.query(Device).filter_by(mac_address=target_mac, merged_into=None).first()
    if target is None:
        raise MergeRefusedError("This device is not in the device table.")
    wanted = sorted(set(sources) - {target_mac})
    records = session.query(Device).filter(Device.mac_address.in_(wanted), Device.merged_into.is_(None)).all()
    if len(records) != len(wanted):
        raise MergeRefusedError("Some of the records are gone or were merged already. Reload the page.")
    if not records:
        return 0
    if target.device_type != "bluetooth" or any(row.device_type != "bluetooth" for row in records):
        raise MergeRefusedError("Only Bluetooth records can be merged here.")
    if any((row.preferences or {}).get("battery") for row in records):
        raise MergeRefusedError("Disable battery tracking before merging an enrolled address.")
    sightings = _sightings(session, [target_mac, *wanted])
    if clash := _seen_together(sightings):
        raise MergeRefusedError(f"{clash[0]} and {clash[1]} were seen at the same time, so they are different devices.")
    for record in records:
        session.execute(
            update(VisibilityWindow)
            .where(VisibilityWindow.mac_address == record.mac_address)
            .values(mac_address=target_mac)
        )
        session.query(Device).filter_by(merged_into=record.mac_address).update({"merged_into": target_mac})
        if record.ble_metadata:
            target.ble_metadata = merge_metadata(
                target.ble_metadata, {k: v for k, v in record.ble_metadata.items() if k != "at"}
            )
        target.device_name = target.device_name or record.device_name
        record.merged_into = target_mac
        # When the address was last seen, not when it was merged: old addresses are deleted after a while.
        if own := sightings.get(record.mac_address):
            record.updated_at = max(s.last_seen for s in own)
    # The device's latest activity is its newest sighting, now possibly one of the merged addresses.
    latest = [s.last_seen for found in sightings.values() for s in found]
    if latest:
        target.updated_at = max([target.updated_at, *latest]) if target.updated_at else max(latest)
    return len(records)


# ---------------------------------------------------------------------------
# Automatic: while scanning, and for the records already stored
# ---------------------------------------------------------------------------
def predecessor(
    session: Session,
    new: Device,
    signal_dbm: float | None,
    seen_at: datetime,
    present: set[str],
    handover: timedelta,
    signal_db: float,
) -> Device | None:
    """The device a newly appeared random address continues, or None.

    It has the same name and vendor (no name matches no name, no vendor no vendor) and a matching advertisement
    (nothing advertised matches nothing advertised), stopped being seen at most ``handover`` before
    ``seen_at``, is not among the addresses of this scan (``present``: those are other devices), and its last
    signal is within ``signal_db``. Of several, the closest signal and then the shortest gap win: with identical
    devices that is sometimes the wrong one, but the number of records still stays the number of devices.
    """
    advertised = signature(new.ble_metadata)
    seen_at = as_naive_utc(as_utc(seen_at))  # stored times are naive UTC
    latest = (
        session.query(VisibilityWindow.mac_address, func.max(VisibilityWindow.last_seen).label("last_seen"))
        .join(Device, Device.mac_address == VisibilityWindow.mac_address)
        .filter(
            Device.device_type == "bluetooth",
            Device.merged_into.is_(None),
            Device.mac_address != new.mac_address,
            Device.mac_address.not_in(sorted(present)),
            _same(Device.device_name, _normal(new.device_name)),
            _same(Device.vendor, _normal(new.vendor)),
            VisibilityWindow.last_seen >= seen_at - handover,  # recent sightings only (indexed)
        )
        .group_by(VisibilityWindow.mac_address)
        .having(func.max(VisibilityWindow.last_seen) < seen_at)
        .subquery()
    )
    rows = (
        session.query(Device, latest.c.last_seen, VisibilityWindow.signal_strength_dbm)
        .join(latest, latest.c.mac_address == Device.mac_address)
        .join(
            VisibilityWindow,
            (VisibilityWindow.mac_address == latest.c.mac_address) & (VisibilityWindow.last_seen == latest.c.last_seen),
        )
        .all()
    )
    best: tuple[float, timedelta, Device] | None = None
    for other, last_seen, reading in rows:
        if not _compatible(signature(other.ble_metadata), advertised):
            continue
        jump = abs(reading - signal_dbm) if reading is not None and signal_dbm is not None else 0.0
        if jump > signal_db:
            continue
        key = (jump, seen_at - last_seen, other)
        if best is None or key[:2] < best[:2]:
            best = key
    return best[2] if best else None


def link_alias(alias: Device, device: Device, seen_at: datetime) -> None:
    """Make ``alias`` an old address of ``device``: what it advertised and its name count for the device."""
    alias.merged_into = device.mac_address
    alias.updated_at = seen_at  # when the alias was last seen; old aliases are deleted after a while
    if alias.ble_metadata:
        device.ble_metadata = merge_metadata(
            device.ble_metadata, {k: v for k, v in alias.ble_metadata.items() if k != "at"}
        )
    device.device_name = device.device_name or alias.device_name


def consolidate(session: Session, handover: timedelta, signal_db: float, now: datetime) -> int:
    """Merge chains among the Bluetooth records already stored; return how many records were merged.

    Records are grouped by name and vendor; within a group, chains (see :func:`_chains`) are merged into their
    oldest record, which is what scanning does with each new address. Two neighbours in a chain must advertise
    alike (:func:`backlog_compatible`): records stored before advertisements added up hold only the last one.
    """
    groups: dict[tuple[str | None, str | None], list[str]] = defaultdict(list)
    metadata_of: dict[str, dict[str, Any] | None] = {}
    rows = session.query(Device.mac_address, Device.device_name, Device.vendor, Device.ble_metadata).filter(
        Device.device_type == "bluetooth", Device.merged_into.is_(None)
    )
    for mac, name, vendor, metadata in rows:
        groups[_normal(name), _normal(vendor)].append(mac)
        metadata_of[mac] = metadata

    def fits(a: str, b: str) -> bool:
        return backlog_compatible(metadata_of.get(a), metadata_of.get(b))

    merged = 0
    for macs in groups.values():
        if len(macs) < 2:
            continue
        sightings = _sightings(session, macs)
        for chain in _chains("", macs, sightings, handover, signal_db, fits):
            target, *sources = [link["mac_address"] for link in chain.links]
            try:
                merged += merge_into(session, target, sources)
            except MergeRefusedError:
                continue  # an overlap the chain did not see; leave these alone
    return merged


def purge_aliases(session: Session, days: int, now: datetime) -> int:
    """Delete old addresses of merged Bluetooth devices not seen for ``days``: random addresses do not return."""
    cutoff = as_naive_utc(as_utc(now)) - timedelta(days=days)
    old = session.query(Device.mac_address).filter(
        Device.device_type == "bluetooth", Device.merged_into.is_not(None), Device.updated_at < cutoff
    )
    macs = [mac for (mac,) in old]
    for start in range(0, len(macs), 500):
        chunk = macs[start : start + 500]
        session.query(VisibilityWindow).filter(VisibilityWindow.mac_address.in_(chunk)).delete(
            synchronize_session=False
        )
        session.query(Device).filter(Device.mac_address.in_(chunk)).delete(synchronize_session=False)
    return len(macs)
