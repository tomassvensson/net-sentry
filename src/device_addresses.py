"""All IP addresses seen per device, and which of them to show.

``Device.ip_address`` stays the one address used for pings, port scans and identification (IPv4 when there
is one). The addresses here are for showing and for recognising the same device.

Addresses recorded in one scan cycle share a timestamp, so those with a device's newest timestamp are the
ones it currently has; older ones are history.
"""

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from ipaddress import IPv6Address, ip_address

from sqlalchemy.orm import Session

from src.models import DeviceAddress
from src.presence_calendar import as_naive_utc, as_utc

# IPv6 privacy addresses change daily; keep the most recent ones.
MAX_STORED_PER_DEVICE = 32


def normalise(text: str | None) -> str | None:
    """Canonical address without the interface scope (``%eth0`` belongs to this computer), or None."""
    try:
        address = ip_address((text or "").strip().partition("%")[0])
    except ValueError:
        return None
    if address.is_unspecified or address.is_multicast or address.is_loopback:
        return None
    return str(address)


def record_addresses(session: Session, sightings: Iterable[tuple[str, str | None, str]], seen: datetime) -> None:
    """Store ``(mac, address, source)`` sightings of one scan cycle; the first source of a pair wins."""
    wanted: dict[str, dict[str, str]] = defaultdict(dict)
    for mac, text, source in sightings:
        if mac and (address := normalise(text)):
            wanted[mac].setdefault(address, source)
    if not wanted:
        return
    stamp = as_naive_utc(as_utc(seen))
    stored = addresses_by_mac(session, list(wanted))
    for mac, found in wanted.items():
        rows = stored.get(mac, [])
        known = {row.address: row for row in rows}
        for address, source in found.items():
            if row := known.get(address):
                row.last_seen, row.source = stamp, source
            else:
                row = DeviceAddress(mac_address=mac, address=address, source=source, first_seen=stamp, last_seen=stamp)
                session.add(row)
                rows.append(row)
        for old in sorted(rows, key=lambda item: item.last_seen, reverse=True)[MAX_STORED_PER_DEVICE:]:
            session.delete(old)
    session.flush()


def addresses_by_mac(session: Session, macs: list[str] | None = None) -> dict[str, list[DeviceAddress]]:
    """Stored addresses per MAC, most recent first; of all devices when ``macs`` is None."""
    query = session.query(DeviceAddress)
    if macs is not None:
        query = query.filter(DeviceAddress.mac_address.in_(macs))
    result: dict[str, list[DeviceAddress]] = defaultdict(list)
    for row in query.order_by(DeviceAddress.last_seen.desc(), DeviceAddress.id):
        result[row.mac_address].append(row)
    return dict(result)


def _ipv6_preference(text: str) -> tuple[int, bool, str]:
    """Routable before unique-local before link-local; then stable (EUI-64) before temporary addresses."""
    address = IPv6Address(text)
    scope = 2 if address.is_link_local else 1 if address.packed[0] & 0xFE == 0xFC else 0
    return scope, address.packed[11:13] != b"\xff\xfe", text


@dataclass(frozen=True)
class ShownAddresses:
    """What the table shows for one device."""

    ipv4: list[str] = field(default_factory=list)
    ipv6: str | None = None
    more_ipv6: list[str] = field(default_factory=list)

    @property
    def first(self) -> str | None:
        """The address the IP column sorts by."""
        return self.ipv4[0] if self.ipv4 else self.ipv6


def shown_addresses(primary: str | None, rows: list[DeviceAddress]) -> ShownAddresses:
    """Current IPv4 addresses (primary first) and the most useful current IPv6 address."""
    current: dict[bool, list[str]] = {}
    for is_ipv6 in (False, True):
        family = [row for row in rows if (":" in row.address) == is_ipv6]
        newest = max((row.last_seen for row in family), default=None)
        current[is_ipv6] = [row.address for row in family if row.last_seen == newest]
    ipv4, ipv6 = sorted(current[False]), sorted(current[True], key=_ipv6_preference)
    if primary:
        if ":" not in primary:
            ipv4 = [primary, *(address for address in ipv4 if address != primary)]
        elif not ipv6:
            ipv6 = [primary]
    return ShownAddresses(ipv4, ipv6[0] if ipv6 else None, ipv6[1:])
