"""Fold records with a made-up MAC address into the device they turned out to be.

A host that answers a ping sweep or SNMP without an ARP entry is stored under a MAC made up from its IPv4
address. When the real MAC of that address becomes known, the made-up record is hidden (``merged_into``).
A wrong fold would hide a device, so this is conservative:

* only a live ARP, mDNS or SSDP answer counts, not a DHCP lease or a static ARP entry;
* not when two MACs claim the address, or one MAC answers for many addresses (proxy ARP);
* not when the made-up record was last seen over a day ago (the address may have been given to another
  device) or the host names differ;
* no history is moved or deleted, and a hidden record that is seen by itself again is shown again.
"""

import logging
from collections import defaultdict
from collections.abc import Iterable
from datetime import datetime, timedelta
from ipaddress import ip_address
from typing import TYPE_CHECKING

from sqlalchemy import func
from sqlalchemy.orm import Session

from src.models import Device, DeviceAddress, PresenceWatch, VisibilityWindow
from src.network_discovery import MAX_ADDRESSES_ONE_DEVICE, NetworkDevice, ip_to_pseudo_mac
from src.presence_calendar import as_naive_utc, as_utc

if TYPE_CHECKING:
    from src.mdns_scanner import MdnsDevice
    from src.ssdp_scanner import SsdpDevice

logger = logging.getLogger(__name__)

FOLD_WITHIN = timedelta(days=1)
# How long a confirmed address still identifies a folded device when a ping is answered without an ARP entry.
CONFIRMED_FOR = timedelta(hours=1)
_LIVE_SOURCES = ("arp", "mdns", "ssdp")
_NOT_LIVE_ARP_TYPES = frozenset({"static", "statisch", "permanent", "noarp", "dhcp", "ping"})


def snmp_synthetic_mac(ip: str) -> str:
    """The stand-in MAC of an SNMP host without an ARP entry."""
    return "00:00:" + ":".join(f"{int(part):02X}" for part in ip.split("."))


def made_up_macs(ip: str) -> set[str]:
    """Every MAC that Net Sentry could have made up for this IPv4 address."""
    try:
        if ip_address(ip).version != 4:
            return set()
    except ValueError:
        return set()
    return {ip_to_pseudo_mac(ip), snmp_synthetic_mac(ip)}


def is_live(device: NetworkDevice) -> bool:
    """Whether an entry of the ARP list proves that the device has the address right now."""
    return (device.arp_type or "").lower() not in _NOT_LIVE_ARP_TYPES


def live_address_owners(
    arp: list[NetworkDevice], mdns: Iterable["MdnsDevice"], ssdp: Iterable["SsdpDevice"]
) -> dict[str, str]:
    """IPv4 address -> real MAC, where this cycle's evidence is unambiguous."""
    claims: list[tuple[str, str]] = []
    for device in arp:
        if is_live(device):
            claims.extend((ip, device.mac_address) for ip in (device.ip_address, *device.other_addresses))
    claims.extend((answer.ip_address, answer.mac_address) for answer in mdns if answer.mac_address)
    claims.extend((answer.ip_address, answer.mac_address) for answer in ssdp if answer.mac_address)
    macs: dict[str, set[str]] = defaultdict(set)
    ips: dict[str, set[str]] = defaultdict(set)
    for ip, mac in claims:
        fakes = made_up_macs(ip)
        if fakes and mac not in fakes:
            macs[ip].add(mac)
            ips[mac].add(ip)
    return {
        ip: next(iter(found))
        for ip, found in macs.items()
        if len(found) == 1 and len(ips[next(iter(found))]) <= MAX_ADDRESSES_ONE_DEVICE
    }


def _names_conflict(first: str | None, second: str | None) -> bool:
    if not first or not second:
        return False
    return first.split(".")[0].casefold() != second.split(".")[0].casefold()


def resolve_unmatched_pings(
    session: Session,
    pings: list[NetworkDevice],
    arp: list[NetworkDevice],
    owners: dict[str, str],
    now: datetime,
) -> list[NetworkDevice]:
    """Ping sweep results to store: without those of known devices, and folded hosts under their real MAC."""
    in_arp = {device.mac_address for device in arp}
    result: list[NetworkDevice] = []
    for ping in pings:
        ip = ping.ip_address
        if ping.mac_address not in made_up_macs(ip):
            result.append(ping)
            continue
        if ip in owners:
            continue
        # A folded host whose ARP entry is missing this time: still that device if confirmed within the hour.
        record = session.query(Device).filter_by(mac_address=ping.mac_address).first()
        if record is not None and record.merged_into:
            target = session.query(Device).filter_by(mac_address=record.merged_into).first()
            latest = (
                session.query(DeviceAddress)
                .filter_by(address=ip)
                .filter(DeviceAddress.source.in_(_LIVE_SOURCES))
                .order_by(DeviceAddress.last_seen.desc())
                .first()
            )
            if (
                target is not None
                and target.ip_address == ip
                and latest is not None
                and latest.mac_address == target.mac_address
                and latest.last_seen >= as_naive_utc(as_utc(now) - CONFIRMED_FOR)
                and not _names_conflict(ping.hostname, target.hostname)
            ):
                if target.mac_address in in_arp:
                    continue
                in_arp.add(target.mac_address)
                # The vendor was looked up from the made-up MAC.
                ping.mac_address, ping.vendor = target.mac_address, None
        result.append(ping)
    return result


def fold_made_up_records(session: Session, owners: dict[str, str], now: datetime) -> int:
    """Hide made-up records of addresses whose real MAC is now known. Returns how many were folded."""
    candidates = {fake: mac for ip, mac in owners.items() for fake in made_up_macs(ip)}
    if not candidates:
        return 0
    session.flush()
    cutoff = as_naive_utc(as_utc(now) - FOLD_WITHIN)
    records = (
        session.query(Device)
        .filter(
            Device.mac_address.in_(list(candidates)),
            Device.device_type.in_(("network", "snmp")),
            Device.merged_into.is_(None),
        )
        .all()
    )
    folded = 0
    for record in records:
        target = session.query(Device).filter_by(mac_address=candidates[record.mac_address]).first()
        if target is None or target.merged_into or _names_conflict(record.hostname, target.hostname):
            continue
        last_seen = (
            session.query(func.max(VisibilityWindow.last_seen))
            .filter(VisibilityWindow.mac_address == record.mac_address)
            .scalar()
        )
        if last_seen is None or last_seen < cutoff:
            continue
        _carry_over_settings(session, record, target)
        record.merged_into = target.mac_address
        record.port_scan_requested_at = None
        record.keep_activity_time()
        logger.info("Folded made-up MAC %s into %s.", record.mac_address, target.mac_address)
        folded += 1
        session.flush()
    return folded


def _carry_over_settings(session: Session, record: Device, target: Device) -> None:
    """What the operator set on the made-up record applies to the real device, unless it has its own."""
    if target.trust_status in (None, "not_set"):
        target.trust_status = record.trust_status
    target.label = target.label or record.label
    target.notes = target.notes or record.notes
    watch = session.query(PresenceWatch).filter_by(mac_address=record.mac_address).first()
    if watch and session.query(PresenceWatch).filter_by(mac_address=target.mac_address).first() is None:
        watch.mac_address = target.mac_address
        # Start from the real device's state (see notifications.initialise_watch), so moving never notifies.
        watch.last_seen_at, watch.leave_notified = None, False
