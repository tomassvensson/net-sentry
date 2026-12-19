"""Alerts about who is on the LAN: unknown devices, possible ARP spoofing, suspicious devices."""

from collections import defaultdict
from datetime import datetime, timedelta

from sqlalchemy import func

from src.device_dedup import is_live, made_up_macs
from src.events.facts import CycleFacts
from src.events.store import Alerting, safe
from src.models import CollectorRun, Device, DeviceAddress, VisibilityWindow
from src.network_discovery import MAX_ADDRESSES_ONE_DEVICE
from src.notifications import clock_marker, format_duration
from src.presence_calendar import as_naive_utc, as_utc, observation_coverage, observed_time

_LISTED = 8


def _observed_since(alerting: Alerting, stamp: str) -> timedelta:
    """Time since ``stamp`` during which the collector was running."""
    start = datetime.fromisoformat(stamp)
    runs = (
        alerting.session.query(CollectorRun.started_at, CollectorRun.last_heartbeat_at, CollectorRun.interval_seconds)
        .filter(CollectorRun.last_heartbeat_at >= start - timedelta(days=1))
        .all()
    )
    return observed_time(observation_coverage(runs, as_utc(alerting.now)), start, alerting.now)


def _on_lan(facts: CycleFacts, without_mac: bool) -> dict[str, str | None]:
    """MAC -> IP of everything that showed itself on the LAN in this cycle."""
    found: dict[str, str | None] = {}
    for dev in facts.arp:
        if is_live(dev):
            found.setdefault(dev.mac_address, dev.ip_address)
    for answer in (*facts.mdns, *facts.ssdp):
        if answer.mac_address:
            found.setdefault(answer.mac_address, answer.ip_address)
    for neighbour in facts.ipv6:
        found.setdefault(neighbour.mac_address, neighbour.ipv6_address)
    if without_mac:
        for other in (*facts.pings, *facts.plugins):
            if other.ip_address and other.mac_address.upper() in made_up_macs(other.ip_address):
                found.setdefault(other.mac_address.upper(), other.ip_address)
    return found


def check_unknown_joins(alerting: Alerting, facts: CycleFacts) -> None:
    """Report unrecognised devices that are new on the LAN (or back, if wanted)."""
    options = alerting.options
    present = _on_lan(facts, options["without_mac"])
    learning = alerting.get("_learned") is None
    if learning:
        if not present:
            return
        earlier = alerting.session.query(DeviceAddress.mac_address).distinct().all()
        for (mac,) in earlier:
            alerting.put(mac, {"seen": alerting.stamp()})
        alerting.put("_learned", {"at": alerting.stamp()})

    arrived: list[tuple[str, str | None, bool]] = []
    for mac, ip in present.items():
        state = alerting.get(mac)
        alerting.put(mac, {"seen": alerting.stamp()})
        if learning:
            continue
        new = state is None
        if state is not None:
            away = timedelta(hours=options["away_hours"])
            if not options["returning"] or alerting.since(state["seen"]) < away:
                continue
            if _observed_since(alerting, state["seen"]) < away:
                continue
        device = alerting.device(mac)
        if device is None or device.merged_into or device.is_whitelisted:
            continue
        if set(device.tags).intersection(options["statuses"]):
            arrived.append((mac, ip, new))
    if len(arrived) == 1:
        mac, ip, new = arrived[0]
        title = f"Unknown device {'joined' if new else 'is back on'} the LAN: {alerting.title_name(mac)}"
        vendor = safe(getattr(alerting.device(mac), "vendor", None))
        message = (
            f"{alerting.who(mac)}{f', {vendor},' if vendor else ''} at {safe(ip)}, "
            f"seen {clock_marker(alerting.now)}. Choose a tag in the device table if you recognise it."
        )
        alerting.alert(mac, title, message, mac=mac)
    elif arrived:
        listed = [f"{alerting.who(mac)} at {safe(ip)}" for mac, ip, _ in arrived[:_LISTED]]
        if len(arrived) > _LISTED:
            listed.append(f"and {len(arrived) - _LISTED} more")
        alerting.alert(
            "|".join(sorted(mac for mac, _, _ in arrived)),
            f"{len(arrived)} unknown devices joined the LAN",
            f"Seen {clock_marker(alerting.now)}: {'; '.join(listed)}.",
        )


def check_arp_spoofing(alerting: Alerting, facts: CycleFacts) -> None:
    """Report a changed gateway MAC and IPs claimed by two MACs."""
    expected = set(alerting.options["expected_macs"])
    if alerting.options["gateway_change"]:
        _check_gateways(alerting, facts, expected)
    if alerting.options["ip_conflict"]:
        _check_conflicts(alerting, facts, expected)


def _check_gateways(alerting: Alerting, facts: CycleFacts, expected: set[str]) -> None:
    for gateway in facts.gateways:
        owners = {
            dev.mac_address
            for dev in facts.arp
            if dev.arp_type not in ("dhcp", "ping") and gateway in (dev.ip_address, *dev.other_addresses)
        }
        if not owners:
            continue
        subject = f"gateway|{gateway}"
        state = alerting.get(subject)
        if state is None:
            alerting.put(subject, {"mac": min(owners)})
            continue
        if state["mac"] in owners:
            continue  # a second claimant is reported as a conflict
        mac = min(owners)
        alerting.put(subject, {"mac": mac})
        if mac in expected:
            continue
        others = sorted(
            {ip for dev in facts.arp if dev.mac_address == mac for ip in (dev.ip_address, *dev.other_addresses)}
            - {gateway}
        )
        also = f" The new MAC also answers for {', '.join(others[:5])}." if others else ""
        alerting.alert(
            f"{subject}|{mac}",
            f"Gateway {gateway} has a different MAC address",
            f"It was {alerting.who(state['mac'])} and is now {alerting.who(mac)}, seen {clock_marker(alerting.now)}."
            f"{also} Possible ARP spoofing, unless you replaced the router or changed networks.",
            mac=mac,
        )


def _check_conflicts(alerting: Alerting, facts: CycleFacts, expected: set[str]) -> None:
    gateways = set(facts.gateways)
    # (interface, IP): two networks on two adapters may both use 192.168.1.1
    claims: dict[tuple[str, str], set[str]] = defaultdict(set)
    for dev in facts.arp:
        if not is_live(dev) or dev.mac_address in made_up_macs(dev.ip_address):
            continue
        ips = [dev.ip_address, *dev.other_addresses]
        if len(ips) > MAX_ADDRESSES_ONE_DEVICE:
            ips = [ip for ip in ips if ip in gateways]  # proxy ARP answers for everyone
        for ip in ips:
            claims[(dev.interface or "", ip)].add(dev.mac_address)
    window = timedelta(minutes=alerting.options["flip_minutes"])
    for (interface, ip), macs in claims.items():
        subject = f"claim|{interface}|{ip}"
        history: list[list[str]] = (alerting.get(subject) or {"history": []})["history"]
        conflict: set[str] = set(macs) if len(macs) > 1 else set()
        if len(macs) == 1:
            mac = next(iter(macs))
            if not history or history[-1][0] != mac:
                history.append([mac, alerting.stamp()])
                if len(history) >= 3 and history[-3][0] == mac and alerting.since(history[-2][1]) <= window:
                    conflict = {mac, history[-2][0]}
                alerting.put(subject, {"history": history[-4:]})
        if len(conflict - expected) < 2:
            continue
        pair = sorted(conflict)
        alerting.alert(
            f"conflict|{interface}|{ip}|{pair}",
            f"Two MAC addresses claim {safe(ip)}",
            f"{' and '.join(alerting.who(mac) for mac in pair[:4])} both claim {safe(ip)}, "
            f"seen {clock_marker(alerting.now)}. Possible ARP spoofing, or an IP address conflict.",
            mac=None,
        )


def check_suspicious_visible(alerting: Alerting, facts: CycleFacts) -> None:
    """Report devices with a watched status becoming visible."""
    options = alerting.options
    marked = (
        alerting.session.query(Device)
        .filter(Device.has_any_tag(options["statuses"]), Device.merged_into.is_(None))
        .all()
    )
    macs = {device.mac_address for device in marked}
    for subject in alerting.subjects():
        if subject not in macs:
            alerting.drop(subject)  # status changed: start afresh if it is ever set again
    if not macs:
        return
    started = as_naive_utc(as_utc(facts.started))
    seen = (
        alerting.session.query(VisibilityWindow.mac_address, func.max(VisibilityWindow.last_seen))
        .filter(VisibilityWindow.mac_address.in_(list(macs)), VisibilityWindow.last_seen >= started)
        .group_by(VisibilityWindow.mac_address)
        .all()
    )
    away = timedelta(minutes=options["away_minutes"])
    by_mac = {device.mac_address: device for device in marked}
    for mac, last_seen in seen:
        state = alerting.get(mac)
        alerting.put(mac, {"seen": alerting.stamp()})
        note = ""
        if state is not None:
            if alerting.since(state["seen"]) <= away:
                continue
            observed = _observed_since(alerting, state["seen"])
            if observed < away:
                continue
            note = f" It had not been seen for {format_duration(observed)}."
        where = safe(by_mac[mac].ip_address)
        status = next(tag for tag in by_mac[mac].tags if tag in options["statuses"]).replace("_", " ")
        alerting.alert(
            mac,
            f"{status.capitalize()} device visible: {alerting.title_name(mac)}",
            f"{alerting.who(mac)}{f' at {where}' if where else ''} was seen {clock_marker(last_seen)}.{note}",
            mac=mac,
        )
