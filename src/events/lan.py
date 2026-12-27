"""Alerts about who is on the LAN: unknown devices, possible ARP spoofing, suspicious devices."""

from datetime import datetime, timedelta

from sqlalchemy import func

from src.device_dedup import is_live, made_up_macs
from src.events.facts import CycleFacts
from src.events.store import Alerting, safe
from src.models import Device, DeviceAddress, VisibilityWindow
from src.notifications import clock_marker, format_duration
from src.presence_calendar import as_naive_utc, as_utc, collector_intervals, observation_coverage, observed_time

_LISTED = 8


def _observed_since(alerting: Alerting, stamp: str) -> timedelta:
    """Time since ``stamp`` during which the collector was running."""
    start = datetime.fromisoformat(stamp)
    runs = collector_intervals(alerting.session, start - timedelta(days=1))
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
