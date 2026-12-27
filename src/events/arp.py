"""Local IPv4 ownership changes, passive evidence and router context."""

import json
from collections import defaultdict
from datetime import timedelta
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from src.device_dedup import is_live, made_up_macs
from src.events.catalogue import ARP_SPOOFING
from src.events.facts import CycleFacts
from src.events.store import Alerting, safe
from src.models import ConnectivityPeriod, EventState, LineSample
from src.network_discovery import MAX_ADDRESSES_ONE_DEVICE

HISTORY = "ownership-v1"
INFO = "Informational"
REVIEW = "Suspicious"
HIGH = "Critical"


def history(session: Session) -> dict[str, Any]:
    row = session.get(EventState, (ARP_SPOOFING, HISTORY))
    return json.loads(row.data) if row else {}


def _context(alerting: Alerting, facts: CycleFacts, gateway: str) -> tuple[dict[str, str], str]:
    """Only associate a router with its own configured gateway. Never trust a vendor prefix."""
    session = alerting.session
    since = alerting.now - timedelta(minutes=15)
    nodes: dict[str, str] = {}
    notes = []
    for router in facts.config.routers:
        if urlsplit(router.url).hostname != gateway:
            continue
        samples = (
            session.query(LineSample)
            .filter(
                LineSample.router == router.label,
                LineSample.at >= alerting.now - timedelta(days=1),
                LineSample.at <= alerting.now,
            )
            .order_by(LineSample.at.desc())
        )
        last = samples.first()
        if last and last.at >= since:
            if last.uptime is not None and last.at - timedelta(seconds=last.uptime) >= since:
                notes.append("recent router reboot")
            if last.uptime is None and last.online is not True:
                notes.append("router telemetry unavailable")
        if router.type == "asuswrt":
            inventory = samples.filter(LineSample.ethernet_ports.is_not(None)).first()
            if inventory and inventory.ethernet_ports:
                for key, port in inventory.ethernet_ports.items():
                    mac, sep, _ = key.partition("/")
                    if sep:
                        nodes[mac.upper()] = safe(port.get("node") or "unnamed node")
    if any(urlsplit(r.url).hostname == gateway for r in facts.config.routers[:1]):
        periods = session.query(ConnectivityPeriod.readings).filter(
            ConnectivityPeriod.checked_at >= since, ConnectivityPeriod.started_at <= alerting.now
        )
        for (readings,) in periods:
            if "Router" in readings and readings["Router"] is None:
                notes.append("router reachability loss")
                break
            if all(key in readings and readings[key] is None for key in ("Cloudflare", "Google", "Quad9")):
                notes.append("external connectivity loss")
                break
    return nodes, ", ".join(notes)


def _claims(facts: CycleFacts) -> dict[tuple[str, str], dict[str, str]]:
    claims: dict[tuple[str, str], dict[str, str]] = defaultdict(dict)
    for dev in facts.arp_snapshot if facts.arp_snapshot is not None else facts.arp:
        if not is_live(dev) or dev.mac_address in made_up_macs(dev.ip_address):
            continue
        ips = [dev.ip_address, *dev.other_addresses]
        for ip in ips:
            if len(ips) > MAX_ADDRESSES_ONE_DEVICE and ip not in facts.gateways:
                continue
            state = dev.arp_cache_state or ("cache only" if dev.needs_confirmation else "ARP table")
            claims[(dev.interface or "default", ip)][dev.mac_address] = state if ip == dev.ip_address else "cache alias"
    sample = facts.arp_sample
    for interface, ip, mac in sample.replies:
        claims[interface, ip][mac] = "ARP reply"
    for interface, ip, mac in sample.announcements:
        claims[interface, ip][mac] = "ARP announcement"
    return claims


def _flip(alerting: Alerting, interface: str, ip: str, owners: set[str]) -> set[str]:
    if len(owners) > 1:
        return owners
    subject = f"claim|{interface}|{ip}"
    entries = (alerting.get(subject) or {}).get("history", [])
    mac = next(iter(owners))
    if not entries or entries[-1][0] != mac:
        entries.append([mac, alerting.stamp()])
        alerting.put(subject, {"history": entries[-4:]})
        if (
            len(entries) >= 3
            and entries[-3][0] == mac
            and alerting.since(entries[-2][1]) <= timedelta(minutes=alerting.options["flip_minutes"])
        ):
            return {mac, entries[-2][0]}
    return set()


def _reason(
    gateway: bool, changed: bool, active: set[str], trusted: set[str], conflict: set[str], unexpected: bool
) -> str:
    if unexpected:
        return "Outside trusted list"
    if conflict:
        return "Multiple claims" if len(active) > 1 else "Rapid reversal"
    if trusted and active and active.issubset(trusted):
        return "Trusted gateway"
    if not active:
        return "Stale cache"
    return "Gateway change" if gateway and changed else "Ownership"


def _evaluate(
    alerting: Alerting, facts: CycleFacts, interface: str, ip: str, evidence: dict[str, str], rows: list[dict[str, Any]]
) -> None:
    link = facts.arp_sample.links.get(interface)
    scope = f"{link['scope'] if link else interface}@{ip}"
    gateway = ip in (link["gateways"] if link else facts.gateways)
    subject = ("gateway|" if gateway else "owner|") + scope
    state = alerting.get(subject) or {}
    owners = set(evidence)
    stale = {"stale", "delay", "probe", "incomplete"}
    active = {m for m in owners if evidence[m] not in stale}
    old = state.get("mac")
    if gateway and not state:
        old = (alerting.get(f"gateway|{ip}") or {}).get("mac")
    current = old if old in active or not active else min(active)
    trusted = (
        {
            s.split("=")[1]
            for s in alerting.options["gateway_trust"]
            if s.startswith((scope + "=", f"{interface}@{ip}="))
        }
        if gateway
        else set()
    )
    allowed = set(alerting.options["expected_macs"])
    unexpected = bool(trusted and active - trusted)
    changed = bool(old and current != old)
    conflict = _flip(alerting, link["scope"] if link else interface, ip, active) if active else set()
    announcements = {
        m: n for (iface, address, m), n in facts.arp_sample.announcements.items() if (iface, address) == (interface, ip)
    }
    burst = any(n >= alerting.options["burst"] for n in announcements.values())
    signature = sorted(owners)
    if (
        state.get("owners") == signature
        and not announcements
        and not changed
        and not unexpected
        and not conflict
        and state.get("stale") == sorted(owners - active)
    ):
        return
    alerting.put(subject, {"mac": current, "owners": signature, "stale": sorted(owners - active)})
    nodes, context = _context(alerting, facts, ip) if gateway else ({}, "")
    involved = owners | ({old} if old else set())
    mesh = [f"AiMesh {nodes[m]} ({m})" for m in sorted(involved) if m in nodes]
    detail = ", ".join(filter(None, [*mesh, context]))
    observations = ", ".join(f"{m} ({evidence[m]})" for m in signature[:6])
    takeover = (
        gateway
        and alerting.options["gateway_change"]
        and (unexpected or (changed and current not in allowed | trusted))
    )
    collision = alerting.options["ip_conflict"] and (len(conflict - allowed) >= 2 and not conflict.issubset(trusted))
    level = INFO
    if collision or takeover or burst:
        level = REVIEW
        if gateway and (unexpected or burst or "ARP reply" in evidence.values()):
            level = HIGH
        if gateway and context and set(active).issubset(nodes) and not (unexpected or burst or collision):
            level = INFO
    reason = _reason(gateway, changed, active, trusted, conflict, unexpected)
    if announcements:
        if not conflict and not changed and not unexpected:
            reason = "Unsolicited announcement"
        detail += " " + ", ".join(f"{mac} announced {count} times" for mac, count in sorted(announcements.items())[:4])
    if burst:
        reason = "Announcement burst"

    if (
        not state
        or changed
        or state.get("owners") != signature
        or state.get("stale") != sorted(owners - active)
        or announcements
    ):
        rows.append(
            {
                "at": alerting.stamp(),
                "scope": scope,
                "adapter": link["name"] if link else "",
                "ip": ip,
                "gateway": gateway,
                "macs": signature[:6],
                "evidence": observations,
                "level": level,
                "reason": reason,
                "context": detail.strip(),
                "previous": old,
            }
        )
    display = f"{link['name']} · {ip}" if link else scope
    message = f"{level} · {safe(display)} · {observations}. {detail}".strip()
    priority = min(alerting.options["priority"], {INFO: 1, REVIEW: 3, HIGH: 5}[level])
    if burst:
        alerting.alert(f"burst|{scope}", f"Repeated ARP announcements for {ip}", message, priority=priority)
    elif takeover:
        claimant = min(active - trusted) if unexpected else current
        others = sorted(
            {a for dev in facts.arp if dev.mac_address == claimant for a in [dev.ip_address, *dev.other_addresses]}
            - {ip}
        )
        also = f" Other addresses: {', '.join(others[:5])}." if others else ""
        alerting.alert(
            f"{subject}|{claimant}",
            f"Untrusted gateway claim for {ip}" if unexpected else f"Gateway {ip} has a different MAC address",
            f"{message} Previous: {old or 'no baseline'}.{also}",
            mac=claimant,
            priority=priority,
        )
    elif collision:
        pair = sorted(conflict)
        alerting.alert(
            f"conflict|{scope}|{pair}",
            f"Two MAC addresses claim {safe(ip)}",
            f"{message} Claimants: {', '.join(pair[:4])}.",
            priority=priority,
        )


def check_arp_spoofing(alerting: Alerting, facts: CycleFacts) -> None:
    rows = (alerting.get(HISTORY) or {}).get("rows", [])
    for (interface, ip), evidence in _claims(facts).items():
        _evaluate(alerting, facts, interface, ip, evidence, rows)
    alerting.put(HISTORY, {"rows": rows[-500:], "sample": facts.arp_sample.status})
