"""Join observations using exact IP or hardware addresses, keeping evidence and alerts separate."""

import json
import statistics
from collections import Counter, defaultdict
from datetime import timedelta
from typing import Any

from sqlalchemy.orm import Session

from src import security_feed as feed
from src.events import catalogue
from src.events.facts import CycleFacts
from src.events.store import Alerting, general_setting, resolve, safe
from src.models import Device, EventState, Notification, TrafficHour
from src.presence_calendar import as_naive_utc
from src.routers.audit import LEVELS, risk

KEYS = (
    catalogue.SECURITY,
    catalogue.INBOUND,
    catalogue.ARP_SPOOFING,
    catalogue.EVIL_TWIN,
    catalogue.UNKNOWN_JOINS,
    catalogue.NEW_PORT,
    catalogue.PORT_OPENING,
    catalogue.SECOND_DHCP,
    catalogue.DNS_CHANGED,
    catalogue.SUSPICIOUS_VISIBLE,
    catalogue.GUEST_JOINS,
    catalogue.ROUTER_CHANGED,
    catalogue.SCANNER_FAILING,
)
Finding = tuple[str, str, str, str]


def recent(session: Session, subject: str) -> dict[str, Any]:
    row = session.get(EventState, (catalogue.SECURITY, subject))
    return json.loads(row.data) if row else {}


def dashboard(session: Session) -> dict[str, Any]:
    rules = [resolve(session, key) for key in KEYS]
    alerts = (
        session.query(Notification)
        .filter(Notification.kind.in_([r.spec.kind for r in rules]))
        .order_by(Notification.id.desc())
        .limit(100)
        .all()
    )
    return {
        "audits": [
            json.loads(row.data)
            for row in session.query(EventState)
            .filter(EventState.key == catalogue.SECURITY, EventState.subject.startswith("audit|"))
            .order_by(EventState.subject)
        ],
        "risk": risk,
        "first_page": feed.first_page(),
        "rules": rules,
        "alerts": alerts,
        "active": general_setting(session)[0],
        "sources": feed.status(),
        "observations": recent(session, "observations").get("rows", []),
        "imports": list(recent(session, "imported").values())[::-1],
        "samples": recent(session, "traffic").get("samples", 0),
    }


def import_log(session: Session, source: str, text: str, now: Any) -> int:
    imported = recent(session, "imported")
    added = feed.parse_export(text, source)
    new = len(set(added) - set(imported))
    if new:
        imported.update(added)
        session.merge(
            EventState(
                key=catalogue.SECURITY,
                subject="imported",
                updated_at=as_naive_utc(now),
                data=json.dumps(dict(list(imported.items())[-500:])),
            )
        )
        session.commit()
    return new


def _log_signals(options: dict[str, Any], records: list[tuple[float, str, str, str, str]]) -> list[Finding]:
    counts: Counter[tuple[str, str, str]] = Counter()
    targets: dict[str, set[str]] = defaultdict(set)
    limits = {"Failed login": options["failures"], "Firewall block": options["blocks"]}
    hits = []
    for _, source, kind, actor, target in records:
        counts[source, kind, actor] += 1
        if kind == "Firewall block" and actor != "unknown":
            targets[actor].add(target)
    for (source, kind, actor), n in counts.items():
        if n >= limits.get(kind, 1):
            hits.append((source, kind, actor, f"{n} matching messages from {source} in 60 seconds"))
    for actor, peers in targets.items():
        if len(peers) >= options["destinations"]:
            hits.append(
                (
                    "ASUS",
                    "Unusual blocked connections",
                    actor,
                    f"{len(peers)} distinct blocked destinations in 60 seconds",
                )
            )
    return hits


def _traffic(alerting: Alerting, volumes: dict[str, int]) -> list[Finding]:
    hits = []
    state = alerting.get("traffic") or {}
    factor = alerting.options["multiplier"]
    end = alerting.now.replace(minute=0, second=0, microsecond=0)
    if state.get("hour") != end.isoformat():
        totals: dict[tuple[str, str], list[int]] = defaultdict(list)
        rows = (
            alerting.session.query(TrafficHour)
            .filter(TrafficHour.hour >= end - timedelta(hours=25), TrafficHour.hour < end, TrafficHour.subject != "*")
            .order_by(TrafficHour.hour)
        )
        for row in rows:
            key = row.router, row.subject
            size = row.down_bytes + row.up_bytes
            past = totals[key]
            if (
                row.hour == end - timedelta(hours=1)
                and len(past) >= 6
                and size >= max(100 * 1024**2, factor * statistics.mean(past))
            ):
                hits.append(
                    (
                        "Router counters",
                        "Hourly traffic spike",
                        row.subject,
                        f"{size / 1024**2:.1f} MiB in the last full hour on {row.router}",
                    )
                )
            past.append(size)
        state.update(hour=end.isoformat(), samples=len(totals))
    previous = state.get("wifi", {})
    current = {}
    if volumes:
        known = alerting.session.query(Device.mac_address).filter(
            Device.ip_address.isnot(None), Device.merged_into.is_(None)
        )
        for (mac,) in known:
            size = volumes.get(mac, 0)
            if not size:
                continue
            history = previous.get(mac, [])
            if len(history) >= 6 and size >= max(1024**2, factor * statistics.mean(history)):
                hits.append(
                    (
                        "Wi-Fi monitor",
                        "Observed traffic spike",
                        mac,
                        f"{size / 1024**2:.1f} MiB of sampled frames this interval. Channel changes affect counts.",
                    )
                )
            current[mac] = [*history[-19:], size]
    state["wifi"] = {**previous, **current}
    state["wifi"] = dict(list(state["wifi"].items())[-300:])
    alerting.put("traffic", state)
    return hits


def _correlate(alerting: Alerting, rows: list[dict[str, str]]) -> list[Finding]:
    sources: dict[str, set[str]] = defaultdict(set)
    cutoff = alerting.now - timedelta(minutes=10)
    devices = alerting.session.query(Device.mac_address, Device.ip_address).filter(
        Device.ip_address.isnot(None), Device.merged_into.is_(None)
    )
    identities = {ip: mac for mac, ip in devices}
    for row in rows:
        if row["at"] >= cutoff.isoformat() and row["actor"] != "unknown":
            sources[identities.get(row["actor"], row["actor"])].add(row["source"])
    alerts = (
        alerting.session.query(Notification)
        .filter(
            Notification.created_at >= cutoff,
            Notification.kind.in_([catalogue.BY_KEY[key].kind for key in KEYS if key != catalogue.SECURITY]),
        )
        .limit(300)
    )
    for alert in alerts:
        if alert.mac_address:
            sources[alert.mac_address].add("Inventory")
        if alert.kind == catalogue.BY_KEY[catalogue.INBOUND].kind:
            for ip in feed.addresses(alert.title):
                sources[identities.get(ip, ip)].add("Inbound")
    return [
        ("Correlation", "Related security signals", actor, "Seen by " + ", ".join(sorted(names)) + " within 10 minutes")
        for actor, names in sources.items()
        if len(names) >= 2
    ]


def _review(alerting: Alerting, label: str, values: dict[str, str]) -> None:
    subject = "audit|" + label
    saved = alerting.get(subject) or {}
    baseline = saved.get("baseline", {})
    for name, value in values.items():
        if not value:
            continue
        old = baseline.get(name)
        baseline[name] = value
        if not old or old == value:
            continue
        title = f"{name} changed"
        if name.startswith("Wi-Fi "):
            if LEVELS[value] >= LEVELS[old]:
                continue
            title = f"{name} encryption weakened"
        elif name == "Router accounts" and int(value.split()[0]) > int(old.split()[0]):
            title = "Router account count increased"
        elif name.startswith("WireGuard peer slot ") and value == "On":
            title = f"{name} enabled"
        alerting.alert(
            f"{subject}|{name}|{value}",
            title,
            f"{safe(label)} · {name} changed from {old} to {value}. Review the router settings if unexpected.",
        )
    alerting.put(subject, {"label": label, "at": alerting.stamp(), "values": values, "baseline": baseline})


def _batch_blocks(alerting: Alerting, hits: list[Finding]) -> list[Finding]:
    """Batch threshold crossings across addresses, without counting overlapping windows as packets."""
    hours = alerting.options["block_digest_hours"]
    key = "firewall-digest"
    pending = alerting.get(key)
    if pending and (not hours or alerting.since(pending["start"]) >= timedelta(hours=hours)):
        examples = ", ".join(pending["examples"])
        alerting.alert(
            f"{key}|{pending['start']}",
            "Firewall block summary",
            f"Since {pending['start'][:19]} UTC, {pending['windows']} source checks reached the block threshold. "
            f"Examples: {examples}. Windows may overlap. See Security for details.",
        )
        alerting.drop(key)
        alerting.session.flush()
        pending = None
    if not hours:
        return hits
    immediate = []
    changed = False
    for source, kind, actor, detail in hits:
        if kind != "Firewall block":
            immediate.append((source, kind, actor, detail))
            continue
        if not pending:
            pending = {"start": alerting.stamp(), "examples": [], "windows": 0}
        pending["windows"] += 1
        example = f"{source} {actor}"
        if len(pending["examples"]) < 5 and example not in pending["examples"]:
            pending["examples"].append(example)
        changed = True
    if changed and pending:
        alerting.put(key, pending)
    return immediate


def check_security(alerting: Alerting, facts: CycleFacts) -> None:
    for router in facts.routers:
        if router.audit and not router.error:
            _review(alerting, router.router, router.audit)
    if not facts.security_tick:
        return
    records, frames, volumes = feed.snapshot()
    options = alerting.options
    hits = _log_signals(options, records)
    for (kind, bssid), count in Counter((kind, mac) for _, kind, mac in frames).items():
        limit = options["auth_frames" if kind == "Authentication" else "disconnects"]
        if count >= limit:
            hits.append(
                ("Wi-Fi monitor", kind + " burst", bssid, f"{count} frames in 60 seconds. Addresses can be spoofed.")
            )
    hits.extend(_traffic(alerting, volumes))
    receiver = feed.status().get("Receiver", "")
    if receiver.startswith("Cannot bind"):
        hits.append(("Syslog", "Receiver unavailable", "unknown", receiver))
    previous = alerting.get("observations") or {}
    rows = previous.get("rows", [])
    fresh = [
        {"at": alerting.stamp(), "source": source, "kind": kind, "actor": actor, "detail": detail}
        for source, kind, actor, detail in hits[:100]
    ]
    if fresh:
        rows = (fresh + rows)[:200]
        alerting.put("observations", {"rows": rows})
    combined = _correlate(alerting, rows) if rows else []
    immediate = _batch_blocks(alerting, hits)
    sent = 0
    for source, kind, actor, detail in [*combined, *immediate]:
        if alerting.alert(f"{source}|{kind}|{actor}", f"{kind} · {source}", f"{actor} · {detail}"):
            sent += 1
            if sent >= 5:
                break
