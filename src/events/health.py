"""Alerts about health: failing scanners and worsening ping."""

from datetime import datetime
from statistics import median
from typing import Any

from src.device_dedup import made_up_macs
from src.events.facts import CycleFacts
from src.events.store import Alerting, safe
from src.models import Device, PresenceWatch, VisibilityWindow
from src.notifications import clock_marker
from src.number_format import compact_number
from src.presence_calendar import as_naive_utc, as_utc, run_tolerance

_HISTORY = 120
_MIN_HISTORY = 5
_LATENCY_PINGS = 5


def check_scanners(alerting: Alerting, facts: CycleFacts) -> None:
    """Report scanners that keep failing or went silent."""
    options = alerting.options
    ignored = {name.casefold() for name in options["ignore"]}
    for name in sorted(set(facts.scanner_results) | set(facts.scanner_failures)):
        shown = name.removeprefix("Plugin ")
        if name.casefold() in ignored or shown.casefold() in ignored:
            continue
        state = alerting.get(name) or {"failed": 0, "empty": 0, "worked": False, "told": False}
        error = facts.scanner_failures.get(name)
        found = facts.scanner_results.get(name, 0)
        if error:
            state["failed"] += 1
        else:
            state["failed"] = 0
            state["empty"] = 0 if found else state["empty"] + 1
            state["worked"] = state["worked"] or found > 0
        silent = bool(options["silent_rounds"]) and state["worked"] and state["empty"] >= options["silent_rounds"]
        broken = state["failed"] >= options["failures"] or silent
        if broken and not state["told"]:
            state["told"] = True
            if error:
                title = f"{safe(shown)} scanner keeps failing"
                detail = f"It failed {state['failed']} time(s) in a row: {safe(error, 200)}"
            else:
                title = f"{safe(shown)} scanner finds nothing"
                detail = f"It found nothing {state['empty']} times in a row, after working before"
            alerting.alert(
                f"broken|{name}",
                title,
                f"{detail}. Seen {clock_marker(alerting.now)}; what it would detect is being missed.",
            )
        elif state["told"] and not broken and not error:
            state["told"] = False
            if options["recovered"]:
                alerting.alert(
                    f"works|{name}",
                    f"{safe(shown)} scanner works again",
                    f"It succeeded at {clock_marker(alerting.now)}.",
                    priority=2,
                )
        alerting.put(name, state)


def check_ping(alerting: Alerting, facts: CycleFacts) -> None:
    """Report jumps in ping loss and latency."""
    if not facts.config.scan.network_ping_enabled:
        return
    options = alerting.options
    measured = {dev.mac_address: dev for dev in (*facts.arp, *facts.pings) if dev.ping_attempts}
    by_ip = {dev.ip_address: dev for dev in measured.values()}
    done: set[str] = set()
    if options["gateway"]:
        for ip in facts.gateways:
            subject = f"gateway|{ip}"
            if dev := by_ip.get(ip):
                done.add(dev.mac_address)
                _judge(
                    alerting, subject, dev.ping_rtt_ms if dev.ping_replies else None, f"Router {ip}", dev.mac_address
                )
            elif alerting.get(subject) is not None and "ARP" not in facts.scanner_failures:
                _judge(alerting, subject, None, f"Router {ip}", None)  # gone from ARP: that is a lost ping
    chosen: set[str] = set()
    if options["watched"]:
        chosen.update(mac for (mac,) in alerting.session.query(PresenceWatch.mac_address))
    if options["statuses"]:
        rows = alerting.session.query(Device.mac_address).filter(Device.trust_status.in_(options["statuses"]))
        chosen.update(mac for (mac,) in rows)
    for mac in chosen - done:
        if (dev := measured.get(mac)) and mac not in made_up_macs(dev.ip_address):
            rtt = dev.ping_rtt_ms if dev.ping_replies else None
            _judge(alerting, f"device|{mac}", rtt, alerting.title_name(mac), mac)


def _loss(samples: list[float | None]) -> float:
    return 100 * sum(sample is None for sample in samples) / len(samples)


def _judge(alerting: Alerting, subject: str, rtt: float | None, name: str, mac: str | None) -> None:
    """``usual`` learns from pings older than the window, and not while something is wrong."""
    options = alerting.options
    state: dict[str, Any] = alerting.get(subject) or {"usual": [], "recent": [], "bad": None}
    usual: list[float | None] = state["usual"]
    recent: list[float | None] = [*state["recent"], rtt]
    while len(recent) > options["window"]:
        oldest = recent.pop(0)
        if not state["bad"]:
            usual.append(oldest)
    state.update(usual=usual[-_HISTORY:], recent=recent)
    usual = state["usual"]

    if len(recent) == options["window"] and len(usual) >= _MIN_HISTORY:
        loss, usual_loss = _loss(recent), _loss(usual)
        replies = [sample for sample in recent if sample is not None][-_LATENCY_PINGS:]
        usual_replies = [sample for sample in usual if sample is not None]
        problems = []
        rise = options["loss_increase"]
        # Once reported, it has to improve halfway before it counts as normal again.
        if loss - usual_loss >= (rise / 2 if state["bad"] else rise):
            problems.append(f"loss is {compact_number(loss)}% (usually {compact_number(usual_loss)}%)")
        if len(replies) == _LATENCY_PINGS and len(usual_replies) >= _MIN_HISTORY:
            now_ms, usual_ms = median(replies), median(usual_replies)
            if now_ms >= usual_ms * options["latency_factor"] and now_ms - usual_ms >= options["latency_extra"]:
                problems.append(f"latency is {compact_number(now_ms)} ms (usually {compact_number(usual_ms)} ms)")
        if problems and not state["bad"]:
            state["bad"] = alerting.stamp()
            who = f" {alerting.who(mac)}:" if mac else ""
            alerting.alert(
                f"worse|{subject}",
                f"Ping got worse: {safe(name)}",
                f"As of {clock_marker(alerting.now)},{who} {' and '.join(problems)}.",
                mac=mac,
            )
        elif state["bad"] and not problems:
            state["bad"] = None
            if options["recovered"]:
                alerting.alert(
                    f"normal|{subject}",
                    f"Ping is back to normal: {safe(name)}",
                    f"Normal again at {clock_marker(alerting.now)}.",
                    mac=mac,
                    priority=2,
                )
    alerting.put(subject, state)


def check_important_offline(alerting: Alerting, facts: CycleFacts) -> None:
    """A server, NAS or printer went offline."""
    options = alerting.options
    categories = [name for name, wanted in (("nas", options["nas"]), ("printer", options["printers"])) if wanted]
    devices = (
        alerting.session.query(Device)
        .filter(
            Device.merged_into.is_(None),
            Device.trust_status.in_(options["statuses"]) | Device.category.in_(categories),
            Device.trust_status.not_in(("spare", "repair", "retired")),  # expected to be off
        )
        .all()
    )
    wanted = {device.mac_address: device for device in devices}
    for subject in alerting.subjects():
        if subject not in wanted:
            alerting.drop(subject)
    if not wanted:
        return
    started = as_naive_utc(as_utc(facts.started))
    seen = {
        mac
        for (mac,) in alerting.session.query(VisibilityWindow.mac_address)
        .filter(VisibilityWindow.mac_address.in_(list(wanted)), VisibilityWindow.last_seen >= started)
        .distinct()
    }
    longest = run_tolerance(facts.config.scan.interval_seconds)
    lan_scan_failed = "ARP" in facts.scanner_failures
    for mac, device in wanted.items():
        state = alerting.get(mac)
        if mac in seen:
            if state and state["told"] and options["recovered"]:
                alerting.alert(
                    f"online|{mac}",
                    f"{alerting.title_name(mac)} is online again",
                    f"{alerting.who(mac)} was seen again at {clock_marker(alerting.now)}.",
                    mac=mac,
                    priority=2,
                )
            fresh = {"seen": alerting.stamp(), "round": alerting.stamp(), "missed": 0.0, "told": False}
            alerting.put(mac, fresh)
            continue
        if state is None or state["told"]:
            continue  # never seen since switching on, or already reported
        if not lan_scan_failed:  # a pause of the collector counts as one interval, a failed scan not at all
            state["missed"] += min(alerting.since(state["round"]), longest).total_seconds()
        state["round"] = alerting.stamp()
        if state["missed"] >= options["offline_minutes"] * 60:
            state["told"] = True
            where = f" at {safe(device.ip_address)}" if device.ip_address else ""
            alerting.alert(
                f"offline|{mac}",
                f"{alerting.title_name(mac)} is offline",
                f"{alerting.who(mac)}{where} was last seen {clock_marker(datetime.fromisoformat(state['seen']))}.",
                mac=mac,
            )
        alerting.put(mac, state)
