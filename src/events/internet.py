"""Alerts from the router about the internet connection and the DSL line."""

import itertools
from datetime import timedelta
from statistics import median
from typing import Any

from src.events.facts import CycleFacts
from src.events.store import Alerting, safe
from src.notifications import clock_marker, format_duration
from src.number_format import compact_number
from src.routers.status import RouterState

_HISTORY = 120
_MIN_HISTORY = 5


def check_internet(alerting: Alerting, facts: CycleFacts) -> None:
    """Internet down, and back with how long it was down."""
    for router in facts.routers:
        _check_connection(alerting, router)


def _check_connection(alerting: Alerting, router: RouterState) -> None:
    options = alerting.options
    if not router.reachable:
        if not options["router_silent"]:
            return
        problem = "silent"
    elif router.error or router.connection is None:
        return  # unknown, which is neither up nor down
    else:
        problem = "" if router.connection == "Connected" else "down"
    subject = f"internet|{router.router}"
    state = alerting.get(subject) or {"since": None, "problem": "", "told": False, "uptime": None}
    name = safe(router.router)
    if problem:
        if state["problem"] != problem:
            # The outage began with the first problem, also when it changes from "silent" to "down".
            state.update(problem=problem, since=state["since"] or alerting.stamp())
        if not state["told"] and alerting.since(state["since"]) >= timedelta(minutes=options["down_minutes"]):
            state["told"] = True
            if problem == "silent":
                title = f"{name} does not answer"
                detail = "The router cannot be reached, so the internet is probably down too"
            else:
                title = "Internet is down"
                error = safe(router.connection_error)
                reason = f", {error}" if error and error != "ERROR_NONE" else ""
                detail = f"{name} reports {safe(router.connection)}{reason}"
            since = alerting.now - alerting.since(state["since"])
            alerting.alert(f"down|{subject}|{state['since']}", title, f"{detail}, since {clock_marker(since)}.")
    else:
        if state["told"]:
            lasted = format_duration(alerting.since(state["since"]))
            if options["back"]:
                alerting.alert(
                    f"back|{subject}|{state['since']}",
                    f"Internet is back after {lasted}",
                    f"{name} is connected again at {clock_marker(alerting.now)}. It was down for about {lasted}.",
                )
        elif options["short_drops"]:
            before, now = state["uptime"], router.connection_uptime
            if before is not None and now is not None and now < before:
                alerting.alert(
                    f"drop|{subject}",
                    "Internet reconnected",
                    f"{name} reconnected {format_duration(timedelta(seconds=now))} before "
                    f"{clock_marker(alerting.now)}, after a short interruption.",
                )
        state.update(problem="", since=None, told=False, uptime=router.connection_uptime)
    alerting.put(subject, state)


def check_dsl_sync(alerting: Alerting, facts: CycleFacts) -> None:
    """DSL resyncs and lower sync rates."""
    for router in facts.routers:
        if not router.error and router.dsl_status is not None:
            _check_sync(alerting, router)


def _check_sync(alerting: Alerting, router: RouterState) -> None:
    options = alerting.options
    subject = f"sync|{router.router}"
    empty: dict[str, Any] = {"up": None, "retrains": None, "down": [], "upload": [], "low": []}
    state = alerting.get(subject) or empty
    up = router.dsl_status == "Up"
    counted = None not in (state["retrains"], router.retrains) and (router.retrains or 0) > state["retrains"]
    rates = ""
    if router.rate_down_kbit and router.rate_up_kbit:
        rates = f" Now {_mbit(router.rate_down_kbit)} down and {_mbit(router.rate_up_kbit)} up."
    if options["resync"] and up and (state["up"] is False or counted):
        alerting.alert(
            f"resync|{subject}",
            "DSL line resynchronised",
            f"{safe(router.router)} synchronised again, noticed {clock_marker(alerting.now)}.{rates}",
        )
    state["up"] = up
    if router.retrains is not None:
        state["retrains"] = router.retrains
    if up and options["drop_percent"]:
        directions = (("down", "Downstream", router.rate_down_kbit), ("upload", "Upstream", router.rate_up_kbit))
        for key, label, rate in directions:
            if not rate:
                continue
            usual = median(state[key]) if state[key] else None
            if usual and rate <= usual * (1 - options["drop_percent"] / 100):
                if key not in state["low"]:
                    state["low"].append(key)
                    alerting.alert(
                        f"rate|{subject}|{key}",
                        f"{label} DSL rate dropped",
                        f"{label} is {_mbit(rate)}, usually {_mbit(usual)}, seen {clock_marker(alerting.now)}.",
                    )
            else:
                if key in state["low"]:
                    state["low"].remove(key)
                state[key] = [*state[key], rate][-_HISTORY:]
    alerting.put(subject, state)


def _mbit(kbit: float) -> str:
    return f"{compact_number(kbit / 1000)} Mbit/s"


def check_dsl_quality(alerting: Alerting, facts: CycleFacts) -> None:
    """CRC errors and noise margin."""
    for router in facts.routers:
        if not router.error and router.dsl_status is not None:
            _check_quality(alerting, router)


def _check_quality(alerting: Alerting, router: RouterState) -> None:
    options = alerting.options
    subject = f"quality|{router.router}"
    state: dict[str, Any] = alerting.get(subject) or {"crc": [], "usual": {}, "bad": []}
    problems: dict[str, str] = {}
    if options["crc_errors"] and router.crc_errors is not None:
        samples = state["crc"]
        if samples and router.crc_errors < samples[-1][1]:
            samples = []  # the counter restarted
        window = timedelta(minutes=options["window_minutes"])
        samples = [sample for sample in samples if alerting.since(sample[0]) <= window][-499:]
        if samples:
            new = router.crc_errors - samples[0][1]
            if new >= options["crc_errors"]:
                problems["crc"] = f"{new} CRC errors within {options['window_minutes']} min"
        state["crc"] = [*samples, [alerting.stamp(), router.crc_errors]]
    for key, label, margin in (("down", "downstream", router.margin_down_db), ("up", "upstream", router.margin_up_db)):
        if margin is None:
            continue
        history = state["usual"].get(key, [])
        usual = median(history) if len(history) >= _MIN_HISTORY else None
        if options["margin_low"] and margin < options["margin_low"]:
            problems[key] = f"{label} noise margin is only {compact_number(margin)} dB"
        elif options["margin_drop"] and usual is not None and usual - margin >= options["margin_drop"]:
            problems[key] = (
                f"{label} noise margin fell to {compact_number(margin)} dB (usually {compact_number(usual)})"
            )
        if key not in problems:
            state["usual"][key] = [*history, margin][-_HISTORY:]
    worse = [text for key, text in problems.items() if key not in state["bad"]]
    if worse:
        alerting.alert(
            f"quality|{subject}|{sorted(problems)}",
            "DSL line quality got worse",
            f"As of {clock_marker(alerting.now)}: {'; '.join(worse)}. This often comes before dropouts.",
        )
    elif state["bad"] and not problems and options["recovered"]:
        alerting.alert(
            f"normal|{subject}",
            "DSL line quality is back to normal",
            f"Errors and noise margin are normal again at {clock_marker(alerting.now)}.",
            priority=2,
        )
    state["bad"] = sorted(problems)
    alerting.put(subject, state)


def check_public_ip(alerting: Alerting, facts: CycleFacts) -> None:
    """The public IP changed."""
    for router in facts.routers:
        if router.error or not router.external_ip:
            continue
        subject = f"address|{router.router}"
        state = alerting.get(subject)
        alerting.put(subject, {"ip": router.external_ip})
        if state is None or state["ip"] == router.external_ip:
            continue
        detail = "Remote access that uses the old address stops working."
        if alerting.options["show_address"]:
            detail = f"It was {safe(state['ip'])} and is now {safe(router.external_ip)}. {detail}"
        alerting.alert(
            f"{subject}|{router.external_ip}",
            "Public IP address changed",
            f"Noticed {clock_marker(alerting.now)}. {detail}",
        )


def check_quality(alerting: Alerting, facts: CycleFacts) -> None:
    from src.link_quality import Stats
    from src.models import LinkQuality

    options = alerting.options
    minutes = options["minutes"]
    since = alerting.now - timedelta(minutes=minutes)
    rows = (
        alerting.session.query(LinkQuality)
        .filter(LinkQuality.at > since, LinkQuality.at <= alerting.now, LinkQuality.hourly.is_(False))
        .order_by(LinkQuality.at)
        .all()
    )
    if not rows or alerting.now - rows[-1].at > timedelta(seconds=25) or rows[0].at - since > timedelta(seconds=15):
        return
    if any(b.at - a.at > timedelta(seconds=25) for a, b in itertools.pairwise(rows)):
        return
    for name in rows[-1].data["ping"]:
        if name == "Router" and not options["router"]:
            continue
        stats = Stats()
        for i, row in enumerate(rows):
            # The first stored delta may be relative to a ping outside this window.
            stats.sample(name, row.data if i else {**row.data, "delta": {}})
        if stats.sent < minutes * 5:
            continue
        values = stats.values()
        reasons = [
            f"{label} {values[k]:g}{unit}"
            for k, label, unit in (("loss", "loss", "%"), ("average", "mean", " ms"), ("jitter", "jitter", " ms"))
            if options[k] and values[k] is not None and values[k] >= options[k]
        ]
        key = "quality|" + name
        if reasons:
            if alerting.alert(
                "bad|" + name,
                f"Internet quality degraded · {name}",
                f"{minutes} min · {stats.sent} pings · " + ", ".join(reasons),
            ):
                alerting.put(key, {"bad": True})
        elif (alerting.get(key) or {}).get("bad") and stats.pairs and stats.hist:
            if options["recovered"]:
                alerting.alert(
                    "ok|" + name, f"Internet quality recovered · {name}", f"Within thresholds over {minutes} min."
                )
            alerting.put(key, {"bad": False})
