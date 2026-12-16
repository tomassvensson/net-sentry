"""Alerts about nearby devices: lingering and leaving."""

from datetime import timedelta
from typing import Any

from src.events.facts import CycleFacts
from src.events.store import Alerting, safe
from src.models import CollectorRun, NearbyDevice, NearbyWatch
from src.nearby_notifications import ANY_DEVICE, display_name, is_muted
from src.notifications import clock_marker, format_duration
from src.presence_calendar import as_utc, run_tolerance

_KEEP_DAYS = 60


def _longest_step(alerting: Alerting) -> timedelta:
    run = alerting.session.query(CollectorRun).order_by(CollectorRun.last_heartbeat_at.desc()).first()
    return run_tolerance(run.interval_seconds) if run else timedelta(minutes=5)


def _own_settings(alerting: Alerting) -> dict[str, NearbyWatch]:
    rows = alerting.session.query(NearbyWatch).filter(NearbyWatch.identity != ANY_DEVICE)
    return {row.identity: row for row in rows}


def _step(alerting: Alerting, stamp: str, longest: timedelta) -> float:
    """Seconds since the previous round; a long pause counts as one interval."""
    return max(0.0, min(alerting.since(stamp), longest).total_seconds())


def check_nearby_lingers(alerting: Alerting, facts: CycleFacts) -> None:
    """Report recently discovered devices that stay or keep coming back."""
    capture = facts.nearby
    if capture is None or not capture.protocols_started:
        return
    options = alerting.options
    alerting.prune(_KEEP_DAYS)
    present = {row["identity"] for row in capture}
    own = _own_settings(alerting)
    longest = _longest_step(alerting)
    gap = options["gap_minutes"] * 60

    for identity in alerting.subjects():
        if identity in present or (state := alerting.get(identity)) is None:
            continue
        if capture.protocols_started < state["protocols"] or state["missed"] >= gap:
            continue
        state["missed"] += _step(alerting, state["round"], longest)
        state["round"] = alerting.stamp()
        alerting.put(identity, state)

    ignored = {name.casefold() for name in options["ignore_names"]}
    for identity in present:
        device = alerting.session.get(NearbyDevice, identity)
        if device is None or identity in own or (device.name or "").casefold() in ignored:
            continue
        familiar = options["familiar_days"]
        if familiar and as_utc(alerting.now) - as_utc(device.first_seen) >= timedelta(days=familiar):
            continue
        state = alerting.get(identity) or {"visits": [], "missed": gap}
        if state["missed"] >= gap:
            state.update(stayed=0.0, told=False)
            state["visits"].append(alerting.stamp())
        else:
            state["stayed"] += _step(alerting, state["round"], longest)
        within = timedelta(hours=options["within_hours"])
        state["visits"] = [when for when in state["visits"] if alerting.since(when) <= within][-100:]
        state.update(missed=0.0, round=alerting.stamp(), protocols=capture.protocols_started)
        if not state["told"]:
            reason = _reason(options, state)
            if reason:
                name = display_name(device)
                state["told"] = True
                alerting.alert(
                    identity,
                    f"{name} {reason[0]}",
                    f"Nearby via {device.source}: {name} {reason[1]}, as of {clock_marker(alerting.now)}. "
                    f"{safe(device.manufacturer)} {safe(device.model)}".rstrip(),
                )
        alerting.put(identity, state)


def _reason(options: dict[str, Any], state: dict[str, Any]) -> tuple[str, str] | None:
    if options["linger_minutes"] and state["stayed"] >= options["linger_minutes"] * 60:
        return "is lingering nearby", f"has stayed for {format_duration(timedelta(seconds=state['stayed']))}"
    count = len(state["visits"])
    if options["visits"] and count >= options["visits"]:
        return "keeps coming back", f"has come by {count} times within {options['within_hours']} h"
    return None


def check_nearby_leaves(alerting: Alerting, facts: CycleFacts) -> None:
    """Report devices that discovery no longer finds."""
    capture = facts.nearby
    if capture is None or not capture.protocols_started:
        return
    options = alerting.options
    alerting.prune(_KEEP_DAYS)
    own = _own_settings(alerting)
    longest = _longest_step(alerting)

    def wanted(identity: str) -> bool:
        if identity in own:
            return not is_muted(own[identity])
        return bool(options["scope"] == "any")

    present = {row["identity"] for row in capture}
    for identity in present:
        if wanted(identity):
            state = {
                "seen": alerting.stamp(),
                "round": alerting.stamp(),
                "missed": 0.0,
                "protocols": capture.protocols_started,
                "gone": False,
            }
            alerting.put(identity, state)
    for identity in alerting.subjects():
        if identity in present:
            continue
        if not wanted(identity):
            alerting.drop(identity)
            continue
        found = alerting.get(identity)
        if found is None or found["gone"] or capture.protocols_started < found["protocols"]:
            continue
        found["missed"] += _step(alerting, found["round"], longest)
        found["round"] = alerting.stamp()
        if found["missed"] >= options["leave_minutes"] * 60:
            found["gone"] = True
            if device := alerting.session.get(NearbyDevice, identity):
                channels = own[identity].channels if options["device_channels"] and identity in own else None
                alerting.alert(
                    identity,
                    f"{display_name(device)} has left",
                    f"Last found nearby at {clock_marker(as_utc(device.last_seen))}; missed for "
                    f"{format_duration(timedelta(seconds=found['missed']))} of discovery time.",
                    channels=channels,
                )
        alerting.put(identity, found)
