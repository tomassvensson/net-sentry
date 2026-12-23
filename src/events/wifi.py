"""Possible evil twin: your network name from an unknown access point or with weaker encryption."""

import re
from collections import defaultdict
from datetime import timedelta

from sqlalchemy import func

from src.events.catalogue import is_hidden_ssid
from src.events.facts import CycleFacts
from src.events.store import Alerting, network_subject, safe
from src.models import Device, VisibilityWindow
from src.notifications import clock_marker

LEVEL_NAMES = ("open", "WEP", "WPA or OWE", "WPA2", "WPA3")
_NOT_LEARNED = {"suspicious", "rogue_ap", "intruder", "compromised", "quarantine", "blocked"}
_RECOGNISED = {"known", "trusted", "personal", "family", "business", "office", "network"}
_LEARN_FROM = timedelta(days=30)
_OPEN_WORDS = ("OPEN", "OFFEN", "ABIERTA", "ABIERTO")


def security_level(authentication: str | None, encryption: str | None) -> int | None:
    """0 open, 1 WEP, 2 WPA or OWE, 3 WPA2, 4 WPA3; mixed modes count as their weakest. None: not reported."""
    auth = (authentication or "").upper()
    both = f"{auth} {(encryption or '').upper()}"
    if re.search(r"\bWEP", both):
        return 1
    if "OWE" in auth or "ENHANCED OPEN" in auth:
        return 2
    levels = []
    if re.search(r"WPA3|\bSAE\b", both):
        levels.append(4)
    if re.search(r"WPA2|\bRSN\b", both):
        levels.append(3)
    if re.search(r"WPA(?![23])", both):
        levels.append(2)
    if levels:
        return min(levels)
    return 0 if auth.strip().startswith(_OPEN_WORDS) else None


def check_evil_twin(alerting: Alerting, facts: CycleFacts) -> None:
    """Compare this cycle's access points with those known for the operator's network names."""
    networks = {item["ssid"]: item["aps"] for item in alerting.options["networks"]}
    # A hidden network is recognised by its access points' MACs, as scans do not show its name.
    owner = {mac: ssid for ssid, macs in networks.items() for mac in macs}
    seen: dict[str, dict[str, set[int | None]]] = defaultdict(lambda: defaultdict(set))
    for network in facts.wifi:
        name = owner.get(network.bssid) if is_hidden_ssid(network.ssid) else network.ssid
        if name is not None and name in networks:
            seen[name][network.bssid].add(security_level(network.authentication, network.encryption))
    for captured in facts.monitor:
        if not captured.is_access_point:
            continue
        name = owner.get(captured.mac_address) if is_hidden_ssid(captured.ssid) else captured.ssid
        if name is not None and name in networks:
            seen[name][captured.mac_address].add(None)  # frames say who, not how well protected
    for ssid, chosen in sorted(networks.items()):
        _check_name(alerting, ssid, set(chosen), seen.get(ssid, {}))


def _learn(alerting: Alerting, ssid: str, chosen: set[str], seen: dict[str, set[int | None]]) -> dict[str, int | None]:
    cutoff = alerting.now - _LEARN_FROM
    rows = (
        alerting.session.query(Device, func.max(VisibilityWindow.last_seen))
        .join(VisibilityWindow, VisibilityWindow.mac_address == Device.mac_address)
        .filter(Device.ssid == ssid, Device.device_type == "wifi_ap", ~Device.has_any_tag(_NOT_LEARNED))
        .group_by(Device.id)
        .having(func.max(VisibilityWindow.last_seen) >= cutoff)
        .all()
    )
    learned = {device.mac_address: security_level(device.authentication, device.encryption) for device, _ in rows}
    if chosen:
        stored = alerting.session.query(Device).filter(Device.mac_address.in_(chosen)).all()
        learned = {device.mac_address: security_level(device.authentication, device.encryption) for device in stored}
    for mac, levels in seen.items():
        if chosen and mac not in chosen:
            continue
        device = alerting.device(mac)
        if device is None or _NOT_LEARNED.isdisjoint(device.tags):
            # This scan beats the stored row, which keeps only the last of several sightings.
            found = [level for level in levels if level is not None]
            learned[mac] = max(found) if found else learned.get(mac)
    return learned


def _check_name(alerting: Alerting, ssid: str, chosen: set[str], seen: dict[str, set[int | None]]) -> None:
    options = alerting.options
    subject = network_subject(ssid)
    state = alerting.get(subject)
    if state is None:
        learned = _learn(alerting, ssid, chosen, seen)
        if not learned and not chosen:
            return  # nothing to compare with yet
        state = {"ssid": ssid, "aps": learned, "weak": {}}
        alerting.put(subject, state)
    usual: dict[str, int | None] = state["aps"]
    shown = safe(ssid, 40)
    for mac, levels in seen.items():
        device = alerting.device(mac)
        tags = device.tags if device else ["not_set"]
        trusted = _NOT_LEARNED.isdisjoint(tags) and (mac in (chosen or set(usual)) or not _RECOGNISED.isdisjoint(tags))
        if chosen and options["strict_bssid"] and mac not in chosen:
            trusted = False
        found = [level for level in levels if level is not None]
        level = min(found) if found else None
        if not trusted:
            references = [value for key, value in usual.items() if key != mac and value is not None]
            usual_level = min(references) if references else None
            weaker = level is not None and usual_level is not None and level < usual_level
            if not (options["unknown_ap"] or (options["weaker_security"] and weaker)):
                continue
            detail = ""
            if level is not None:
                detail = f" It uses {LEVEL_NAMES[level]}"
                if usual_level is not None and level < usual_level:
                    detail += f", weaker than your usual {LEVEL_NAMES[usual_level]}"
                detail += "."
            alerting.alert(
                f"ap|{ssid}|{mac}|{level}",
                f"Possible evil twin of {shown}",
                f"Unknown access point {alerting.who(mac)} announces {shown}, seen {clock_marker(alerting.now)}."
                f"{detail} Mark it as Known or Network gear if it is yours.",
                mac=mac,
            )
            continue
        if level is None:
            continue
        before = usual.get(mac)
        if before is None:
            before = max(found)
            usual[mac] = before
        # Keep the strongest advertisement even if the first scan includes a clone.
        before = max(before, *found)
        usual[mac] = before
        if level < before:
            if options["weaker_security"] and state["weak"].get(mac) != level:
                state["weak"][mac] = level
                alerting.alert(
                    f"weak|{ssid}|{mac}|{level}",
                    f"{shown} appeared with weaker encryption",
                    f"{alerting.who(mac)} announces {shown} with {LEVEL_NAMES[level]} instead of "
                    f"{LEVEL_NAMES[before]}, seen {clock_marker(alerting.now)}. Possible evil twin with a copied MAC.",
                    mac=mac,
                )
        else:
            state["weak"].pop(mac, None)
            usual[mac] = level
    alerting.put(subject, state)
