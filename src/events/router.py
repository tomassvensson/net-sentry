"""Alerts about what the router exposes and how it and its network behave."""

from datetime import datetime, timedelta

from src import firmware
from src.events.facts import CycleFacts
from src.events.store import Alerting, safe
from src.notifications import clock_marker, format_duration
from src.routers.status import PortMapping

_LISTED = 8
_UPTIME_SLACK = 5


def check_exposure(alerting: Alerting, facts: CycleFacts) -> None:
    """New port forwardings, and remote access switched on."""
    for router in facts.routers:
        if router.error:
            continue
        if alerting.options["forwardings"] and router.mappings is not None:
            subject = f"mappings|{router.router}"
            state = alerting.get(subject)
            now_open = {_key(mapping): mapping for mapping in router.mappings}
            alerting.put(subject, {"open": sorted(now_open)})
            added = sorted(set(now_open) - set(state["open"])) if state else []
            if added:
                listed = [_describe(alerting, facts, now_open[key]) for key in added[:_LISTED]]
                if len(added) > _LISTED:
                    listed.append(f"and {len(added) - _LISTED} more")
                noun = "port is" if len(added) == 1 else "ports are"
                alerting.alert(
                    f"{subject}|{added}",
                    f"{len(added)} more {noun} open to the internet",
                    f"{safe(router.router)} forwards {'; '.join(listed)}, noticed {clock_marker(alerting.now)}. "
                    "It was set up by hand or opened by a device itself via UPnP or PCP.",
                )
        if alerting.options["remote_access"] and router.remote_access is not None:
            subject = f"remote|{router.router}"
            before = alerting.get(subject)
            alerting.put(subject, {"on": router.remote_access})
            if before is not None and router.remote_access and not before["on"]:
                alerting.alert(
                    subject,
                    "Router remote access was switched on",
                    f"{safe(router.router)} can now be managed from the internet, "
                    f"noticed {clock_marker(alerting.now)}.",
                )


def _key(mapping: PortMapping) -> str:
    parts = (mapping.protocol, mapping.external_port, mapping.client, mapping.internal_port, mapping.remote_host)
    return "|".join(str(part) for part in parts)


def _describe(alerting: Alerting, facts: CycleFacts, mapping: PortMapping) -> str:
    owner = next((dev.mac_address for dev in facts.arp if dev.ip_address == mapping.client), None)
    target = f"{safe(mapping.client)}:{mapping.internal_port}"
    if owner:
        target += f" ({alerting.who(owner)})"
    label = f" '{safe(mapping.description, 40)}'" if mapping.description else ""
    return f"{safe(mapping.protocol, 5)} {mapping.external_port} to {target}{label}"


def check_dns(alerting: Alerting, facts: CycleFacts) -> None:
    """DNS servers changed on the router or on this computer."""
    options = alerting.options
    sources: list[tuple[str, str, list[str] | None]] = []
    for router in facts.routers:
        if router.error:
            continue
        name = safe(router.router)
        if options["internet_dns"]:
            sources.append((f"wan|{router.router}", f"{name}'s internet DNS", router.wan_dns))
        if options["lan_dns"]:
            sources.append((f"lan|{router.router}", f"the DNS that {name} gives to devices", router.lan_dns))
    if options["host_dns"]:
        sources.append(("host", "this computer's DNS", facts.dns_servers))
    expected = set(options["expected"])
    for subject, what, servers in sources:
        if not servers:
            continue
        state = alerting.get(subject)
        current = sorted(servers)
        alerting.put(subject, {"servers": current, "what": what})
        if state is None or state["servers"] == current or (expected and set(current) <= expected):
            continue
        alerting.alert(
            f"{subject}|{current}",
            "DNS servers changed",
            f"Noticed {clock_marker(alerting.now)}: {what} was {safe(', '.join(state['servers']), 120)} and is now "
            f"{safe(', '.join(current), 120)}. Unless you or your provider changed it, this can be a hijack.",
        )


def check_dhcp_servers(alerting: Alerting, facts: CycleFacts) -> None:
    """A DHCP server that is not the known one."""
    servers = facts.dhcp_servers
    if not servers:
        return
    expected = set(alerting.options["expected"])
    state = alerting.get("servers")
    if state is None:
        # Learn one: the gateway if it is among them, else the one seen first, so a second one is reported.
        preferred = [ip for ip in servers if ip in facts.gateways] or sorted(servers, key=lambda ip: servers[ip])
        state = {"known": [] if expected else preferred[:1]}
        alerting.put("servers", state)
    for ip, seen in servers.items():
        if ip in (expected or set(state["known"])):
            continue
        subject = f"reported|{ip}"
        if alerting.get(subject) == {"seen": seen.isoformat()}:
            continue  # the same packet as last cycle
        alerting.put(subject, {"seen": seen.isoformat()})
        owner = next((dev.mac_address for dev in facts.arp if dev.ip_address == ip), None)
        who = f" ({alerting.who(owner)})" if owner else ""
        alerting.alert(
            f"dhcp|{ip}",
            f"Second DHCP server: {safe(ip)}",
            f"A device chose the DHCP server {safe(ip)}{who} at {clock_marker(seen)}. A rogue server can redirect "
            "all of that device's traffic. If it is yours, add it to the expected servers.",
            mac=owner,
        )


def check_router_changes(alerting: Alerting, facts: CycleFacts) -> None:
    """Reboots and firmware changes."""
    options = alerting.options
    for router in facts.routers:
        subject = f"system|{router.router}"
        state = alerting.get(subject) or {"uptime": None, "firmware": None}
        if router.error:
            if state.pop("pending_firmware", None):
                alerting.put(subject, state)
            continue
        name = safe(router.router)
        before, uptime = state["uptime"], router.uptime
        rebooted = before is not None and uptime is not None and uptime + _UPTIME_SLACK < before
        previous = state["firmware"]
        updated = firmware.observe(state, router.firmware)
        details = []
        if rebooted and uptime is not None and options["reboot"]:
            details.append(f"restarted at {clock_marker(alerting.now - timedelta(seconds=uptime))}")
        if updated and options["firmware"]:
            details.append(f"firmware changed from {safe(previous)} to {safe(router.firmware)}")
        if details:
            what = "firmware changed" if updated and options["firmware"] else "restarted"
            alerting.alert(
                f"{subject}|{router.firmware}|{uptime}",
                f"{name} {what}",
                f"{name}: {' and '.join(details)}, noticed {clock_marker(alerting.now)}.",
            )
        state["uptime"] = uptime if uptime is not None else before
        alerting.put(subject, state)


def check_router_resources(alerting: Alerting, facts: CycleFacts) -> None:
    """Alert when fresh samples stay above either resource threshold."""
    for router in facts.routers:
        for key, label, value in (("cpu", "CPU", router.cpu_percent), ("memory", "memory", router.memory_percent)):
            subject = f"resources|{router.router}|{key}"
            threshold = alerting.options[key]
            state = alerting.get(subject)
            if router.error or value is None or not threshold or value < threshold:
                if state:
                    alerting.put(subject, {})
                continue
            now = alerting.stamp()
            if not state or alerting.since(state["last"]) > timedelta(minutes=11):
                state = {"since": now, "told": False}
            state["last"] = now
            if not state["told"] and alerting.since(state["since"]) >= timedelta(minutes=alerting.options["minutes"]):
                name = safe(router.router)
                started = alerting.now - alerting.since(state["since"])
                state["told"] = True
                alerting.alert(
                    f"{subject}|{state['since']}",
                    f"{name} {label} usage is high",
                    f"{name} reports {value:g}% {label} usage, above the {threshold}% threshold since "
                    f"{clock_marker(started)}.",
                )
            alerting.put(subject, state)


def check_mesh(alerting: Alerting, facts: CycleFacts) -> None:
    """A repeater went offline."""
    options = alerting.options
    for router in facts.routers:
        if router.error or router.mesh is None:
            continue
        prefix = f"mesh|{router.router}|"
        online = {node.mac: node.name for node in router.mesh if node.connected}
        for mac, name in online.items():
            before = alerting.get(prefix + mac)
            if before and before["told"] and options["recovered"]:
                lasted = format_duration(alerting.since(before["missing"]))
                alerting.alert(
                    f"back|{prefix}{mac}",
                    f"Repeater {safe(name)} is back",
                    f"{safe(name)} ({mac}) rejoined the mesh at {clock_marker(alerting.now)} after {lasted}.",
                    mac=mac if alerting.device(mac) else None,
                    priority=2,
                )
            alerting.put(prefix + mac, {"name": name, "missing": None, "told": False})
        for subject in alerting.subjects(prefix):
            mac = subject.removeprefix(prefix)
            if mac in online or (state := alerting.get(subject)) is None:
                continue
            state["missing"] = state["missing"] or alerting.stamp()
            if not state["told"] and alerting.since(state["missing"]) >= timedelta(minutes=options["offline_minutes"]):
                state["told"] = True
                alerting.alert(
                    f"offline|{subject}",
                    f"Repeater {safe(state['name'])} is offline",
                    f"{safe(state['name'])} ({mac}) has had no mesh connection since "
                    f"{clock_marker(datetime.fromisoformat(state['missing']))}.",
                    mac=mac if alerting.device(mac) else None,
                )
            alerting.put(subject, state)


def check_guests(alerting: Alerting, facts: CycleFacts) -> None:
    """A device joined the guest network."""
    away = timedelta(minutes=alerting.options["away_minutes"])
    statuses = set(alerting.options["ignore_statuses"])
    for router in facts.routers:
        if router.error or router.guests is None:
            continue
        prefix = f"guest|{router.router}|"
        learned = alerting.get(f"learned|{router.router}") is not None
        if not learned:
            alerting.put(f"learned|{router.router}", {"at": alerting.stamp()})
        for guest in router.guests:
            state = alerting.get(prefix + guest.mac)
            alerting.put(prefix + guest.mac, {"seen": alerting.stamp()})
            if not learned or (state is not None and alerting.since(state["seen"]) < away):
                continue
            device = alerting.device(guest.mac)
            if device is not None and statuses.intersection(device.tags):
                continue
            name = alerting.title_name(guest.mac)
            if name == guest.mac and guest.name:
                name = safe(guest.name)
            where = f" at {safe(guest.ip)}" if guest.ip else ""
            alerting.alert(
                f"guest|{guest.mac}",
                f"{name} joined the guest network",
                f"{alerting.who(guest.mac, guest.name)}{where}, noticed {clock_marker(alerting.now)}.",
                mac=guest.mac if device else None,
            )
