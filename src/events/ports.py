"""New open port."""

from datetime import timedelta

from src.events.facts import CycleFacts, PortScanObservation
from src.events.store import Alerting, safe
from src.notifications import clock_marker
from src.port_scanner import decode_open_ports


def check_new_ports(alerting: Alerting, facts: CycleFacts) -> None:
    """Report newly open ports of this cycle's scans."""
    for scan in facts.port_scans:
        _check_scan(alerting, scan)


def _check_scan(alerting: Alerting, scan: PortScanObservation) -> None:
    if not scan.reliable:
        return
    options = alerting.options
    risky = set(options["risky_ports"])
    state = alerting.get(scan.mac)
    first_scan = state is None and scan.before is None
    # port -> when it was found closed, or None while open
    known: dict[str, str | None]
    known = state["ports"] if state else {str(port.port): None for port in decode_open_ports(scan.before)}

    found: list[int] = []
    for port in sorted(scan.open_ports):
        key = str(port)
        if first_scan:
            if options["first_scan_risky"] and port in risky:
                found.append(port)
        elif (
            key not in known
            or (closed := known[key])
            and alerting.since(closed) >= timedelta(days=options["reopened_days"])
        ):
            found.append(port)
        known[key] = None
    for key, closed in known.items():
        if closed is None and int(key) in scan.probed and int(key) not in scan.open_ports:
            known[key] = alerting.stamp()
    alerting.put(scan.mac, {"ports": known})

    if options["only_risky"]:
        found = [port for port in found if port in risky]
    if not found:
        return
    dangerous = [port for port in found if port in risky]
    listed = [_label(port, scan.open_ports[port]) for port in (dangerous + [p for p in found if p not in risky])[:10]]
    more = f" and {len(found) - 10} more" if len(found) > 10 else ""
    noun = "port" if len(found) == 1 else "ports"
    word = "Risky open" if dangerous else "New open"
    message = (
        f"{alerting.who(scan.mac)} at {safe(scan.ip)} has {'newly found ' if not first_scan else ''}open TCP {noun} "
        f"{', '.join(listed)}{more}, seen {clock_marker(alerting.now)}."
    )
    alerting.alert(
        f"{scan.mac}|{found}",
        f"{word} {noun} on {alerting.title_name(scan.mac)}",
        message,
        mac=scan.mac,
        priority=max(4, options["priority"]) if dangerous else None,
    )


def _label(port: int, service: str) -> str:
    return str(port) if service in ("", str(port)) else f"{port}/{safe(service, 30)}"
