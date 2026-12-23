"""Opt-in observation of IPv4 traffic addressed to this collector only."""

import ipaddress
import threading
import time
from collections import Counter, deque
from datetime import UTC, datetime
from typing import Any

_lock = threading.Lock()
_events: deque[dict[str, str]] = deque(maxlen=100)
_recent: deque[tuple[float, str, int]] = deque(maxlen=2048)
_stop = threading.Event()
_status = {"text": "Stopped"}
_worker: threading.Thread | None = None
_defaults = (10, 20, 20)
_limits: tuple[int, int, int] | None = None
_counts: dict[str, Counter[int]] = {}
_pending: dict[str, tuple[str, str, str]] = {}


def _queue(key: str, title: str, detail: str) -> None:
    if _limits and (key in _pending or len(_pending) < 128):
        _pending[key] = (key, title, detail)


def _expire(now: float) -> None:
    while _recent and (_recent[0][0] <= now - 60 or len(_recent) == _recent.maxlen):
        _, source, port = _recent.popleft()
        counts = _counts[source]
        counts[port] -= 1
        if not counts[port]:
            del counts[port]
        if not counts:
            del _counts[source]


def _record(source: str, port: int, now: float, destination: str = "") -> None:
    with _lock:
        _expire(now)
        _recent.append((now, source, port))
        ports = _counts.setdefault(source, Counter())
        ports[port] += 1
        sweep, attempts, pings = _limits or _defaults
        kind = f"TCP connection attempt to {port}" if port else "ICMP echo request"
        distinct = len(ports) - int(0 in ports)
        if port and distinct >= sweep:
            kind += f" · possible port scan ({distinct} ports in 60s)"
            _queue(
                f"scan|{source}",
                f"Possible port scan from {source}",
                f"{source} contacted {distinct} different TCP ports on this computer in 60 seconds.",
            )
        if ports[port] >= (attempts if port else pings):
            kind += f" · repeated attempts ({ports[port]} in 60s)"
            label = "Repeated TCP attempts" if port else "Ping burst"
            target = f"TCP port {port}" if port else "ICMP echo"
            _queue(
                f"{label}|{source}",
                f"{label} from {source}",
                f"{ports[port]} {target} requests to this computer from {source} in 60 seconds.",
            )
        from src.port_scanner import WELL_KNOWN_PORTS

        service = {7680: "Windows Delivery Optimization", 5432: "PostgreSQL"}.get(port, WELL_KNOWN_PORTS.get(port, ""))
        _events.appendleft(
            {
                "time": f"{datetime.now(UTC):%H:%M:%S} UTC",
                "source": source,
                "destination": destination,
                "kind": kind,
                "service": service,
            }
        )


def _observe(packet: Any) -> None:
    ip = packet["IP"]
    _record(str(ip.src), int(ip.payload.dport) if ip.proto == 6 else 0, time.monotonic(), str(getattr(ip, "dst", "")))


def _continuous(iface: str, address: str, rule: str) -> None:
    from scapy.all import AsyncSniffer, conf

    ready = threading.Event()
    capture = AsyncSniffer(iface=iface, filter=rule, prn=_observe, store=False, started_callback=ready.set)
    capture.start()
    try:
        if not ready.wait(10):
            raise RuntimeError("Capture did not start")
        _status["text"] = f"Continuously watching {address}"
        next_check = time.monotonic() + 60
        while not _stop.wait(1):
            if not capture.running:
                raise RuntimeError("Capture stopped")
            if time.monotonic() >= next_check:
                conf.route.resync()
                if conf.route.route("0.0.0.0")[:2] != (iface, address):  # nosec B104 - route lookup only
                    _status["text"] = "Default interface changed, reconnecting"
                    return
                next_check = time.monotonic() + 60
    finally:
        if capture.running:
            capture.stop()


def _listen() -> None:
    from scapy.all import conf, sniff

    conf.route.resync()
    iface, address, _ = conf.route.route("0.0.0.0")  # nosec B104 - routing table lookup, no bind
    if not address or address.startswith("127.") or ipaddress.IPv4Address(address).is_unspecified:
        _status["text"] = "No default IPv4 interface"
        return
    rule = f"ip dst host {address} and ((icmp and icmp[0] = 8) or (tcp and tcp[13] & 18 = 2))"
    if _limits:
        _continuous(iface, address, rule)
        return
    _status["text"] = f"Watching {address} for 10 minutes"
    deadline = time.monotonic() + 600
    while not _stop.is_set() and not _limits and time.monotonic() < deadline:
        sniff(iface=iface, filter=rule, prn=_observe, store=False, timeout=3)
    _status["text"] = "Stopped"


def _watch() -> None:
    while True:
        try:
            _listen()
        except Exception as exc:
            _status["text"] = f"Capture unavailable ({type(exc).__name__}). Check Scapy, Npcap and capture permissions."
        if _stop.is_set():
            _status["text"] = "Stopped"
            return
        if not _limits:
            return
        if _status["text"] == "Stopped" or _status["text"].startswith("Default interface changed"):
            continue
        with _lock:
            _queue("capture", "Inbound monitor unavailable", _status["text"] + " Retrying in 30 seconds.")
        if _stop.wait(30):
            _status["text"] = "Stopped"
            return


def _start() -> None:
    global _worker  # noqa: PLW0603
    if _worker and _worker.is_alive():
        return
    _status["text"] = "Starting capture"
    _stop.clear()
    _recent.clear()
    _counts.clear()
    _events.clear()
    _worker = threading.Thread(target=_watch, daemon=True, name="inbound-watch")
    _worker.start()


def background(options: dict[str, Any] | None) -> list[tuple[str, str, str]]:
    """Synchronize with the saved alert switch and drain coalesced incidents."""
    global _limits  # noqa: PLW0603
    with _lock:
        if options is None:
            if _limits:
                _stop.set()
            _limits = None
            _pending.clear()
            return []
        _limits = (options["ports"], options["attempts"], options["pings"])
        _start()
        incidents = list(_pending.values())
        _pending.clear()
        return incidents


def shutdown() -> None:
    background(None)
    _stop.set()


def control(action: str) -> dict[str, Any]:
    with _lock:
        if not _limits:
            if action == "watch":
                _start()
            elif action == "stopwatch":
                _stop.set()
        return {
            "text": _status["text"],
            "events": [f"{e['time']} · {e['source']} · {e['kind']}" for e in _events],
            "rows": [dict(row) for row in _events],
            "running": bool(_worker and _worker.is_alive()),
            "continuous": bool(_limits),
        }
