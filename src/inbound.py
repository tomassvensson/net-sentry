"""Opt-in observation of IPv4 traffic addressed to this collector only."""

import ipaddress
import threading
import time
from collections import deque
from datetime import UTC, datetime
from typing import Any

_lock = threading.Lock()
_events: deque[str] = deque(maxlen=100)
_recent: deque[tuple[float, str, int]] = deque(maxlen=2048)
_stop = threading.Event()
_status = {"text": "Stopped"}
_worker: threading.Thread | None = None


def _record(source: str, port: int, now: float) -> None:
    with _lock:
        while _recent and _recent[0][0] < now - 60:
            _recent.popleft()
        _recent.append((now, source, port))
        ports = [p for _, ip, p in _recent if ip == source]
        kind = f"TCP connection attempt to {port}" if port else "ICMP echo request"
        distinct = len(set(ports) - {0})
        if port and distinct >= 10:
            kind += f" · possible port scan ({distinct} ports in 60s)"
        elif ports.count(port) >= 20:
            kind += " · repeated attempts (20+ in 60s)"
        _events.appendleft(f"{datetime.now(UTC):%H:%M:%S} UTC · {source} · {kind}")


def _observe(packet: Any) -> None:
    ip = packet["IP"]
    _record(str(ip.src), int(ip.payload.dport) if ip.proto == 6 else 0, time.monotonic())


def _watch() -> None:
    try:
        from scapy.all import conf, sniff

        iface, address, _ = conf.route.route("0.0.0.0")  # nosec B104 - routing table lookup, no bind
        if not address or address.startswith("127.") or ipaddress.IPv4Address(address).is_unspecified:
            _status["text"] = "No default IPv4 interface"
            return
        _status["text"] = f"Watching {address} for 10 minutes"
        deadline = time.monotonic() + 600
        rule = f"ip dst host {address} and ((icmp and icmp[0] = 8) or (tcp and tcp[13] & 18 = 2))"
        while not _stop.is_set() and time.monotonic() < deadline:
            sniff(iface=iface, filter=rule, prn=_observe, store=False, timeout=3)
        _status["text"] = "Stopped"
    except Exception as exc:
        _status["text"] = f"Capture unavailable ({type(exc).__name__}). Check Scapy, Npcap and capture permissions."


def control(action: str) -> dict[str, Any]:
    global _worker  # noqa: PLW0603
    with _lock:
        if action == "watch" and not (_worker and _worker.is_alive()):
            _status["text"] = "Starting capture"
            _stop.clear()
            _recent.clear()
            _events.clear()
            _worker = threading.Thread(target=_watch, daemon=True)
            _worker.start()
        elif action == "stopwatch":
            _stop.set()
        return {"text": _status["text"], "events": list(_events), "running": bool(_worker and _worker.is_alive())}
