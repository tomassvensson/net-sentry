"""Passive, bounded security observations. Never persist raw router/NAS messages or frame payloads."""

import csv
import hashlib
import ipaddress
import re
import socket
import threading
import time
from collections import Counter, deque
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

PORT = 5514
_lock = threading.Lock()
_records: deque[tuple[float, str, str, str, str]] = deque(maxlen=4096)
_frames: deque[tuple[float, str, str]] = deque(maxlen=4096)
_volumes: Counter[str] = Counter()
_preview: deque[dict[str, str]] = deque(maxlen=200)
_status: dict[str, str] = {}
_asus: dict[str, str] = {}
_listener: socket.socket | None = None
_settings: tuple[str, str, str] | None = None
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_MAC = re.compile(r"(?:[a-f0-9]{2}:){5}[a-f0-9]{2}", re.IGNORECASE)
_PRIVATE = tuple(ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def settings(options: dict[str, Any]) -> tuple[str, str, str] | None:
    values = []
    for key in ("listen_ip", "asus_ip", "nas_ip"):
        entries = options[key]
        if len(entries) > 1:
            raise ValueError("Use one IPv4 address per syslog field")
        value = entries[0] if entries else ""
        if value and not any(ipaddress.IPv4Address(value) in net for net in _PRIVATE):
            raise ValueError("Use a private LAN address")
        values.append(value)
    local, asus, nas = values
    if not any(values):
        return None
    if not local or not (asus or nas) or len(set(filter(None, values))) != sum(bool(v) for v in values):
        raise ValueError("Set a local address and at least one distinct sender, or clear all three")
    return local, asus, nas


def status() -> dict[str, str]:
    with _lock:
        return {**_status, **_asus}


def router_status(router: str, switches: dict[str, str], counters: int) -> None:
    with _lock:
        _asus[router] = ", ".join(f"{key} {value}" for key, value in switches.items()) + (
            f" · {counters} client byte counters · {datetime.now(UTC):%Y-%m-%d %H:%M UTC}"
        )


def observe(frame: Any, size: int) -> None:
    """Management bursts per BSSID, plus observed frame bytes per client on infrastructure links."""
    flags = int(frame.FCfield)
    if flags & 8:
        return
    if frame.type == 0:
        kind = {10: "Disassociation", 11: "Authentication", 12: "Deauthentication"}.get(getattr(frame, "subtype", -1))
        bssid = str(getattr(frame, "addr3", None)).upper()
        if kind and _MAC.fullmatch(bssid):
            with _lock:
                _frames.append((time.monotonic(), kind, bssid))
    elif frame.type == 2 and flags & 3 in (1, 2):
        client = str(frame.addr2 if flags & 1 else frame.addr1).upper()
        if _MAC.fullmatch(client) and not int(client[:2], 16) & 1:
            with _lock:
                if client in _volumes or len(_volumes) < 2048:
                    _volumes[client] += size


def classify(line: str) -> str:
    text = line.lower()
    if re.search(r"\b(?:openvpn|wireguard|vpn) (?:user|account|peer) (?:created|added)\b", text) and not re.search(
        r"\b(?:fail\w*|not|error)\b", text
    ):
        return "VPN account or peer added"
    if re.search(r"\b(aiprotection|two-way ips|wrs_vp|wrs_cc|wrs_mals|bwdpi|ips)\b", text) and re.search(
        r"block|detect|attack|intrusion|infected|malicious|exploit|threat", text
    ):
        return "AiProtection"
    if re.search(
        r"(?:fail|failed|failure) (to |user )?(log ?in|login|sign in|password)|login (attempt )?fail|"
        r"authentication fail|login incorrect|invalid password|incorrect password|failed to log in",
        text,
    ):
        return "Failed login"
    if re.search(r"\b(auto.block|account locked|unauthorized access|malware|ransomware|virus detected)\b", text):
        return "Security warning"
    if re.search(r"\b(drop(ped)?|deny|denied|reject(ed)?|blocked)\b", text) and "src=" in text:
        return "Firewall block"
    return ""


def addresses(text: str) -> list[str]:
    result = []
    start = re.search(r"\b(?:src=|from\s+\[?|rhost=)(?=\d+\.)", text, re.IGNORECASE)
    if start:
        text = text[start.end() :]
    for match in _IPV4.finditer(text):
        try:
            ip = str(ipaddress.IPv4Address(match.group()))
        except ValueError:
            continue
        if ip not in result:
            result.append(ip)
        if len(result) == 2:
            break
    return result


def resize_preview(limit: int) -> None:
    global _preview  # noqa: PLW0603 - change capacity while preserving the newest records
    if not 1 <= limit <= 100000:
        raise ValueError("Invalid syslog capacity")
    with _lock:
        if limit != _preview.maxlen:
            from itertools import islice

            _preview = deque(islice(_preview, limit), maxlen=limit)


def restore(rows: list[dict[str, str]], limit: int) -> None:
    resize_preview(limit)
    with _lock:
        _preview.clear()
        _preview.extend(rows[:limit])


def updates(after: str) -> tuple[list[dict[str, str]], int, bool]:
    """Resume at an exact cursor or replace the browser cache after rotation or restart."""
    with _lock:
        rows: list[dict[str, str]] = []
        for row in _preview:
            if after and row["id"] == after:
                return rows, _preview.maxlen or 200, True
            rows.append(row)
        return rows, _preview.maxlen or 200, False


def first_page() -> list[dict[str, str]]:
    from itertools import islice

    with _lock:
        return list(islice(_preview, 100))


def preview() -> list[dict[str, str]]:
    with _lock:
        return list(_preview)


def _endpoint(line: str, key: str, port: str) -> str:
    match = re.search(rf"\b{key}=([a-f0-9:.]{{2,45}})(?=\s|$)", line, re.IGNORECASE)
    if not match:
        return ""
    try:
        addr = ipaddress.ip_address(match[1])
    except ValueError:
        return ""
    number = re.search(rf"\b{port}=(\d{{1,5}})\b", line, re.IGNORECASE)
    if not number or int(number[1]) > 65535:
        return str(addr)
    return f"[{addr}]:{number[1]}" if addr.version == 6 else f"{addr}:{number[1]}"


_WIFI_EVENTS = (
    (r"\b(?:deauth(?:_ind)?|deauthenticated)\b", "Deauthentication"),
    (r"\b(?:disassoc(?:_ind)?|disassociated)\b", "Disassociation"),
    (r"\b(?:reassoc|reassociated)\b", "Reassociation"),
    (r"\b(?:assoc|associated)\b", "Association"),
    (r"\b(?:auth|authenticated)\b", "Authentication"),
    (r"handshake completed|completed.*handshake", "Handshake completed"),
)


def _informational(line: str) -> dict[str, str]:
    """Allowlisted diagnostics for display only. Do not send routine events as alerts."""
    if "wl_cfg80211_send_action_frame" in line and "Failed to send Action Frame" in line:
        retry = re.search(r"\bretry (\d{1,3})\b", line)
        return {"kind": "Wi-Fi action frame failed", "detail": f"Retry {retry[1]}" if retry else ""}
    if re.search(r"\b(?:wlceventd|hostapd)\b", line, re.IGNORECASE):
        events = (name for pattern, name in _WIFI_EVENTS if re.search(pattern, line, re.IGNORECASE))
        event = next(events, "Station event")
        parts = []
        if interface := re.search(r"\b(?:eth|wl|wlan)\d{1,2}(?:\.\d{1,2})?\b", line):
            parts.append(interface[0])
        if mac := _MAC.search(line):
            parts.append(mac[0].upper())
        if (signal := re.search(r"\brssi[:= ]+(-\d{1,3})\b", line, re.IGNORECASE)) and -127 <= int(signal[1]) < 0:
            parts.append(signal[1] + " dBm")
        parts.extend(
            field + " " + code[1]
            for field in ("reason", "status")
            if (code := re.search(rf"\b{field}[:= ]+(\d{{1,5}})\b", line, re.IGNORECASE))
        )
        return {"kind": "Wi-Fi " + event.lower(), "detail": " · ".join(parts)}
    if dhcp := re.search(r"\bDHCP(ACK|NAK|OFFER|REQUEST|DISCOVER|RELEASE)\b", line, re.IGNORECASE):
        return {"kind": "DHCP " + dhcp[1].lower()}
    return {"kind": "Other"}


def ingest(sender: str, line: str) -> None:
    with _lock:
        if not _settings or not sender or sender not in _settings[1:]:
            return
        origin = "ASUS" if sender == _settings[1] else "Synology"
        _status[origin + " syslog"] = f"Last received {datetime.now(UTC):%Y-%m-%d %H:%M:%S UTC}"
    kind = classify(line)
    proto = re.search(r"\bPROTO=(TCP|UDP|ICMP|ICMPV6|ESP|GRE)\b", line, re.IGNORECASE)
    entry = {
        "at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S"),
        "sender": origin,
        "kind": kind or "Other",
        "source": _endpoint(line, "SRC", "SPT"),
        "destination": _endpoint(line, "DST", "DPT"),
        "protocol": proto[1].upper() if proto else "",
    }
    if not kind:
        entry.update(_informational(line))
    ips = addresses(line) if kind else []
    if (
        kind == "Failed login"
        and ips
        and not entry["source"]
        and re.search(r"\b(?:from\s+\[?|rhost=)\d+\.", line, re.IGNORECASE)
    ):
        entry["source"] = ips[0]
    with _lock:
        if not _settings or sender not in _settings[1:]:
            return
        entry["id"] = uuid4().hex
        if (
            kind == "Firewall block"
            and entry["protocol"] == "TCP"
            and not re.search(r"\b(?:ACK|RST|FIN|PSH)\b", line, re.IGNORECASE)
        ):
            entry["candidate"] = "yes"
        _preview.appendleft(entry)
    if not kind:
        return
    actor = ips[0] if ips else "unknown"
    dest = ips[1] if len(ips) > 1 else sender
    with _lock:
        _records.append((time.monotonic(), origin, kind, actor, dest))


def _receive(listener: socket.socket) -> None:
    try:
        while listener is _listener:
            try:
                payload, peer = listener.recvfrom(4096)
            except TimeoutError:
                continue
            if listener is _listener:
                ingest(peer[0], payload.decode("utf-8", "replace"))
    except OSError:
        if listener is _listener:
            _status["Receiver"] = "Receive error, retrying"
    finally:
        listener.close()


def configure(addresses_: tuple[str, str, str] | None) -> None:
    global _listener, _settings  # noqa: PLW0603
    if addresses_:
        # Validate before replacing a working listener. Never pass an empty host
        # (INADDR_ANY) or a hostname to the OS, even when called outside the UI.
        try:
            receiver = ipaddress.IPv4Address(addresses_[0])
        except ipaddress.AddressValueError as exc:
            raise ValueError("Syslog requires a private LAN address") from exc
        if not any(receiver in subnet for subnet in _PRIVATE):
            raise ValueError("Syslog requires a private LAN address")
    if _settings == addresses_ and (_listener is None or _listener.fileno() >= 0):
        return
    if _listener:
        _listener.close()
    _listener = None
    _settings = None
    with _lock:
        _status.clear()
        _records.clear()
    if not addresses_:
        return
    local, asus, nas = addresses_
    listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        listener.bind((str(receiver), PORT))
        listener.settimeout(1)
    except OSError:
        listener.close()
        _status["Receiver"] = f"Cannot bind {local}:{PORT}. Check address and port availability."
        return
    _settings = addresses_
    _listener = listener
    _status["Receiver"] = f"{local} · UDP {PORT}"
    for source, ip in (("ASUS", asus), ("Synology", nas)):
        if ip:
            _status[source + " syslog"] = "Waiting for " + ip
    threading.Thread(target=_receive, args=(listener,), daemon=True, name="security-syslog").start()


_last_tick = 0.0


def snapshot() -> tuple[list[tuple[float, str, str, str, str]], list[tuple[float, str, str]], dict[str, int]]:
    global _last_tick  # noqa: PLW0603 - one cursor shared by both locked queues
    with _lock:
        now = time.monotonic()
        while _records and _records[0][0] < now - 60:
            _records.popleft()
        while _frames and _frames[0][0] < now - 60:
            _frames.popleft()
        new_records = {r[1:4] for r in _records if r[0] > _last_tick}
        new_frames = {f[1:] for f in _frames if f[0] > _last_tick}
        records = [r for r in _records if r[1:4] in new_records]
        frames = [f for f in _frames if f[1:] in new_frames]
        volumes = dict(_volumes)
        _last_tick = now
        _volumes.clear()
    return records, frames, volumes


def parse_export(text: str, source: str) -> dict[str, dict[str, str]]:
    """Only keep normalized metadata. Re-importing the same row has the same ID."""
    result = {}
    for line in text.splitlines()[:2000]:
        if not line.strip() or len(line) > 4096:
            continue
        kind = classify(line)
        if source == "AiProtection":
            columns = next(csv.reader([line]), [])
            if len(columns) < 3 or not re.search(r"\d{4}[-/]\d{1,2}[-/]\d{1,2}|\d{1,2}:\d\d:\d\d|\b\d{10,13}\b", line):
                continue
            kind = "AiProtection"
        if not kind:
            continue
        ips = addresses(line)
        mac = _MAC.search(line)
        when = re.search(r"\d{4}[-/]\d{1,2}[-/]\d{1,2}[ T]\d{1,2}:\d\d:\d\d", line)
        key = hashlib.sha256((source + line.strip()).encode()).hexdigest()
        result[key] = {
            "source": source,
            "kind": kind,
            "actor": ips[0] if ips else (mac.group().upper() if mac else "unknown"),
            "target": ips[1] if len(ips) > 1 else "",
            "reported": when.group() if when else "",
        }
    return result
