"""Local operator diagnostics and review of existing observations."""

import ipaddress
import platform
import re
import socket
import subprocess
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import HTTPException
from sqlalchemy import func
from sqlalchemy.orm import Session

from src.models import AccessPointSample, Device
from src.network_latency import ping_latency
from src.platform_utils import console_encoding
from src.port_scanner import decode_open_ports


def wake_packet(mac: str) -> bytes:
    if not re.fullmatch(r"(?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}", mac):
        raise ValueError("Invalid MAC address")
    raw = bytes.fromhex(mac.replace(":", ""))
    if raw[0] & 1 or not any(raw):
        raise ValueError("Expected a unicast MAC address")
    return b"\xff" * 6 + raw * 16


def review(session: Session) -> dict[str, Any]:
    cutoff = datetime.now(UTC).replace(tzinfo=None) - timedelta(minutes=15)
    latest = (
        session.query(func.max(AccessPointSample.id))
        .filter(AccessPointSample.at >= cutoff)
        .group_by(AccessPointSample.source, AccessPointSample.mac_address, AccessPointSample.band)
    )
    counts: Counter[str] = Counter()
    radios = []
    for ap in session.query(AccessPointSample).filter(AccessPointSample.id.in_(latest)):
        if ap.source == "scan" and ap.channel:
            counts[f"{ap.band or 'Wi-Fi'} · Ch {ap.channel}"] += 1
        if ap.source == "router":
            security = ap.security or "Unknown"
            flag = "Review encryption" if re.search(r"open|wep|none|tkip", security, re.IGNORECASE) else "Reported"
            radios.append(f"{ap.band or ap.mac_address} · {security} · {flag}")
    cameras, routers, choices = [], [], []
    for dev in session.query(Device).filter(Device.merged_into.is_(None), Device.hidden_at.is_(None)):
        label = dev.label or dev.device_name or dev.hostname or dev.ssid or dev.mac_address
        address = dev.ip_address
        if address:
            choices.append((dev.id, f"{label} · {address}"))
        ports = {p.port for p in decode_open_ports(dev.open_ports)}
        text = " ".join(filter(None, (label, dev.model, dev.hostname, dev.vendor)))
        reason = None
        if dev.category == "camera" or re.search(
            r"camera|doorbell|webcam|hikvision|reolink|dahua|onvif", text, re.IGNORECASE
        ):
            reason = "Identity or name"
        elif 554 in ports:
            reason = "Possible RTSP stream"
        if reason:
            cameras.append(f"{label} · {address or dev.mac_address} · {reason}")
        if dev.category == "router" or re.search(r"gateway|router|fritz\.box|zenwifi", text, re.IGNORECASE):
            hints = []
            if 23 in ports:
                hints.append("Check possible Telnet access")
            if 80 in ports and 443 not in ports:
                hints.append("Check admin HTTPS settings")
            routers.append(f"{label} · " + (", ".join(hints) or "No specific warning from recorded ports"))
    return {
        "channels": counts.most_common(),
        "radios": radios,
        "routers": routers,
        "cameras": cameras,
        "choices": choices,
    }


def diagnose(session: Session, tool: str, host: str, device: int | None) -> dict[str, Any]:
    row = session.get(Device, device) if device else None
    if tool == "wake":
        if not row or not row.ip_address:
            raise HTTPException(400, "Select a saved network device")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            sender.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sender.sendto(wake_packet(row.mac_address), ("255.255.255.255", 9))
        return {"text": "Wake packet sent. This does not confirm startup."}
    name = row.ip_address if row else host.strip()
    if not name or not re.fullmatch(r"[a-zA-Z0-9.:-]{1,253}", name):
        raise HTTPException(400, "Enter a hostname or IP address")
    if tool == "dns":
        addresses = sorted({str(info[4][0]) for info in socket.getaddrinfo(name, None)})
        return {"text": "\n".join(f"{address} · {socket.getfqdn(address)}" for address in addresses[:12])}
    ip = ipaddress.IPv4Address(socket.gethostbyname(name))
    if ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        raise HTTPException(400, "Choose a unicast address")
    if tool == "ping":
        result = ping_latency(str(ip))
        if not result.attempted:
            raise HTTPException(503, "System ping unavailable")
        return {"ms": result.rtt_ms}
    if tool != "route":
        raise HTTPException(400, "Unknown tool")
    command = (
        ["tracert", "-d", "-h", "20", "-w", "500", str(ip)]
        if platform.system() == "Windows"
        else ["traceroute", "-n", "-m", "20", "-q", "1", "-w", "1", str(ip)]
    )
    try:
        result_text = subprocess.run(
            command, capture_output=True, timeout=40, encoding=console_encoding(), errors="replace", check=False
        )
    except subprocess.TimeoutExpired as exc:
        raise HTTPException(504, "Route timed out") from exc
    return {"text": (result_text.stdout or result_text.stderr)[:6000]}
