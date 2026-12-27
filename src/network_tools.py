"""Local operator diagnostics and review of existing observations."""

import http.client
import ipaddress
import platform
import re
import socket
import ssl
import subprocess
from collections import Counter
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from fastapi import HTTPException
from sqlalchemy import func
from sqlalchemy.orm import Session

from src import firmware, tls_posture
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


def _is_router(dev: Device, text: str) -> bool:
    return dev.category == "router" or bool(re.search(r"gateway|router|fritz\.box|zenwifi", text, re.IGNORECASE))


def _lan_address(address: str | None) -> str | None:
    if not address:
        return None
    try:
        ip = ipaddress.IPv4Address(address)
    except ValueError:
        return None
    ranges = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    return str(ip) if any(ip in ipaddress.IPv4Network(net) for net in ranges) else None


_HTTPS = {443, 5001, 8006, 8443, 9443}
_HTTP = {80, 81, 3000, 5000, 8000, 8008, 8080, 8081, 8123, 8888, 9000, 9090}
_REVIEWS = {
    21: "FTP - confirm file access requires encryption and anonymous access is off.",
    22: "SSH - confirm only authorized administrators have access and review authorized keys.",
    53: "DNS - verify the resolver is intended and limited to trusted clients.",
    139: "NetBIOS - review legacy Windows sharing and disable if unused.",
    445: "SMB - review share permissions, guest access and whether SMBv1 is disabled.",
    554: "RTSP - confirm streams require authentication and are limited to trusted viewers.",
    631: "IPP - review printer access and restrict configuration changes.",
    2049: "NFS - review exported folders and allowed clients.",
    3389: "Remote Desktop - review allowed users and Network Level Authentication.",
    5900: "VNC - verify authentication, encryption and allowed clients.",
    9100: "Raw printing - restrict printing to trusted clients.",
}


def _admin_review(dev: Device, ports: set[int]) -> dict[str, Any]:
    address = _lan_address(dev.ip_address)
    secure = sorted(ports & _HTTPS)
    plain = sorted(ports & _HTTP)
    state, message = "unknown", "Insufficient evidence · no recorded web ports"
    if secure and plain:
        state, message = "warn", "HTTP and HTTPS recorded · use HTTPS and check redirects"
    elif secure:
        state, message = "good", "HTTPS recorded · no HTTP observed"
    elif plain:
        state, message = "risk", "Only HTTP recorded · verify HTTPS before signing in"
    links = [
        (f"{scheme.upper()} · {port}", f"{scheme}://{address}:{port}/" if address else None)
        for scheme, numbers in (("https", secure), ("http", plain))
        for port in numbers
    ]
    return {
        "state": state,
        "message": message,
        "links": links,
        "check": bool(address and 80 in plain),
        "telnet": 23 in ports,
        "certificates": secure if address else [],
        "web": secure + plain if address else [],
        "reviews": [(port, _REVIEWS[port]) for port in sorted(ports & _REVIEWS.keys())],
        "ports": sorted(ports),
    }


def _web_target(dev: Device | None, port: int) -> tuple[str, set[int]]:
    if not dev or dev.hidden_at or dev.merged_into is not None:
        raise HTTPException(400, "Select a visible device")
    address = _lan_address(dev.ip_address)
    ports = {p.port for p in decode_open_ports(dev.open_ports)}
    if not address or port not in ports:
        raise HTTPException(400, "Requires a saved private IPv4 device with this port recorded")
    return address, ports


def _leaf_details(address: str, port: int, readings: dict[str, tls_posture.Reading] | None = None) -> str:
    """Display untrusted metadata only. Never use these names as network destinations."""
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    try:
        pem = ssl.get_server_certificate((address, port), timeout=3)
        cert = x509.load_pem_x509_certificate(pem.encode())
        if readings is not None:
            readings.update(tls_posture.certificate_readings(cert))
        issuer = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            ips = [str(ip) for ip in san.get_values_for_type(x509.IPAddress)]
            names = ips + san.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            ips, names = [], []
        now = datetime.now(UTC)
        dates = "within dates" if cert.not_valid_before_utc <= now <= cert.not_valid_after_utc else "outside dates"
        match = "IP listed" if address in ips else "IP not listed"
        return (
            f" | Presented certificate (unverified) | issuer {str(issuer[0].value) if issuer else 'unknown'}"
            f" | {dates} ({cert.not_valid_before_utc.date()} to {cert.not_valid_after_utc.date()} UTC)"
            f" | {match} | names {', '.join(names)[:1200] or 'none'}"
        )
    except (OSError, ValueError, x509.DuplicateExtension, x509.UnsupportedGeneralNameType):
        return " | Certificate details unavailable"


def _header_report(response: http.client.HTTPResponse, secure: bool) -> str:
    fields = ["Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy"]
    if secure:
        fields.append("Strict-Transport-Security")
    notes = [f"HTTP {response.status}", (response.getheader("Content-Type") or "type unknown").split(";")[0][:80]]
    if response.status in {401, 403}:
        notes.append("access restricted at /")
    if 300 <= response.status < 400:
        notes.append("redirect not followed")
    if response.getheader("Server") or response.getheader("X-Powered-By"):
        notes.append("server metadata disclosed")
    for label, present in (("Present", True), ("Absent", False)):
        matches = [key for key in fields if bool(response.getheader(key)) == present]
        if matches:
            notes.append(f"{label} - {', '.join(matches)}")
    return " | ".join(notes)


def _headers_check(dev: Device | None, selection: str) -> dict[str, str]:
    if selection not in {str(p) for p in _HTTP | _HTTPS}:
        raise HTTPException(400, "Choose a listed web port")
    port = int(selection)
    address, _ = _web_target(dev, port)
    secure = port in _HTTPS
    connection = (http.client.HTTPSConnection if secure else http.client.HTTPConnection)(address, port, timeout=3)
    try:
        connection.request("GET", "/", headers={"Connection": "close"})
        with connection.getresponse() as response:
            return {"state": "unknown", "text": _header_report(response, secure)}
    except ssl.SSLCertVerificationError:
        return {"state": "warn", "text": "No HTTP request sent. Check certificate trust and IP match."}
    except (OSError, http.client.HTTPException, ValueError):
        return {"state": "unknown", "text": "No readable web response. Check service type or reachability."}
    finally:
        connection.close()


def _certificate_check(dev: Device | None, selection: str) -> dict[str, Any]:
    from cryptography import x509

    if selection not in {str(p) for p in _HTTPS}:
        raise HTTPException(400, "Choose a listed HTTPS port")
    port = int(selection)
    address, _ = _web_target(dev, port)
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    observer = tls_posture.ExchangeObserver()
    observer.attach(context)
    readings = {key: tls_posture.reading() for key in ("key", "signature", "exchange")}
    try:
        with (
            socket.create_connection((address, port), timeout=3) as sock,
            context.wrap_socket(sock, server_hostname=address) as tls,
        ):
            expires = (tls.getpeercert() or {}).get("notAfter", "unknown")
            cipher = tls.cipher()
            suite = cipher[0] if cipher and isinstance(cipher[0], str) else ""
            readings["exchange"] = tls_posture.exchange(observer.group, suite)
            der = tls.getpeercert(binary_form=True)
            if isinstance(der, bytes):
                with suppress(ValueError):
                    readings.update(tls_posture.certificate_readings(x509.load_der_x509_certificate(der)))
            return {
                "state": "good",
                "text": f"{tls.version()} - trusted for {address}, expiry {expires}",
                "cipher": suite,
                "post_quantum": readings,
            }
    except ssl.SSLCertVerificationError as exc:
        readings["exchange"] = tls_posture.exchange(observer.group)
        details = _leaf_details(address, port, readings)
        return {
            "post_quantum": readings,
            "state": "warn",
            "text": f"Certificate not verified for {address} - {exc.verify_message}" + details,
        }
    except OSError:
        return {
            "state": "unknown",
            "post_quantum": readings,
            "text": "No verified TLS connection. Check reachability and service type.",
        }


def _redirect_check(dev: Device | None) -> dict[str, str]:
    address, ports = _web_target(dev, 80)
    # Read headers only. Never forward credentials or follow a Location supplied by a device.
    conn = http.client.HTTPConnection(address, 80, timeout=2)
    try:
        conn.request("GET", "/")
        with conn.getresponse() as response:
            status = response.status
            if status in {301, 302, 303, 307, 308}:
                target = urlsplit(response.getheader("Location") or "")
                if target.scheme == "https" and target.hostname == address and target.username is None:
                    port = target.port or 443
                    if port in ports and port in _HTTPS:
                        return {"state": "good", "text": f"HTTP 80 redirects to HTTPS {port} ({status})"}
                return {"state": "warn", "text": f"HTTP {status} · redirect destination unverified"}
            return {"state": "warn", "text": f"HTTP {status} · no server redirect from port 80 at /"}
    except (OSError, http.client.HTTPException, ValueError):
        return {"state": "unknown", "text": "Could not verify the HTTP redirect"}
    finally:
        conn.close()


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
    cameras, choices = [], []
    routers: list[dict[str, Any]] = []
    others: list[dict[str, Any]] = []
    for dev in session.query(Device).filter(Device.merged_into.is_(None), Device.hidden_at.is_(None)):
        label = dev.label or dev.device_name or dev.hostname or dev.ssid or dev.mac_address
        address = dev.ip_address
        if address:
            choices.append((dev.id, f"{label} · {address}", dev.mac_address))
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
        router = _is_router(dev, text)
        if router or ports:
            (routers if router else others).append(
                dict(id=dev.id, label=label, ip=address, mac=dev.mac_address, **_admin_review(dev, ports))
            )
    return {
        "channels": counts.most_common(),
        "radios": radios,
        "routers": routers,
        "others": others,
        "firmware": sorted(firmware.history(session).values(), key=lambda item: item["at"], reverse=True),
        "cameras": cameras,
        "choices": choices,
    }


def diagnose(session: Session, tool: str, host: str, device: int | None) -> dict[str, Any]:
    row = session.get(Device, device) if device else None
    if tool in {"watch", "activity", "stopwatch"}:
        from src.inbound import control

        activity = control(tool)
        sources = {item["source"] for item in activity["rows"]}
        if sources:
            from src.events.store import table_name

            names: dict[str, set[str]] = {}
            for dev in session.query(Device).filter(
                Device.ip_address.in_(sources), Device.merged_into.is_(None), Device.hidden_at.is_(None)
            ):
                if dev.ip_address and (name := table_name(dev)):
                    names.setdefault(dev.ip_address, set()).add(name)
            for item in activity["rows"]:
                matches = names.get(item["source"], set())
                if len(matches) == 1:
                    item["name"] = next(iter(matches))
        return activity
    if tool == "headers":
        return _headers_check(row, host)
    if tool == "certificate":
        return _certificate_check(row, host)
    if tool == "redirect":
        return _redirect_check(row)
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
