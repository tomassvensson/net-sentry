"""Find out what answers on an open TCP port, the way a person would with telnet: read what the service says first,
send the smallest request that suits it if it stays silent, and read the answer.

Only reads. No credentials, no exploit payloads: an HTTP ``GET /``, a TLS handshake, a CRLF, and for a few services the
one-line request that makes them identify themselves (Redis ``PING``, an RDP connection request). Services that speak
first (SSH, FTP, SMTP, POP3, IMAP, Telnet, VNC, MySQL) are only listened to.
"""

from __future__ import annotations

import contextlib
import logging
import re
import socket
import ssl
import struct
from dataclasses import asdict, dataclass, field
from typing import Any

from src.port_scanner import port_to_service
from src.udp_scanner import describe_udp_reply, udp_reply, udp_service

logger = logging.getLogger(__name__)

MAX_BANNER = 200
MAX_REPLY = 2048
_PASSIVE_WAIT = 1.2  # how long a service gets to speak first
_MORE_WAIT = 0.15  # after the first bytes, how long to wait for the rest
TLS_PORTS = frozenset({443, 465, 636, 853, 989, 990, 992, 993, 995, 2376, 4443, 5001, 5986, 6443, 8006, 8443, 9443})
_HTTP_PORTS = frozenset(
    {80, 81, 443, 631, 3000, 5000, 5001, 8000, 8006, 8008, 8080, 8081, 8123, 8443, 8888, 9000, 9090}
)
_RDP_REQUEST = bytes.fromhex("030000130ee000000000000100080003000000")
_IAC = 0xFF


@dataclass
class ServiceInfo:
    """What one port turned out to be. ``service`` is empty when nothing could be told from what it said."""

    port: int
    service: str = ""
    product: str | None = None
    banner: str | None = None
    tls: dict[str, Any] | None = None
    by_port: str | None = None  # the usual service of the port number, as a hint when nothing was recognised
    extra: list[str] = field(default_factory=list)
    reply: str | None = None

    def as_dict(self) -> dict[str, Any]:
        """JSON-ready form, without empty fields."""
        return {key: value for key, value in asdict(self).items() if value not in (None, "", [])}


def clean(data: bytes, limit: int = MAX_BANNER) -> str | None:
    """Printable text of a reply on one line; None when there is nothing readable."""
    text = re.sub(r"[^\x20-\x7e]+", " ", data.decode("latin-1")).strip()
    text = re.sub(r"\s+", " ", text)
    return text[:limit] or None


def _reply_preview(data: bytes) -> str | None:
    """Keep a bounded text sample. For binary HTTP bodies retain just the headers."""
    sample = data[:MAX_REPLY].replace(b"\r\n", b"\n")
    head, separator, body = sample.partition(b"\n\n")
    if sample.startswith((b"HTTP/", b"RTSP/")) and separator and re.search(rb"[\x00-\x08\x0b-\x1f]", body):
        sample = head + b"\n\n[binary body omitted]"
    text = sample.decode("utf-8", "replace").rstrip()
    if not text or any(not c.isprintable() and c not in "\n\t" for c in text):
        return None
    return text + ("\n[truncated]" if len(data) > MAX_REPLY else "")


def _read(sock: socket.socket, wait: float, limit: int = 8192) -> bytes:
    """Everything that arrives: the first bytes within ``wait``, then more for a moment."""
    received = b""
    sock.settimeout(wait)
    while len(received) < limit:
        try:
            chunk = sock.recv(limit - len(received))
        except (TimeoutError, ssl.SSLError):
            break
        except OSError:
            break
        if not chunk:
            break
        received += chunk
        sock.settimeout(_MORE_WAIT)
    return received


def _header(text: str, name: str) -> str | None:
    match = re.search(rf"^{name}:[ \t]*(.+?)\r?$", text, re.IGNORECASE | re.MULTILINE)
    return match.group(1).strip()[:120] if match else None


def _http(data: bytes) -> ServiceInfo:
    head, _, body = data.partition(b"\r\n\r\n")
    text = head.decode("latin-1")
    first = text.splitlines()[0] if text else ""
    server = _header(text, "Server")
    info = ServiceInfo(0, "http", server or _header(text, "X-Powered-By"))
    title = re.search(r"<title[^>]*>(.*?)</title>", body.decode("latin-1", "replace"), re.IGNORECASE | re.DOTALL)
    realm = re.search(r'realm="([^"]{1,80})"', _header(text, "WWW-Authenticate") or "")
    parts = [first[:60]]
    if title and (name := clean(title.group(1).encode("latin-1", "replace"), 100)):
        parts.append(f"“{name}”")
    if realm:
        parts.append(f"login realm “{realm.group(1)}”")
    info.banner = " · ".join(part for part in parts if part)
    return info


def classify(data: bytes, port: int = 0) -> ServiceInfo | None:  # noqa: PLR0911  # one early return per protocol
    """Recognise a protocol from the first bytes it sent, or None."""
    if not data:
        return None
    text = data.decode("latin-1")
    line = clean(data.split(b"\n", 1)[0]) or ""
    if text.startswith("SSH-"):
        product = re.sub(r"^SSH-[\d.]+-", "", line)
        return ServiceInfo(port, "ssh", product or None, line)
    if text.startswith("HTTP/"):
        info = _http(data)
        info.port = port
        return info
    if text.startswith("RTSP/"):
        return ServiceInfo(port, "rtsp", _header(text, "Server"), line)
    if text.startswith("RFB "):
        return ServiceInfo(port, "vnc", "RFB protocol " + line[4:].strip(), line)
    if data[0] == _IAC and len(data) > 2 and data[1] in (0xFB, 0xFC, 0xFD, 0xFE):
        return ServiceInfo(port, "telnet", None, clean(data.replace(bytes([_IAC]), b" ")) or "telnet negotiation")
    if text.startswith("220"):
        upper = line.upper()
        if "FTP" in upper:
            return ServiceInfo(port, "ftp", line[4:].strip() or None, line)
        if "SMTP" in upper or port in (25, 465, 587):
            return ServiceInfo(port, "smtp", line[4:].strip() or None, line)
        return ServiceInfo(port, "ftp" if port == 21 else "", None, line)
    if text.startswith("+OK"):
        return ServiceInfo(port, "pop3", line[3:].strip() or None, line)
    if text.startswith("* OK"):
        return ServiceInfo(port, "imap", line[4:].strip() or None, line)
    if text.startswith(("-NOAUTH", "-DENIED", "+PONG", "-ERR unknown command", "-ERR wrong number")):
        return ServiceInfo(port, "redis", None, line)
    if text.startswith("AMQP"):
        return ServiceInfo(port, "amqp", None, line)
    if len(data) > 8 and data[4] == 0x0A and (version := re.match(rb"[\x20-\x7e]{3,40}\x00", data[5:])):
        return ServiceInfo(port, "mysql", version.group(0)[:-1].decode(), "MySQL/MariaDB handshake")
    if data[:2] == b"\x03\x00" and len(data) >= 7:
        return ServiceInfo(port, "rdp", None, "RDP connection confirm")
    return None


def _tls_info(ssock: ssl.SSLSocket) -> dict[str, Any]:
    info: dict[str, Any] = {"version": ssock.version()}
    if cipher := ssock.cipher():
        info["cipher"] = cipher[0]
    return _certificate_info(ssock.getpeercert(binary_form=True), info)


def _certificate_info(der: bytes | None, info: dict[str, Any]) -> dict[str, Any]:
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    if not der:
        return info
    try:
        cert = x509.load_der_x509_certificate(der)
    except ValueError:
        return info

    def name(value: x509.Name) -> str | None:
        found = value.get_attributes_for_oid(NameOID.COMMON_NAME) or value.get_attributes_for_oid(
            NameOID.ORGANIZATION_NAME
        )
        return str(found[0].value)[:100] if found else None

    info["subject"] = name(cert.subject)
    info["issuer"] = name(cert.issuer)
    info["expires"] = cert.not_valid_after_utc.isoformat()
    info["self_signed"] = cert.issuer == cert.subject
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        info["names"] = [str(item) for item in san.value.get_values_for_type(x509.DNSName)[:6]]
    except x509.ExtensionNotFound:
        pass
    return {key: value for key, value in info.items() if value not in (None, [])}


def _tls_context() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_alpn_protocols(["http/1.1"])
    return context


def _request(ip_address: str) -> bytes:
    lines = [
        "GET / HTTP/1.0",
        f"Host: {ip_address}",
        "User-Agent: net-sentry",
        "Accept: */*",
        "Connection: close",
        "",
        "",
    ]
    return "\r\n".join(lines).encode()


def _connect(ip_address: str, port: int, timeout: float) -> socket.socket:
    return socket.create_connection((ip_address, port), timeout=timeout)


def _probe_tls(ip_address: str, port: int, timeout: float) -> ServiceInfo | None:
    """Handshake and read what the device presents; then ask for ``/`` over it."""
    try:
        with (
            _connect(ip_address, port, timeout) as raw,
            _tls_context().wrap_socket(raw, server_hostname=ip_address) as ssock,
        ):
            tls = _tls_info(ssock)
            ssock.sendall(_request(ip_address))
            answer = _read(ssock, timeout)
    except ssl.SSLCertVerificationError:
        # Keep the certificate available for inspection, but send no HTTP request
        # on an untrusted connection and never retry in plaintext.
        info = classify_by_port_tls(port)
        info.tls = {"version": "TLS (unverified certificate)"}
        with contextlib.suppress(OSError, ValueError):
            pem = ssl.get_server_certificate((ip_address, port), timeout=timeout)
            info.tls = _certificate_info(ssl.PEM_cert_to_DER_cert(pem), info.tls)
        return info
    except (OSError, ssl.SSLError):
        return None
    info = classify(answer, port) or classify_by_port_tls(port)
    info.reply = _reply_preview(answer)
    info.port = port
    info.tls = tls
    if info.service == "http":
        info.service = "https"
    return info


def classify_by_port_tls(port: int) -> ServiceInfo:
    """TLS answered but nothing readable followed: name it by the port (993 imaps, 465 smtps, ...)."""
    names = {465: "smtps", 636: "ldaps", 853: "dns-over-tls", 993: "imaps", 995: "pop3s", 2376: "docker-tls"}
    return ServiceInfo(port, names.get(port, "tls"), None, None)


def _probe_plain(ip_address: str, port: int, timeout: float) -> ServiceInfo | None:
    """Listen first; if the service stays silent send the smallest request that suits it."""
    try:
        with _connect(ip_address, port, timeout) as sock:
            heard = _read(sock, min(timeout, _PASSIVE_WAIT))
            for payload in [] if heard else _probes_for(ip_address, port):
                sock.sendall(payload)
                heard = _read(sock, timeout)
                if heard:
                    break
            if heard:
                if heard[:1] in (b"\x15", b"\x16") and heard[1:2] == b"\x03":
                    return ServiceInfo(port)  # a TLS alert or hello: the service wants TLS
                info = classify(heard, port) or ServiceInfo(port, "", None, clean(heard))
                info.reply = _reply_preview(heard)
                return info
    except OSError:
        return None
    return ServiceInfo(port)


_SMB_DIALECTS = {
    0x0202: "SMB 2.0.2",
    0x0210: "SMB 2.1",
    0x0300: "SMB 3.0",
    0x0302: "SMB 3.0.2",
    0x0311: "SMB 3.1.1",
}


def smb2_negotiate_request() -> bytes:
    """An SMB2 NEGOTIATE offering every dialect: the server says which it picks and whether it requires signing."""
    dialects = list(_SMB_DIALECTS)
    header = struct.pack("<4sHHIHHIIQIIQ16s", b"\xfeSMB", 64, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, bytes(16))
    fixed = 64 + 36 + 2 * len(dialects)
    contexts_at = (fixed + 7) // 8 * 8
    body = struct.pack("<HHHHI16sIHH", 36, len(dialects), 1, 0, 0, bytes(16), contexts_at, 1, 0)
    body += b"".join(struct.pack("<H", item) for item in dialects)
    padding = bytes(contexts_at - fixed)
    salt = bytes(32)
    preauth = struct.pack("<HHI", 1, 38, 0) + struct.pack("<HHH", 1, len(salt), 1) + salt  # SHA-512
    message = header + body + padding + preauth
    return b"\x00" + len(message).to_bytes(3, "big") + message


def parse_smb_negotiate(data: bytes) -> ServiceInfo | None:
    """The dialect and the signing requirement from an SMB negotiate reply."""
    if data[4:8] == b"\xffSMB":
        return ServiceInfo(445, "smb", "SMB 1 (old and insecure)", "the server answers with the SMB 1 protocol")
    if len(data) < 74 or data[4:8] != b"\xfeSMB":
        return None
    mode, dialect = struct.unpack_from("<HH", data, 70)
    name = _SMB_DIALECTS.get(dialect)
    if name is None:
        return ServiceInfo(445, "smb", f"SMB (dialect 0x{dialect:04x})", None)
    signing = "signing required" if mode & 2 else "signing enabled" if mode & 1 else "signing off"
    return ServiceInfo(445, "smb", name, signing)


_NTLMSSP = b"NTLMSSP\x00"
_NTLM_FLAGS = 0x00000001 | 0x00000004 | 0x00000200 | 0x00008000 | 0x00080000 | 0x00800000 | 0x02000000 | 0xA0000000


def smb2_session_setup_request() -> bytes:
    """A SESSION_SETUP carrying only an NTLM NEGOTIATE: no credentials, it just makes Windows send its challenge."""
    ntlm = (
        _NTLMSSP
        + struct.pack("<IIHHIHHI", 1, _NTLM_FLAGS, 0, 0, 40, 0, 0, 40)
        + struct.pack("<BBHBBBB", 10, 0, 19041, 0, 0, 0, 15)
    )
    header = struct.pack("<4sHHIHHIIQIIQ16s", b"\xfeSMB", 64, 0, 0, 1, 1, 0, 0, 1, 0, 0, 0, bytes(16))
    body = struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 88, len(ntlm), 0)
    message = header + body + ntlm
    return b"\x00" + len(message).to_bytes(3, "big") + message


_WINDOWS_10_BUILDS = (
    (26100, "Windows 11 24H2 or Server 2025"),
    (22000, "Windows 11"),
    (20348, "Windows Server 2022"),
    (19041, "Windows 10 (2004 or later)"),
    (18362, "Windows 10 (1903 or 1909)"),
    (17763, "Windows 10 1809 or Server 2019"),
    (14393, "Windows 10 1607 or Server 2016"),
)
_WINDOWS_OLD = {
    (6, 3): "Windows 8.1 or Server 2012 R2",
    (6, 2): "Windows 8 or Server 2012",
    (6, 1): "Windows 7 or Server 2008 R2",
    (6, 0): "Windows Vista or Server 2008",
    (5, 2): "Windows XP x64 or Server 2003",
    (5, 1): "Windows XP",
}


def windows_name(major: int, minor: int, build: int) -> str:
    """The Windows release for the version an NTLM challenge reports."""
    if (major, minor) == (10, 0):
        for first_build, name in _WINDOWS_10_BUILDS:
            if build >= first_build:
                return f"{name} (build {build})"
        return f"Windows 10 or Server (build {build})"
    old = _WINDOWS_OLD.get((major, minor))
    return f"{old} (build {build})" if old else f"Windows NT {major}.{minor} (build {build})"


def parse_ntlm_challenge(data: bytes) -> dict[str, str]:
    """Windows version and the computer and domain names from the NTLM CHALLENGE inside a SESSION_SETUP reply."""
    start = data.find(_NTLMSSP + b"\x02\x00\x00\x00")
    found: dict[str, str] = {}
    if start < 0 or len(data) < start + 56:
        return found
    message = data[start:]
    flags = struct.unpack_from("<I", message, 20)[0]
    if flags & 0x02000000:
        major, minor, build = struct.unpack_from("<BBH", message, 48)
        if major:
            found["os"] = windows_name(major, minor, build)
    length, _, offset = struct.unpack_from("<HHI", message, 40)
    info = message[offset : offset + length]
    names = {1: "computer", 2: "domain", 3: "dns computer", 4: "dns domain"}
    position = 0
    while position + 4 <= len(info):
        kind, size = struct.unpack_from("<HH", info, position)
        if kind == 0:
            break
        if kind in names:
            found[names[kind]] = info[position + 4 : position + 4 + size].decode("utf-16-le", errors="replace")
        position += 4 + size
    return found


def _smb_windows_details(sock: socket.socket, timeout: float) -> str | None:
    """Ask for the NTLM challenge on the open connection; None when the server does not give one."""
    sock.sendall(smb2_session_setup_request())
    details = parse_ntlm_challenge(_read(sock, timeout))
    if not details:
        return None
    parts = [details["os"]] if "os" in details else []
    name = details.get("dns computer") or details.get("computer")
    if name:
        parts.append(f"name {name}")
    domain = details.get("dns domain") or details.get("domain")
    if domain and domain != name:
        parts.append(f"domain {domain}")
    return ", ".join(parts) or None


def _probe_smb(ip_address: str, timeout: float) -> ServiceInfo | None:
    try:
        with _connect(ip_address, 445, timeout) as sock:
            sock.sendall(smb2_negotiate_request())
            info = parse_smb_negotiate(_read(sock, timeout))
            if info is not None and info.product and not info.product.startswith("SMB 1"):
                with contextlib.suppress(OSError, struct.error):
                    windows = _smb_windows_details(sock, timeout)
                    if windows:
                        info.banner = f"{info.banner}; {windows}" if info.banner else windows
            return info
    except OSError:
        return None


def probe_udp(ip_address: str, port: int, timeout: float = 2.0) -> ServiceInfo:
    """What a UDP port is: what it answers to its request, read like the TCP banners. Silent ports stay unnamed."""
    reply = udp_reply(ip_address, port, timeout)
    if not reply:
        usual = udp_service(port)
        return ServiceInfo(port, by_port=usual if usual != str(port) else None)
    service, product, banner = describe_udp_reply(port, reply)
    return ServiceInfo(port, service, product, banner, reply=_reply_preview(reply))


UDP_PREFIX = "udp/"


def split_services(
    found: dict[str, Any] | None,
) -> tuple[list[tuple[int, dict[str, Any]]], list[tuple[int, dict[str, Any]]]]:
    """The stored services as (TCP rows, UDP rows), each sorted by port. UDP entries are stored as ``udp/161``."""
    tcp: list[tuple[int, dict[str, Any]]] = []
    udp: list[tuple[int, dict[str, Any]]] = []
    for key, value in (found or {}).items():
        udp_key = key.startswith(UDP_PREFIX)
        number = key[len(UDP_PREFIX) :] if udp_key else key
        if number.isdigit() and isinstance(value, dict):
            (udp if udp_key else tcp).append((int(number), value))
    return sorted(tcp), sorted(udp)


def _probes_for(ip_address: str, port: int) -> list[bytes]:
    if port == 3389:
        return [_RDP_REQUEST]
    if port == 6379:
        return [b"PING\r\n"]
    if port in _HTTP_PORTS:
        return [_request(ip_address)]
    return [_request(ip_address), b"\r\n"]


def probe_port(ip_address: str, port: int, timeout: float = 2.0) -> ServiceInfo:
    """What is on this port. Never raises: an unreachable port gives an empty result."""
    info: ServiceInfo | None = None
    if port == 445:
        info = _probe_smb(ip_address, timeout)
    if info is None and port in TLS_PORTS:
        info = _probe_tls(ip_address, port, timeout)
    if info is None:
        info = _probe_plain(ip_address, port, timeout)
    if info is None or (not info.service and not info.banner and port not in TLS_PORTS):
        # Silent in plain text: maybe a TLS service on an unusual port.
        secure = _probe_tls(ip_address, port, timeout) if port not in TLS_PORTS else None
        if secure is not None and (secure.tls or secure.service):
            info = secure
    info = info or ServiceInfo(port)
    info.port = port
    if not info.service:
        usual = port_to_service(port)
        info.by_port = usual if usual != str(port) else None
    return info
