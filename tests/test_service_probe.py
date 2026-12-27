"""What is recognised on a port: servers on this machine speak first, answer a request, or want TLS."""

from __future__ import annotations

import datetime as dt
import ipaddress
import socket
import ssl
import struct
import threading
from typing import TYPE_CHECKING

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from src.service_probe import (
    ServiceInfo,
    _tls_context,
    classify,
    clean,
    parse_ntlm_challenge,
    parse_smb_negotiate,
    probe_port,
    probe_udp,
    smb2_negotiate_request,
    smb2_session_setup_request,
    split_services,
    windows_name,
)
from src.udp_scanner import describe_udp_reply

if TYPE_CHECKING:
    from collections.abc import Callable, Generator
    from pathlib import Path

HTTP = (
    b"HTTP/1.1 200 OK\r\nServer: nginx/1.22.1\r\nContent-Type: text/html\r\n\r\n"
    b"<html><title>Invented panel</title></html>"
)


@pytest.fixture
def serve() -> Generator[Callable[[Callable[[socket.socket], None], ssl.SSLContext | None], int]]:
    """Start a one-connection-at-a-time server on this machine; the handler gets each connection."""
    sockets: list[socket.socket] = []

    def start(handler: Callable[[socket.socket], None], context: ssl.SSLContext | None = None) -> int:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(8)
        sockets.append(server)

        def loop() -> None:
            while True:
                try:
                    conn, _ = server.accept()
                except OSError:
                    return
                try:
                    with context.wrap_socket(conn, server_side=True) if context else conn as active:
                        handler(active)
                except (OSError, ssl.SSLError):
                    conn.close()

        threading.Thread(target=loop, daemon=True).start()
        return int(server.getsockname()[1])

    yield start
    for server in sockets:
        server.close()


def say(text: bytes) -> Callable[[socket.socket], None]:
    return lambda conn: conn.sendall(text)


def answer(reply: bytes) -> Callable[[socket.socket], None]:
    def handler(conn: socket.socket) -> None:
        conn.settimeout(3)
        conn.recv(2048)
        conn.sendall(reply)

    return handler


@pytest.mark.parametrize(
    ("text", "service", "product"),
    [
        (b"SSH-2.0-OpenSSH_9.2p1 Debian-2\r\n", "ssh", "OpenSSH_9.2p1 Debian-2"),
        (b"220 (vsFTPd 3.0.3)\r\n", "ftp", "(vsFTPd 3.0.3)"),
        (b"220 mail.example ESMTP Postfix\r\n", "smtp", "mail.example ESMTP Postfix"),
        (b"+OK Dovecot ready.\r\n", "pop3", "Dovecot ready."),
        (b"* OK IMAP4rev1 ready\r\n", "imap", "IMAP4rev1 ready"),
        (b"RFB 003.008\n", "vnc", "RFB protocol 003.008"),
        (b"\xff\xfd\x18\xff\xfb\x01login: ", "telnet", None),
        (b"\x4a\x00\x00\x00\x0a5.7.42-log\x00\x01\x00", "mysql", "5.7.42-log"),
        (b"-NOAUTH Authentication required.\r\n", "redis", None),
    ],
)
def test_services_that_speak_first_are_recognised(text: bytes, service: str, product: str | None) -> None:
    found = classify(text, 0)
    assert found is not None
    assert (found.service, found.product) == (service, product)


def test_http_reports_server_title_and_login_realm() -> None:
    reply = HTTP.replace(b"Content-Type", b'WWW-Authenticate: Basic realm="router"\r\nContent-Type', 1)
    found = classify(reply, 80)
    assert found is not None
    assert (found.service, found.product) == ("http", "nginx/1.22.1")
    assert found.banner is not None
    assert "Invented panel" in found.banner and "router" in found.banner


def test_unreadable_bytes_have_no_text() -> None:
    assert clean(b"\x00\x01\x02") is None
    assert classify(b"\x00\x01\x02", 0) is None
    assert clean(b"a\r\n\tb" + b"x" * 500) == "a b" + "x" * 197


def test_a_service_that_speaks_first_is_only_listened_to(serve) -> None:
    port = serve(say(b"SSH-2.0-OpenSSH_9.2\r\n"), None)
    found = probe_port("127.0.0.1", port, 1.0)
    assert (found.service, found.product) == ("ssh", "OpenSSH_9.2")


def test_a_silent_web_server_gets_a_request(serve) -> None:
    port = serve(answer(HTTP), None)
    found = probe_port("127.0.0.1", port, 1.0)
    assert (found.service, found.product) == ("http", "nginx/1.22.1")


def test_a_silent_port_is_named_by_its_number_only_as_a_hint(serve) -> None:
    port = serve(lambda conn: conn.recv(1), None)
    found = probe_port("127.0.0.1", port, 0.3)
    assert found == ServiceInfo(port)
    assert found.as_dict() == {"port": port}


def test_a_closed_port_gives_an_empty_result() -> None:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    assert probe_port("127.0.0.1", port, 0.3) == ServiceInfo(port)


@pytest.fixture
def tls_context(tmp_path: Path) -> ssl.SSLContext:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "invented.example")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("invented.example"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    (tmp_path / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "key.pem").write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp_path / "cert.pem", tmp_path / "key.pem")
    return context


def test_certificate_check_observes_negotiated_group(serve, tls_context, tmp_path, monkeypatch) -> None:
    from src import network_tools

    tls_context.set_ecdh_curve("prime256v1")
    port = serve(lambda conn: None, tls_context)
    trusted = ssl.create_default_context(cafile=str(tmp_path / "cert.pem"))
    monkeypatch.setattr(network_tools, "_web_target", lambda *_: ("127.0.0.1", {port}))
    monkeypatch.setattr(network_tools, "_HTTPS", {port})
    monkeypatch.setattr(ssl, "create_default_context", lambda: trusted)
    result = network_tools._certificate_check(None, str(port))
    assert result["state"] == "good"
    pq = result["post_quantum"]
    assert pq["key"] == {"kind": "classical", "algorithm": "EC"}
    assert pq["signature"]["kind"] == "classical"
    if hasattr(trusted, "_msg_callback"):
        assert pq["exchange"] == {"kind": "classical", "algorithm": "P-256"}


def test_untrusted_certificate_gets_no_application_request(serve, tls_context) -> None:
    received = []
    port = serve(lambda conn: received.append(conn.recv(1024)), tls_context)
    found = probe_port("127.0.0.1", port, 1.0)
    assert found.tls is not None
    assert "unverified" in found.tls["version"]
    assert found.tls["subject"] == "invented.example"
    assert found.product is None
    assert not any(received)


def test_a_tls_service_on_any_port_shows_its_certificate(serve, tls_context, tmp_path, monkeypatch) -> None:
    trusted = ssl.create_default_context(cafile=str(tmp_path / "cert.pem"))
    monkeypatch.setattr(ssl, "create_default_context", lambda: trusted)
    port = serve(answer(HTTP), tls_context)
    found = probe_port("127.0.0.1", port, 1.0)
    assert found.service == "https"
    assert found.product == "nginx/1.22.1"
    assert found.tls is not None
    assert found.tls["subject"] == "invented.example"
    assert found.tls["self_signed"] is True
    assert found.tls["names"] == ["invented.example"]
    assert found.tls["version"].startswith("TLSv1")


# -- SMB ---------------------------------------------------------------------------------------------------------
def smb_reply(dialect: int, mode: int) -> bytes:
    message = b"\xfeSMB" + bytes(60) + struct.pack("<HHH", 65, mode, dialect) + bytes(60)
    return b"\x00" + len(message).to_bytes(3, "big") + message


def test_the_smb_request_is_a_well_formed_negotiate() -> None:
    request = smb2_negotiate_request()
    assert int.from_bytes(request[1:4], "big") == len(request) - 4
    assert request[4:8] == b"\xfeSMB"
    assert struct.unpack_from("<H", request, 4 + 12)[0] == 0  # command: NEGOTIATE
    contexts_at = struct.unpack_from("<I", request, 4 + 64 + 28)[0]
    assert contexts_at % 8 == 0 and contexts_at < len(request)


@pytest.mark.parametrize(
    ("dialect", "mode", "product", "signing"),
    [
        (0x0311, 3, "SMB 3.1.1", "signing required"),
        (0x0210, 1, "SMB 2.1", "signing enabled"),
        (0x0302, 0, "SMB 3.0.2", "signing off"),
    ],
)
def test_smb_dialect_and_signing_are_read_from_the_reply(dialect: int, mode: int, product: str, signing: str) -> None:
    found = parse_smb_negotiate(smb_reply(dialect, mode))
    assert found is not None
    assert (found.service, found.product, found.banner) == ("smb", product, signing)


def test_an_smb1_reply_is_flagged_and_other_data_is_not_smb() -> None:
    old = parse_smb_negotiate(b"\x00\x00\x00\x40\xffSMB" + bytes(60))
    assert old is not None and "SMB 1" in (old.product or "")
    assert parse_smb_negotiate(b"HTTP/1.1 400 Bad Request") is None


def test_probe_port_asks_an_smb_server_on_445(serve, monkeypatch) -> None:
    port = serve(answer(smb_reply(0x0311, 3)), None)
    monkeypatch.setattr(
        "src.service_probe._connect", lambda ip, _port, timeout: socket.create_connection((ip, port), timeout)
    )
    found = probe_port("127.0.0.1", 445, 1.0)
    assert (found.service, found.product, found.banner) == ("smb", "SMB 3.1.1", "signing required")


# -- UDP replies -------------------------------------------------------------------------------------------------
def snmp_reply(text: bytes) -> bytes:
    oid = bytes.fromhex("2b06010201010100")
    value = b"\x04" + bytes([len(text)]) + text
    varbind = b"\x30" + bytes([2 + len(oid) + len(value)]) + b"\x06" + bytes([len(oid)]) + oid + value
    return (
        b"\x30\x81\x40\x02\x01\x00\x04\x06public\xa2\x30\x02\x04\x00\x00\x00\x01\x02\x01\x00\x02\x01\x00\x30" + varbind
    )


def netbios_reply(names: list[str]) -> bytes:
    entries = b"".join(name.ljust(15).encode() + b"\x00\x04\x00" for name in names)
    return bytes(12) + b"\x20" + b"CKAAAA" * 5 + b"AA" + b"\x00" + bytes(10) + bytes([len(names)]) + entries


@pytest.mark.parametrize(
    ("port", "data", "service", "product", "banner"),
    [
        (
            161,
            snmp_reply(b"Linux gateway 5.15.0"),
            "snmp",
            "Linux gateway 5.15.0",
            "SNMP answers to the community “public”",
        ),
        (123, bytes([0x24, 2]) + bytes(46), "ntp", "NTPv4, stratum 2", None),
        (123, bytes([0x24, 1]) + bytes(10) + b"GPS\x00" + bytes(32), "ntp", "NTPv4, stratum 1", "reference clock GPS"),
        (137, netbios_reply(["PRINTSRV", "WORKGROUP"]), "netbios-ns", "PRINTSRV", "WORKGROUP"),
        (
            1900,
            b"HTTP/1.1 200 OK\r\nSERVER: Linux UPnP/1.0 MiniUPnPd/2.2\r\nST: upnp:rootdevice\r\n\r\n",
            "ssdp",
            "Linux UPnP/1.0 MiniUPnPd/2.2",
            "upnp:rootdevice",
        ),
        (
            5353,
            b"\x00\x00\x84\x00_airplay\x04_tcp\x05local\x00_raop\x04_tcp\x00",
            "mdns",
            None,
            "offers _airplay, _raop",
        ),
        (53, bytes([0, 0, 0x81, 0x80]) + bytes(8), "dns", None, "answers queries, offers recursion"),
        (69, b"\x00\x05\x00\x01File not found\x00", "tftp", None, "TFTP server (File not found)"),
    ],
)
def test_what_a_udp_port_answered_is_read(
    port: int, data: bytes, service: str, product: str | None, banner: str | None
) -> None:
    assert describe_udp_reply(port, data) == (service, product, banner)


def test_probe_udp_asks_a_port_and_names_a_silent_one_by_its_number(monkeypatch) -> None:
    replies = {161: snmp_reply(b"Invented switch"), 53: None}
    monkeypatch.setattr("src.service_probe.udp_reply", lambda ip, port, timeout: replies[port])
    assert probe_udp("192.0.2.1", 161).product == "Invented switch"
    silent = probe_udp("192.0.2.1", 53)
    assert (silent.service, silent.by_port) == ("", "dns")


def test_services_are_split_into_tcp_and_udp_rows() -> None:
    stored = {
        "22": {"service": "ssh"},
        "udp/161": {"service": "snmp"},
        "8080": {"by_port": "http-alt"},
        "x": {},
        "udp/y": {},
    }
    tcp, udp = split_services(stored)
    assert [number for number, _ in tcp] == [22, 8080]
    assert udp == [(161, {"service": "snmp"})]
    assert split_services(None) == ([], [])


def ntlm_challenge(major: int, minor: int, build: int) -> bytes:
    def pair(kind: int, text: str) -> bytes:
        raw = text.encode("utf-16-le")
        return struct.pack("<HH", kind, len(raw)) + raw

    info = pair(2, "WORKGROUP") + pair(1, "OFFICE-PC") + pair(4, "lan.example") + pair(3, "office-pc.lan.example")
    info += struct.pack("<HH", 0, 0)
    fixed = 56
    message = b"NTLMSSP\x00" + struct.pack("<IHHI", 2, 0, 0, fixed) + struct.pack("<I", 0x02000000)
    message += bytes(8) + bytes(8) + struct.pack("<HHI", len(info), len(info), fixed)
    message += struct.pack("<BBHBBBB", major, minor, build, 0, 0, 0, 15) + info
    return b"\x00\x00\x00\x00\xfeSMB" + bytes(100) + message


def test_the_ntlm_challenge_gives_the_windows_version_and_names() -> None:
    found = parse_ntlm_challenge(ntlm_challenge(10, 0, 22631))
    assert found["os"] == "Windows 11 (build 22631)"
    assert (found["computer"], found["domain"]) == ("OFFICE-PC", "WORKGROUP")
    assert found["dns computer"] == "office-pc.lan.example"


def test_other_data_gives_no_windows_details() -> None:
    assert parse_ntlm_challenge(b"\x00\x00\x00\x10" + bytes(16)) == {}


def test_windows_builds_are_named() -> None:
    assert windows_name(10, 0, 20348).startswith("Windows Server 2022")
    assert windows_name(6, 1, 7601).startswith("Windows 7")
    assert windows_name(4, 0, 1).startswith("Windows NT 4.0")


def test_the_session_setup_carries_an_ntlm_negotiate_without_credentials() -> None:
    request = smb2_session_setup_request()
    assert int.from_bytes(request[1:4], "big") == len(request) - 4
    assert request[4:8] == b"\xfeSMB"
    assert struct.unpack_from("<H", request, 4 + 12)[0] == 1  # SESSION_SETUP
    assert request[4 + 88 :].startswith(b"NTLMSSP\x00\x01\x00\x00\x00")


def test_a_truncated_smb_reply_is_not_smb_instead_of_raising() -> None:
    assert parse_smb_negotiate(b"\x00\x00\x00\x44\xfeSMB" + bytes(64)) is None


def test_tls_rejects_legacy_protocol_versions() -> None:
    assert _tls_context().minimum_version >= ssl.TLSVersion.TLSv1_2


def test_http_reply_preview_keeps_headers_and_json(serve) -> None:
    reply = (
        b"HTTP/1.1 200 OK\r\nSet-Cookie: session=secret\r\nContent-Type: application/json\r\n\r\n"
        b'{"version":1.0,"zone":"homenet"}'
    )
    found = probe_port("127.0.0.1", serve(answer(reply), None), 1.0)
    assert found.reply == reply.decode().replace("\r\n", "\n")


def test_udp_reply_preview_limits_text_and_skips_binary(monkeypatch) -> None:
    replies = {1900: b"HTTP/1.1 200 OK\r\n" + b"x" * 3000, 53: b"\x00\x01"}
    monkeypatch.setattr("src.service_probe.udp_reply", lambda ip, port, timeout: replies[port])
    preview = probe_udp("192.0.2.1", 1900).reply
    assert preview and preview.endswith("[truncated]") and len(preview) < 2100
    assert probe_udp("192.0.2.1", 53).reply is None
