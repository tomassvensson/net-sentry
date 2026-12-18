"""What is recognised on a port: servers on this machine speak first, answer a request, or want TLS."""

from __future__ import annotations

import datetime as dt
import socket
import ssl
import threading
from typing import TYPE_CHECKING

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from src.service_probe import ServiceInfo, classify, clean, probe_port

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
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("invented.example")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    (tmp_path / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "key.pem").write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp_path / "cert.pem", tmp_path / "key.pem")
    return context


def test_a_tls_service_on_any_port_shows_its_certificate(serve, tls_context) -> None:
    port = serve(answer(HTTP), tls_context)
    found = probe_port("127.0.0.1", port, 1.0)
    assert found.service == "https"
    assert found.product == "nginx/1.22.1"
    assert found.tls is not None
    assert found.tls["subject"] == "invented.example"
    assert found.tls["self_signed"] is True
    assert found.tls["names"] == ["invented.example"]
    assert found.tls["version"].startswith("TLSv1")
