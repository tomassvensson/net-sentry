"""DNS message building/parsing and the router-DNS, unicast-mDNS and LLMNR lookups against a local responder."""

from __future__ import annotations

import socket
import struct
import threading
from typing import TYPE_CHECKING
from unittest.mock import patch

import pytest

from src import dns_probe
from src.dns_probe import (
    TYPE_PTR,
    TYPE_TXT,
    build_query,
    llmnr_name,
    mdns_identity,
    parse_response,
    reverse_name,
    router_dns_name,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Generator


def _name(name: str) -> bytes:
    labels = [part.encode() for part in name.rstrip(".").split(".")]
    return b"".join(bytes([len(label)]) + label for label in labels) + b"\x00"


def _rr(name: str, rtype: int, rdata: bytes) -> bytes:
    return _name(name) + struct.pack("!HHIH", rtype, 1, 120, len(rdata)) + rdata


def _txt(*parts: str) -> bytes:
    return b"".join(bytes([len(p.encode())]) + p.encode() for p in parts)


def _response(query: bytes, answers: list[bytes]) -> bytes:
    txid = query[:2]
    end = query.index(b"\x00", 12) + 5
    return txid + struct.pack("!HHHHH", 0x8400, 1, len(answers), 0, 0) + query[12:end] + b"".join(answers)


def _question(query: bytes) -> str:
    name, _ = dns_probe._read_name(query, 12)
    return name


@pytest.fixture
def responder() -> Generator[Callable[[Callable[[bytes], bytes | None]], int]]:
    """A UDP server on 127.0.0.1 answering with the given handler; yields a starter returning the port."""
    sockets: list[socket.socket] = []

    def start(handler: Callable[[bytes], bytes | None]) -> int:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sock.settimeout(0.2)
        sockets.append(sock)

        def serve() -> None:
            while sock.fileno() != -1:
                try:
                    data, sender = sock.recvfrom(9000)
                except (TimeoutError, OSError):
                    continue
                reply = handler(data)
                if reply is not None:
                    sock.sendto(reply, sender)

        threading.Thread(target=serve, daemon=True).start()
        return sock.getsockname()[1]

    yield start
    for sock in sockets:
        sock.close()


def test_reverse_names():
    assert reverse_name("192.0.2.7") == "7.2.0.192.in-addr.arpa"


def test_build_query_layout():
    packet = build_query("7.2.0.192.in-addr.arpa", TYPE_PTR, 0x1234)
    assert packet[:4] == b"\x12\x34\x01\x00"
    assert packet.endswith(b"\x00\x00\x0c\x00\x01")
    with pytest.raises(ValueError, match="Invalid DNS label"):
        build_query("bad..name", TYPE_PTR, 1)


def test_parse_compressed_ptr_and_txt():
    query = build_query("_device-info._tcp.local", TYPE_PTR, 7, flags=0)
    instance = _name("Tom’s iPhone")[:-1] + b"\xc0\x0c"  # "Tom’s iPhone" + pointer to the question name
    answers = [
        _name("_device-info._tcp.local") + struct.pack("!HHIH", TYPE_PTR, 1, 10, len(instance)) + instance,
        _rr("Tom’s iPhone._device-info._tcp.local", TYPE_TXT, _txt("model=iPhone15,2", "osxvers=24")),
    ]
    records = parse_response(_response(query, answers), 7)
    assert records[0].value == "Tom’s iPhone._device-info._tcp.local"
    assert records[1].value == "model=iPhone15,2;osxvers=24"


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\x00" * 11,
        build_query("example.local", TYPE_PTR, 1),  # a query, not a response
        b"\x00\x01\x84\x00\x00\x00\x00\x01\x00\x00\x00\x00\xc0\x0c",  # pointer loop
        b"\x00\x01\x84\x00\x00\x00\x00\x01\x00\x00\x00\x00\x3fabc",  # label past the end
    ],
)
def test_malformed_responses_are_ignored(data):
    assert parse_response(data) == []


def test_wrong_transaction_id_is_ignored():
    query = build_query("x.local", TYPE_PTR, 5)
    assert parse_response(_response(query, [_rr("x.local", TYPE_PTR, _name("y.local"))]), 6) == []


def test_router_dns_name(responder):
    def handler(query: bytes) -> bytes:
        assert query[2:4] == b"\x01\x00"  # recursion desired
        return _response(query, [_rr(_question(query), TYPE_PTR, _name("pixel-7.fritz.box"))])

    port = responder(handler)
    with patch.object(dns_probe, "DNS_PORT", port):
        assert router_dns_name("192.0.2.7", ["127.0.0.1"], timeout=1) == "pixel-7.fritz.box"


def test_router_dns_without_answer_tries_the_next_server(responder):
    silent = responder(lambda query: None)
    with patch.object(dns_probe, "DNS_PORT", silent):
        assert router_dns_name("192.0.2.7", ["127.0.0.1"], timeout=0.2) is None


def test_llmnr_name(responder):
    port = responder(lambda q: _response(q, [_rr(_question(q), TYPE_PTR, _name("DESKTOP-4KQ2"))]))
    with patch.object(dns_probe, "LLMNR_PORT", port):
        assert llmnr_name("127.0.0.1", timeout=1) == "DESKTOP-4KQ2"


def test_mdns_identity_from_an_apple_device(responder):
    def handler(query: bytes) -> bytes:
        question = _question(query)
        if question.endswith("in-addr.arpa"):
            return _response(query, [_rr(question, TYPE_PTR, _name("Toms-iPhone.local"))])
        if question == "_device-info._tcp.local":
            return _response(
                query,
                [
                    _rr(question, TYPE_PTR, _name("Tom’s iPhone._device-info._tcp.local")),
                    _rr("Tom’s iPhone._device-info._tcp.local", TYPE_TXT, _txt("model=iPhone15,2")),
                ],
            )
        return _response(query, [_rr(question, TYPE_PTR, _name("_companion-link._tcp.local"))])

    port = responder(handler)
    with patch.object(dns_probe, "MDNS_PORT", port):
        info = mdns_identity("127.0.0.1", timeout=1)
    assert info is not None
    assert (info.hostname, info.instance, info.model) == ("Toms-iPhone", "Tom’s iPhone", "iPhone15,2")
    assert info.services == ["_companion-link._tcp"]


def test_mdns_identity_none_when_silent(responder):
    port = responder(lambda query: None)
    with patch.object(dns_probe, "MDNS_PORT", port):
        assert mdns_identity("127.0.0.1", timeout=0.2) is None
