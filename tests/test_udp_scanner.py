"""UDP probing against sockets on this machine: a service that answers, a closed port and a silent one."""

from __future__ import annotations

import socket
import threading
from typing import TYPE_CHECKING

import pytest

from src.udp_scanner import (
    MAYBE,
    OPEN,
    UdpPort,
    decode_udp_ports,
    encode_udp_ports,
    merge_udp_ports,
    probe_udp_port,
    scan_host_udp_ports,
)

if TYPE_CHECKING:
    from collections.abc import Generator


@pytest.fixture
def echo() -> Generator[int]:
    """A UDP service that answers every datagram."""
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    server.settimeout(5)

    def serve() -> None:
        try:
            while True:
                data, peer = server.recvfrom(2048)
                server.sendto(data, peer)
        except OSError:
            return

    threading.Thread(target=serve, daemon=True).start()
    yield server.getsockname()[1]
    server.close()


@pytest.fixture
def silent() -> Generator[int]:
    """A bound UDP socket that never answers: the port is open, the service says nothing."""
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    yield server.getsockname()[1]
    server.close()


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def test_an_answer_is_open_a_refusal_closed_and_silence_open_or_filtered(echo: int, silent: int) -> None:
    assert probe_udp_port("127.0.0.1", echo, 1.0) == OPEN
    assert probe_udp_port("127.0.0.1", free_port(), 1.0) == "closed"
    assert probe_udp_port("127.0.0.1", silent, 0.2, retries=1) == MAYBE


def test_a_scan_lists_answers_and_silent_ports_of_a_short_list(echo: int, silent: int) -> None:
    found = scan_host_udp_ports("127.0.0.1", [echo, silent, free_port()], timeout=0.2, retries=0)
    assert {(port.port, port.state) for port in found} == {(echo, OPEN), (silent, MAYBE)}


def test_a_long_list_lists_silent_ports_only_when_there_are_few() -> None:
    quiet = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(25)]
    try:
        for sock in quiet:
            sock.bind(("127.0.0.1", 0))
        ports = [sock.getsockname()[1] for sock in quiet]
        assert scan_host_udp_ports("127.0.0.1", ports, timeout=0.1, retries=0, max_workers=25) == []
    finally:
        for sock in quiet:
            sock.close()


def test_ports_are_encoded_decoded_and_merged() -> None:
    ports = [UdpPort(53, "dns"), UdpPort(5353, "mdns", MAYBE)]
    text = encode_udp_ports(ports)
    assert text == "53/dns,5353/mdns?"
    assert decode_udp_ports(text) == ports
    assert decode_udp_ports(None) == [] and decode_udp_ports("x/y,,") == []
    merged = merge_udp_ports(text, [UdpPort(5353, "mdns"), UdpPort(123, "ntp")])
    assert [(p.port, p.state) for p in merged] == [(53, OPEN), (123, OPEN), (5353, OPEN)]
    assert UdpPort(5353, "mdns", MAYBE).label == "5353/mdns (silent)"
