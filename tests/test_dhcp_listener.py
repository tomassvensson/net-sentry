"""Tests for the passive DHCP request listener (src/dhcp_listener.py)."""

from __future__ import annotations

import errno
import ipaddress
import socket
import struct
import time
from datetime import UTC, datetime, timedelta

import pytest

from src.categorizer import CATEGORY_COMPUTER, CATEGORY_MOBILE, CATEGORY_NETWORK, CATEGORY_PRINTER
from src.dhcp_listener import (
    DHCP_SIGNATURES,
    DhcpListener,
    DhcpObservation,
    _linux_interface,
    dhcp_evidence,
    parse_dhcp_packet,
)

MAC = "aa:bb:cc:dd:ee:01"
NOW = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)

APPLE_PRL = (1, 121, 3, 6, 15, 108, 114, 119, 252, 95, 44, 46)
WIN10_PRL = (1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252)


def build_packet(
    mac: str = MAC,
    *,
    op: int = 1,
    htype: int = 1,
    hlen: int = 6,
    ciaddr: str = "0.0.0.0",
    message_type: int | None = 3,
    hostname: str | bytes | None = None,
    vendor_class: str | None = None,
    prl: tuple[int, ...] = (),
    requested_ip: str | None = None,
    fqdn: bytes | None = None,
    extra: bytes = b"",
    cookie: bytes = b"\x63\x82\x53\x63",
    end: bool = True,
) -> bytes:
    """A DHCP client request as it appears on the wire."""
    chaddr = bytes.fromhex(mac.replace(":", "")) + b"\x00" * 10
    header = struct.pack(
        "!BBBBIHH4s4s4s4s16s64s128s",
        op, htype, hlen, 0, 0x12345678, 0, 0x8000,
        ipaddress.IPv4Address(ciaddr).packed, b"\x00" * 4, b"\x00" * 4, b"\x00" * 4,
        chaddr, b"\x00" * 64, b"\x00" * 128,
    )  # fmt: skip
    options = b""
    if message_type is not None:
        options += bytes([53, 1, message_type])
    if requested_ip:
        options += bytes([50, 4]) + ipaddress.IPv4Address(requested_ip).packed
    if hostname is not None:
        raw = hostname.encode() if isinstance(hostname, str) else hostname
        options += bytes([12, len(raw)]) + raw
    if vendor_class is not None:
        raw = vendor_class.encode()
        options += bytes([60, len(raw)]) + raw
    if prl:
        options += bytes([55, len(prl), *prl])
    if fqdn is not None:
        options += bytes([81, len(fqdn)]) + fqdn
    return header + cookie + options + extra + (b"\xff" if end else b"")


def obs(**kwargs: object) -> DhcpObservation:
    """A DhcpObservation with defaults."""
    values: dict[str, object] = {"mac": "AA:BB:CC:DD:EE:01", "message_type": 3, "seen_at": NOW}
    values.update(kwargs)
    return DhcpObservation(**values)  # type: ignore[arg-type]


# --- parsing ---------------------------------------------------------------------------------------------


class TestParse:
    def test_round_trip(self) -> None:
        data = build_packet(
            hostname="Toms-iPhone", vendor_class="android-dhcp-14", prl=APPLE_PRL, requested_ip="192.168.1.23"
        )
        result = parse_dhcp_packet(data, NOW)
        assert result == DhcpObservation(
            mac="AA:BB:CC:DD:EE:01",
            message_type=3,
            hostname="Toms-iPhone",
            vendor_class="android-dhcp-14",
            client_fqdn=None,
            param_request_list=APPLE_PRL,
            requested_ip="192.168.1.23",
            seen_at=NOW,
        )

    def test_discover_without_options(self) -> None:
        result = parse_dhcp_packet(build_packet(message_type=1))
        assert result is not None
        assert result.message_type == 1
        assert result.hostname is None and result.param_request_list == ()
        assert result.seen_at is not None and result.seen_at.tzinfo is not None

    def test_ciaddr_used_when_no_requested_ip(self) -> None:
        result = parse_dhcp_packet(build_packet(ciaddr="10.0.0.5"))
        assert result is not None and result.requested_ip == "10.0.0.5"

    def test_requested_ip_preferred_over_ciaddr(self) -> None:
        result = parse_dhcp_packet(build_packet(ciaddr="10.0.0.5", requested_ip="10.0.0.6"))
        assert result is not None and result.requested_ip == "10.0.0.6"

    def test_plain_bootp_has_no_message_type(self) -> None:
        result = parse_dhcp_packet(build_packet(message_type=None, hostname="old"))
        assert result is not None and result.message_type is None and result.hostname == "old"

    def test_pad_options_and_missing_end(self) -> None:
        data = build_packet(extra=b"\x00\x00\x00", end=False, hostname="pc")
        result = parse_dhcp_packet(data)
        assert result is not None and result.hostname == "pc"

    def test_options_after_end_ignored(self) -> None:
        data = build_packet(hostname="first") + bytes([12, 3]) + b"bad"
        result = parse_dhcp_packet(data)
        assert result is not None and result.hostname == "first"

    def test_fqdn_ascii(self) -> None:
        result = parse_dhcp_packet(build_packet(fqdn=b"\x00\x00\x00laptop.example.com"))
        assert result is not None and result.client_fqdn == "laptop.example.com"

    def test_fqdn_wire_format(self) -> None:
        result = parse_dhcp_packet(build_packet(fqdn=b"\x05\x00\x00\x06laptop\x04home\x00"))
        assert result is not None and result.client_fqdn == "laptop.home"

    def test_fqdn_too_short(self) -> None:
        result = parse_dhcp_packet(build_packet(fqdn=b"\x00\x00"))
        assert result is not None and result.client_fqdn is None

    def test_text_cleaned(self) -> None:
        result = parse_dhcp_packet(build_packet(hostname=b"  ev\x00il\x1b[31m\xff-pc\n "))
        assert result is not None and result.hostname == "evil[31m-pc"

    def test_utf8_hostname(self) -> None:
        result = parse_dhcp_packet(build_packet(hostname="Jürgens-MacBook"))
        assert result is not None and result.hostname == "Jürgens-MacBook"

    def test_text_capped(self) -> None:
        result = parse_dhcp_packet(build_packet(hostname="x" * 255))
        assert result is not None and result.hostname is not None and len(result.hostname) == 128

    def test_blank_hostname_is_none(self) -> None:
        result = parse_dhcp_packet(build_packet(hostname="  "))
        assert result is not None and result.hostname is None

    def test_split_option_concatenated(self) -> None:
        extra = bytes([12, 3]) + b"abc" + bytes([12, 3]) + b"def"
        result = parse_dhcp_packet(build_packet(extra=extra))
        assert result is not None and result.hostname == "abcdef"

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"op": 2},  # BOOTREPLY (server answer)
            {"htype": 6},  # not Ethernet
            {"hlen": 8},
            {"mac": "00:00:00:00:00:00"},
            {"mac": "ff:ff:ff:ff:ff:ff"},
            {"cookie": b"\x00\x00\x00\x00"},
        ],
    )
    def test_rejected(self, kwargs: dict[str, object]) -> None:
        assert parse_dhcp_packet(build_packet(**kwargs)) is None  # type: ignore[arg-type]

    @pytest.mark.parametrize("length", [0, 1, 100, 235, 236, 239])
    def test_truncated_header(self, length: int) -> None:
        assert parse_dhcp_packet(build_packet()[:length]) is None

    def test_oversized_packet(self) -> None:
        assert parse_dhcp_packet(build_packet(extra=b"\x00" * 5000)) is None

    def test_option_overflow_stops_parsing(self) -> None:
        # hostname claims 200 bytes but only 5 follow: the option is dropped, earlier ones are kept.
        data = build_packet(end=False, vendor_class="MSFT 5.0") + bytes([12, 200]) + b"short"
        result = parse_dhcp_packet(data)
        assert result is not None
        assert result.vendor_class == "MSFT 5.0" and result.hostname is None

    def test_option_code_without_length(self) -> None:
        result = parse_dhcp_packet(build_packet(end=False, hostname="pc") + b"\x0c")
        assert result is not None and result.hostname == "pc"

    def test_bad_message_type_length(self) -> None:
        result = parse_dhcp_packet(build_packet(message_type=None, extra=bytes([53, 2, 1, 1])))
        assert result is not None and result.message_type is None

    def test_bad_requested_ip_length(self) -> None:
        result = parse_dhcp_packet(build_packet(extra=bytes([50, 3, 1, 2, 3])))
        assert result is not None and result.requested_ip is None

    def test_random_garbage_never_raises(self) -> None:
        import random

        rng = random.Random(1234)
        base = build_packet(hostname="pc", prl=WIN10_PRL)
        for _ in range(2000):
            data = bytearray(base)
            for _ in range(rng.randint(1, 20)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            parse_dhcp_packet(bytes(data[: rng.randint(0, len(data))]))
            parse_dhcp_packet(bytes(rng.randrange(256) for _ in range(rng.randint(0, 400))))


# --- fingerprints and evidence ---------------------------------------------------------------------------


class TestSignatures:
    @pytest.mark.parametrize(
        ("vendor_class", "os", "category"),
        [
            ("android-dhcp-14", "Android 14", CATEGORY_MOBILE),
            ("android-dhcp-9", "Android 9", CATEGORY_MOBILE),
            ("ANDROID-DHCP-13", "Android 13", CATEGORY_MOBILE),
            ("MSFT 5.0", "Windows", CATEGORY_COMPUTER),
            ("MSFT 98", "Windows 98/ME", None),
            ("dhcpcd-9.4.1:Linux-6.1.21-v8+:aarch64:BCM2835", "Linux (dhcpcd)", None),
            ("udhcp 1.36.1", "Embedded Linux (BusyBox)", None),
            ("udhcpc", "Embedded Linux (BusyBox)", None),
            ("ubnt", "Ubiquiti firmware", CATEGORY_NETWORK),
            ("Hewlett-Packard JetDirect", None, CATEGORY_PRINTER),
        ],
    )
    def test_vendor_class(self, vendor_class: str, os: str | None, category: str | None) -> None:
        ev = dhcp_evidence(obs(vendor_class=vendor_class))
        assert ev is not None
        assert ev.source == "dhcp"
        assert ev.os == os
        assert ev.category == category
        assert ev.detail is not None and vendor_class in ev.detail
        assert "fingerprint" not in ev.detail

    def test_vendor_class_beats_option_list(self) -> None:
        ev = dhcp_evidence(obs(vendor_class="MSFT 5.0", param_request_list=APPLE_PRL))
        assert ev is not None and ev.os == "Windows"

    @pytest.mark.parametrize(
        "prl",
        [
            (1, 121, 3, 6, 15, 119, 252),  # older iOS / macOS
            (1, 121, 3, 6, 15, 119, 252, 95, 44, 46),  # macOS
            (1, 121, 3, 6, 15, 114, 119, 252),
            (1, 121, 3, 6, 15, 108, 119, 252),
            APPLE_PRL,  # iOS 16+
        ],
    )
    def test_apple(self, prl: tuple[int, ...]) -> None:
        ev = dhcp_evidence(obs(param_request_list=prl))
        assert ev is not None
        assert ev.os == "Apple (iOS/iPadOS/macOS)"
        assert ev.vendor == "Apple"
        assert ev.category is None  # can't tell an iPhone from a Mac
        assert ev.detail == "DHCP fingerprint: Apple-style option list"

    def test_windows_10(self) -> None:
        ev = dhcp_evidence(obs(param_request_list=WIN10_PRL))
        assert ev is not None and ev.os == "Windows" and ev.category == CATEGORY_COMPUTER
        assert ev.detail is not None and ev.detail.startswith("DHCP fingerprint")

    def test_windows_7(self) -> None:
        ev = dhcp_evidence(obs(param_request_list=(1, 15, 3, 6, 44, 46, 47, 31, 33, 121, 249, 43, 252)))
        assert ev is not None and ev.os == "Windows"

    def test_dhclient(self) -> None:
        ev = dhcp_evidence(obs(param_request_list=(1, 28, 2, 3, 15, 6, 119, 12, 44, 47, 26, 121, 42)))
        assert ev is not None and ev.os == "Linux" and ev.category is None

    def test_systemd_networkd(self) -> None:
        ev = dhcp_evidence(obs(param_request_list=(1, 3, 6, 12, 15, 28, 42, 119, 121)))
        assert ev is not None and ev.os == "Linux"

    @pytest.mark.parametrize(
        "prl",
        [
            (1, 3, 6),  # too generic (many embedded clients)
            (1, 121, 3, 6, 15, 119),  # Apple prefix but not the full signature
            WIN10_PRL[:-1],
        ],
    )
    def test_unknown_option_lists(self, prl: tuple[int, ...]) -> None:
        assert dhcp_evidence(obs(param_request_list=prl)) is None

    def test_unknown_vendor_class_only_detail(self) -> None:
        # No name, no OS: nothing to report.
        assert dhcp_evidence(obs(vendor_class="SomeVendor 1.0")) is None
        ev = dhcp_evidence(obs(vendor_class="SomeVendor 1.0", hostname="gadget"))
        assert ev is not None and ev.os is None
        assert ev.detail == "host name 'gadget'; DHCP vendor class 'SomeVendor 1.0'"

    def test_every_rule_has_one_matcher(self) -> None:
        for rule in DHCP_SIGNATURES:
            assert (rule.vendor_class is None) != (rule.prl_pattern is None), rule.label


class TestNames:
    def test_hostname(self) -> None:
        ev = dhcp_evidence(obs(hostname="Toms-iPhone"))
        assert ev is not None and ev.name == "Toms-iPhone" and ev.os is None
        assert ev.detail == "host name 'Toms-iPhone'"

    def test_fqdn_first_label(self) -> None:
        ev = dhcp_evidence(obs(client_fqdn="laptop.example.com"))
        assert ev is not None and ev.name == "laptop"

    def test_hostname_preferred_over_fqdn(self) -> None:
        ev = dhcp_evidence(obs(hostname="desk", client_fqdn="laptop.example.com"))
        assert ev is not None and ev.name == "desk"

    def test_useless_hostname_falls_back_to_fqdn(self) -> None:
        ev = dhcp_evidence(obs(hostname="localhost", client_fqdn="laptop.example.com"))
        assert ev is not None and ev.name == "laptop"

    @pytest.mark.parametrize(
        "name",
        ["", "localhost", "LOCALHOST", "unknown", "(none)", "aabbccddeeff", "AA-BB-CC-DD-EE-FF", "aa:bb:cc:dd:ee:ff"],
    )
    def test_useless_names(self, name: str) -> None:
        assert dhcp_evidence(obs(hostname=name)) is None

    def test_android_default_hostname_gives_os_not_name(self) -> None:
        ev = dhcp_evidence(obs(hostname="android-3f2a9c1b7d6e5f40"))
        assert ev is not None
        assert ev.name is None
        assert ev.os == "Android" and ev.category == CATEGORY_MOBILE
        assert ev.detail == "default Android host name"

    def test_android_hostname_refines_dhcpcd(self) -> None:
        ev = dhcp_evidence(obs(hostname="android-3f2a9c1b7d6e5f40", vendor_class="dhcpcd-5.5.6"))
        assert ev is not None and ev.os == "Android"

    def test_android_hostname_keeps_versioned_android(self) -> None:
        ev = dhcp_evidence(obs(hostname="android-3f2a9c1b7d6e5f40", vendor_class="android-dhcp-11"))
        assert ev is not None and ev.os == "Android 11"

    def test_named_android_kept(self) -> None:
        ev = dhcp_evidence(obs(hostname="Galaxy-S23", vendor_class="android-dhcp-14"))
        assert ev is not None and ev.name == "Galaxy-S23" and ev.os == "Android 14"


# --- listener --------------------------------------------------------------------------------------------


class Clock:
    """Settable clock."""

    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> datetime:
        return self.now


def _mac(index: int) -> str:
    return f"02:00:00:00:{index // 256:02x}:{index % 256:02x}"


class TestListenerStorage:
    def test_feed_and_snapshot(self) -> None:
        listener = DhcpListener()
        assert listener.feed(build_packet(hostname="pc")) is not None
        snap = listener.snapshot()
        assert list(snap) == ["AA:BB:CC:DD:EE:01"]
        assert snap["AA:BB:CC:DD:EE:01"].hostname == "pc"
        assert listener.snapshot() == snap  # snapshot does not clear

    def test_latest_wins(self) -> None:
        listener = DhcpListener()
        listener.feed(build_packet(hostname="old"))
        listener.feed(build_packet(hostname="new"))
        assert listener.snapshot()["AA:BB:CC:DD:EE:01"].hostname == "new"

    @pytest.mark.parametrize("message_type", [2, 4, 5, 6, 7])  # OFFER, DECLINE, ACK, NAK, RELEASE
    def test_uninformative_message_types_ignored(self, message_type: int) -> None:
        listener = DhcpListener()
        listener.feed(build_packet(hostname="pc"))
        assert listener.feed(build_packet(message_type=message_type)) is None
        assert listener.snapshot()["AA:BB:CC:DD:EE:01"].hostname == "pc"

    def test_garbage_ignored(self) -> None:
        listener = DhcpListener()
        assert listener.feed(b"\x01\x02") is None
        assert listener.snapshot() == {}

    def test_bounded(self) -> None:
        listener = DhcpListener(max_entries=3)
        for index in range(5):
            listener.feed(build_packet(_mac(index)))
        assert list(listener.snapshot()) == [_mac(i).upper() for i in (2, 3, 4)]

    def test_refresh_moves_to_end(self) -> None:
        listener = DhcpListener(max_entries=2)
        listener.feed(build_packet(_mac(0)))
        listener.feed(build_packet(_mac(1)))
        listener.feed(build_packet(_mac(0)))  # refreshed: now newest
        listener.feed(build_packet(_mac(2)))
        assert set(listener.snapshot()) == {_mac(0).upper(), _mac(2).upper()}

    def test_expiry(self) -> None:
        clock = Clock()
        listener = DhcpListener(clock=clock, max_age=timedelta(hours=24))
        listener.feed(build_packet(_mac(0)))
        clock.now += timedelta(hours=20)
        listener.feed(build_packet(_mac(1)))
        clock.now += timedelta(hours=5)
        assert list(listener.snapshot()) == [_mac(1).upper()]
        clock.now += timedelta(hours=20)
        assert listener.snapshot() == {}


class TestListenerSocket:
    def test_receives_packet_on_ephemeral_port(self) -> None:
        listener = DhcpListener(port=0, bind_address="127.0.0.1", poll_interval=0.05)
        assert listener.start() is True
        try:
            assert listener.error is None and listener.running
            address = listener.address
            assert address is not None
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                sender.sendto(build_packet(hostname="sent", vendor_class="MSFT 5.0"), address)
            deadline = time.monotonic() + 5
            while not listener.snapshot() and time.monotonic() < deadline:
                time.sleep(0.01)
            snap = listener.snapshot()
            assert snap["AA:BB:CC:DD:EE:01"].hostname == "sent"
            assert listener.start() is True  # second start is a no-op
            assert listener.address == address
        finally:
            listener.stop()
        assert not listener.running and listener.address is None

    def test_stop_is_prompt(self) -> None:
        listener = DhcpListener(port=0, bind_address="127.0.0.1", poll_interval=0.05)
        assert listener.start()
        started = time.monotonic()
        listener.stop()
        assert time.monotonic() - started < 1
        listener.stop()  # idempotent

    def test_restart_after_stop(self) -> None:
        listener = DhcpListener(port=0, bind_address="127.0.0.1", poll_interval=0.05)
        assert listener.start()
        listener.stop()
        assert listener.start()
        listener.stop()

    def test_port_in_use(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as holder:
            holder.bind(("127.0.0.1", 0))
            port = holder.getsockname()[1]
            listener = DhcpListener(port=port, bind_address="127.0.0.1")
            assert listener.start() is False
        assert listener.error is not None and "port 67 in use" in listener.error
        assert not listener.running


class FailingSocket:
    """Socket stand-in whose bind() raises."""

    def __init__(self, exc: OSError) -> None:
        self.exc = exc
        self.closed = False

    def setsockopt(self, *args: object) -> None:
        pass

    def settimeout(self, value: float) -> None:
        pass

    def bind(self, address: tuple[str, int]) -> None:
        raise self.exc

    def close(self) -> None:
        self.closed = True


class TestListenerErrors:
    @pytest.mark.parametrize(
        "exc",
        [PermissionError(errno.EACCES, "Permission denied"), OSError(errno.EACCES, "Permission denied")],
    )
    def test_permission(self, exc: OSError, caplog: pytest.LogCaptureFixture) -> None:
        fake = FailingSocket(exc)
        listener = DhcpListener(socket_factory=lambda: fake)  # type: ignore[arg-type, return-value]
        with caplog.at_level("WARNING"):
            assert listener.start() is False
        assert listener.error is not None
        assert "CAP_NET_BIND_SERVICE" in listener.error and "setcap cap_net_bind_service=+ep" in listener.error
        assert fake.closed
        assert len([r for r in caplog.records if r.levelname == "WARNING"]) == 1

    def test_address_in_use(self) -> None:
        fake = FailingSocket(OSError(errno.EADDRINUSE, "Address already in use"))
        listener = DhcpListener(socket_factory=lambda: fake)  # type: ignore[arg-type, return-value]
        assert listener.start() is False
        assert listener.error is not None
        assert "port 67 in use" in listener.error and "identification.dhcp_listen" in listener.error

    def test_windows_address_in_use(self) -> None:
        exc = OSError(errno.EADDRINUSE, "in use")
        exc.winerror = 10048  # type: ignore[attr-defined]
        listener = DhcpListener(socket_factory=lambda: FailingSocket(exc))  # type: ignore[arg-type, return-value]
        assert listener.start() is False
        assert listener.error is not None and "port 67 in use" in listener.error

    def test_other_error(self) -> None:
        fake = FailingSocket(OSError(errno.EADDRNOTAVAIL, "Cannot assign requested address"))
        listener = DhcpListener(socket_factory=lambda: fake)  # type: ignore[arg-type, return-value]
        assert listener.start() is False
        assert listener.error is not None and "Cannot assign requested address" in listener.error

    def test_socket_creation_failure(self) -> None:
        def factory() -> socket.socket:
            raise OSError(errno.EAFNOSUPPORT, "no IPv4")

        listener = DhcpListener(socket_factory=factory)
        assert listener.start() is False
        assert listener.error is not None and "no IPv4" in listener.error


def test_listener_scope() -> None:
    routes = """vpn0 00000000 0 0000 0 0 1 00000000
wlan0 00000000 0 0003 0 0 600 00000000
eth0 00000000 0 0003 0 0 100 00000000"""
    assert _linux_interface(routes) == "eth0"
    with pytest.raises(OSError, match="No active"):
        _linux_interface("")
    with pytest.raises(ValueError, match="specific"):
        DhcpListener(bind_address="0.0.0.0")
