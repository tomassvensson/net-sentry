"""Passive DHCP request listener: identify devices from the DHCP requests they broadcast.

A device joining the network (or renewing its lease) broadcasts DHCPDISCOVER/DHCPREQUEST packets to UDP
port 67. Those packets carry the device's real hardware address (``chaddr``) plus details that identify it
even when the MAC address is private/randomized and has no manufacturer prefix:

- option 12 (host name) and option 81 (client FQDN): the device's name, e.g. ``Toms-iPhone``;
- option 60 (vendor class identifier): the DHCP client, e.g. ``android-dhcp-14`` or ``MSFT 5.0``;
- option 55 (parameter request list): which options the client asks for, in which order. The list is fixed
  per DHCP client implementation, so it works as a fingerprint of the operating system.

The listener only receives packets; it never sends anything and does not interfere with the DHCP server.
It needs to bind UDP port 67, which requires root/``CAP_NET_BIND_SERVICE`` on Linux and fails when a DHCP
server runs on the same machine (see :attr:`DhcpListener.error`).

The ISC lease-file reader lives in :mod:`src.dhcp_scanner`; this module is independent of it.
"""

from __future__ import annotations

import errno
import ipaddress
import logging
import re
import socket
import sys
import threading
from collections import OrderedDict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING

from src.categorizer import CATEGORY_COMPUTER, CATEGORY_MOBILE, CATEGORY_NETWORK, CATEGORY_PRINTER
from src.identity import Evidence
from src.oui_lookup import normalize_mac

if TYPE_CHECKING:
    from collections.abc import Callable

logger = logging.getLogger(__name__)

DHCP_SERVER_PORT = 67
MAGIC_COOKIE = b"\x63\x82\x53\x63"
_BOOTP_HEADER_LEN = 236  # fixed BOOTP header up to (not including) the magic cookie
_BOOTREQUEST = 1
_HTYPE_ETHERNET = 1
_MAX_PACKET = 4096  # DHCP packets are normally < 600 bytes; jumbo frames are still well below this
_MAX_SERVERS = 64
_MAX_TEXT = 128  # cap for device-reported strings (hostnames are <= 63 per label, <= 253 total)

# Option codes used here.
OPT_PAD = 0
OPT_HOSTNAME = 12
OPT_REQUESTED_IP = 50
OPT_MESSAGE_TYPE = 53
OPT_SERVER_ID = 54
OPT_PARAM_REQUEST_LIST = 55
OPT_VENDOR_CLASS = 60
OPT_CLIENT_FQDN = 81
OPT_END = 255

# DHCP message types (option 53) worth keeping: they describe the client. DECLINE/RELEASE carry little
# beyond the MAC and would overwrite a richer DISCOVER/REQUEST.
DHCPDISCOVER = 1
DHCPREQUEST = 3
DHCPINFORM = 8
_USEFUL_MESSAGE_TYPES = frozenset({DHCPDISCOVER, DHCPREQUEST, DHCPINFORM})


@dataclass(frozen=True)
class DhcpObservation:
    """What one DHCP request said about its sender. Text fields are cleaned, untrusted device input."""

    mac: str  # normalized "AA:BB:CC:DD:EE:FF", from chaddr
    message_type: int | None = None  # option 53; None for plain BOOTP
    hostname: str | None = None  # option 12
    vendor_class: str | None = None  # option 60
    client_fqdn: str | None = None  # option 81, name part only
    param_request_list: tuple[int, ...] = ()  # option 55, in the order the client sent it
    requested_ip: str | None = None  # option 50, else ciaddr when non-zero
    seen_at: datetime | None = None  # UTC
    server_id: str | None = None  # option 54: the DHCP server the client chose


# ---------------------------------------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------------------------------------

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _clean_text(raw: bytes) -> str | None:
    """Decode device-supplied bytes as UTF-8 (with replacement), drop control characters, trim and cap."""
    text = raw.decode("utf-8", errors="replace").replace("�", "")
    text = _CONTROL_CHARS_RE.sub("", text)
    text = "".join(ch for ch in text if ch.isprintable()).strip()
    return text[:_MAX_TEXT] or None


def _parse_options(data: bytes, start: int) -> dict[int, bytes]:
    """Parse the TLV option area; stops at END or at the first option that would run past the packet.

    Repeated options are concatenated (RFC 3396 long-option encoding). Option 52 (overload: options in the
    ``sname``/``file`` fields) is ignored — clients practically never use it in requests.
    """
    options: dict[int, bytes] = {}
    pos = start
    end = len(data)
    while pos < end:
        code = data[pos]
        if code == OPT_PAD:
            pos += 1
            continue
        if code == OPT_END:
            break
        if pos + 1 >= end:
            break  # truncated: code without length
        length = data[pos + 1]
        value_start = pos + 2
        value_end = value_start + length
        if value_end > end:
            break  # truncated: value runs past the packet
        options[code] = options.get(code, b"") + data[value_start:value_end]
        pos = value_end
    return options


def _parse_fqdn(value: bytes) -> str | None:
    """Name part of option 81: flags, two (deprecated) rcode bytes, then the name.

    With the E flag (0x04) the name is in DNS wire format (length-prefixed labels), otherwise plain ASCII.
    """
    if len(value) < 4:
        return None
    flags, name = value[0], value[3:]
    if not flags & 0x04:
        return _clean_text(name)
    labels: list[str] = []
    pos = 0
    while pos < len(name):
        length = name[pos]
        if length == 0 or length > 63:  # root label, or a compression pointer (not allowed here)
            break
        label = _clean_text(name[pos + 1 : pos + 1 + length])
        if label:
            labels.append(label)
        pos += 1 + length
    return _clean_text(".".join(labels).encode()) if labels else None


def _ipv4(raw: bytes) -> str | None:
    """Dotted IPv4 address from 4 bytes; None for 0.0.0.0 or a wrong length."""
    if len(raw) != 4 or raw == b"\x00\x00\x00\x00":
        return None
    return str(ipaddress.IPv4Address(raw))


def parse_dhcp_packet(data: bytes, now: datetime | None = None) -> DhcpObservation | None:
    """Parse a BOOTP/DHCP client request; None for anything else or anything malformed. Never raises.

    Only BOOTREQUESTs (op=1) from Ethernet-style hardware addresses (htype=1, hlen=6) are accepted, since
    the MAC address is what ties the observation to a device.
    """
    try:
        return _parse(data, now)
    except Exception:  # defensive: input is hostile network data
        logger.debug("Unparseable DHCP packet (%d bytes)", len(data), exc_info=True)
        return None


def _parse(data: bytes, now: datetime | None) -> DhcpObservation | None:
    if len(data) < _BOOTP_HEADER_LEN + len(MAGIC_COOKIE) or len(data) > _MAX_PACKET:
        return None
    op, htype, hlen = data[0], data[1], data[2]
    if op != _BOOTREQUEST or htype != _HTYPE_ETHERNET or hlen != 6:
        return None
    chaddr = data[28:34]
    if chaddr in (b"\x00" * 6, b"\xff" * 6):
        return None
    if data[_BOOTP_HEADER_LEN : _BOOTP_HEADER_LEN + 4] != MAGIC_COOKIE:
        return None
    mac = normalize_mac(chaddr.hex())
    ciaddr = _ipv4(data[12:16])
    options = _parse_options(data, _BOOTP_HEADER_LEN + 4)

    message_type = options[OPT_MESSAGE_TYPE][0] if len(options.get(OPT_MESSAGE_TYPE, b"")) == 1 else None
    hostname = _clean_text(options[OPT_HOSTNAME]) if OPT_HOSTNAME in options else None
    vendor_class = _clean_text(options[OPT_VENDOR_CLASS]) if OPT_VENDOR_CLASS in options else None
    client_fqdn = _parse_fqdn(options[OPT_CLIENT_FQDN]) if OPT_CLIENT_FQDN in options else None
    prl = tuple(options.get(OPT_PARAM_REQUEST_LIST, b""))
    requested_ip = _ipv4(options.get(OPT_REQUESTED_IP, b"")) or ciaddr
    return DhcpObservation(
        mac=mac,
        message_type=message_type,
        hostname=hostname,
        vendor_class=vendor_class,
        client_fqdn=client_fqdn,
        param_request_list=prl,
        requested_ip=requested_ip,
        seen_at=(now or datetime.now(UTC)).astimezone(UTC),
        server_id=_ipv4(options.get(OPT_SERVER_ID, b"")),
    )


# ---------------------------------------------------------------------------------------------------------
# Fingerprints
# ---------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class DhcpSignature:
    """One fingerprint rule. Exactly one of ``vendor_class`` / ``prl_pattern`` is set.

    - ``vendor_class``: regex matched (case-insensitively, ``re.match``) against option 60. Named groups
      can be used in ``os`` via ``str.format``, e.g. ``"Android {version}"``.
    - ``prl_pattern``: regex matched (``re.fullmatch``) against option 55 rendered as comma-separated decimal
      codes, e.g. ``"1,121,3,6,15,119,252"``.
    - ``heuristic``: True when the rule is an inference from the option list rather than the client naming
      itself; such rules say so in the evidence ``detail``.
    """

    label: str  # short description used in ``detail``
    os: str | None = None
    vendor: str | None = None
    category: str | None = None
    vendor_class: str | None = None
    prl_pattern: str | None = None
    heuristic: bool = False


# The signature table. Rules are tried in order; the first match wins. Vendor-class rules come first because
# a client naming itself is more reliable than an option-list fingerprint. To extend: add a DhcpSignature
# and a test in tests/test_dhcp_listener.py. Only add rules backed by real captures (e.g. fingerbank.org).
#
# Confidence:
#   high   - the client names itself (vendor class) in a format specific to that OS.
#   medium - option-list fingerprint shared by all versions of one client implementation.
DHCP_SIGNATURES: tuple[DhcpSignature, ...] = (
    # --- Vendor class identifier (option 60) -------------------------------------------------------------
    # high: Android's own DHCP client (Android 5+) sends "android-dhcp-<release>", e.g. "android-dhcp-14".
    DhcpSignature(
        label="Android DHCP client",
        vendor_class=r"android-dhcp-(?P<version>\d+(?:\.\d+)*)\s*$",
        os="Android {version}",
        category=CATEGORY_MOBILE,
    ),
    # high: Windows 2000 and later send "MSFT 5.0" (the number is not the Windows version).
    DhcpSignature(label="Windows DHCP client", vendor_class=r"MSFT 5\.0", os="Windows", category=CATEGORY_COMPUTER),
    # high: Windows 98/ME.
    DhcpSignature(label="Windows 98/ME DHCP client", vendor_class=r"MSFT 98", os="Windows 98/ME"),
    # high: dhcpcd ("dhcpcd-<ver>:<kernel>-<release>:<arch>:<platform>"), e.g. Raspberry Pi OS, Arch, Gentoo.
    # Android 4.x also used dhcpcd; its "android-<hex>" hostname is handled separately below.
    DhcpSignature(label="dhcpcd client", vendor_class=r"dhcpcd[-:]", os="Linux (dhcpcd)"),
    # high: BusyBox udhcpc ("udhcp 1.36.1"): routers, cameras, set-top boxes and other embedded Linux.
    DhcpSignature(label="BusyBox udhcpc client", vendor_class=r"udhcpc?\b", os="Embedded Linux (BusyBox)"),
    # high: Ubiquiti UniFi/airMAX devices send "ubnt".
    DhcpSignature(
        label="Ubiquiti device",
        vendor_class=r"ubnt\b",
        os="Ubiquiti firmware",
        vendor="Ubiquiti",
        category=CATEGORY_NETWORK,
    ),
    # medium: HP printers with a JetDirect network stack send "Hewlett-Packard JetDirect".
    DhcpSignature(
        label="HP JetDirect",
        vendor_class=r"Hewlett-Packard JetDirect",
        vendor="HP",
        category=CATEGORY_PRINTER,
    ),
    # --- Parameter request list (option 55), used when no vendor class matched ---------------------------
    # medium: Apple's DHCP client (iOS, iPadOS, macOS, watchOS, tvOS) starts with 1,121,3,6,15, then
    # optionally 108 (IPv6-only preferred, iOS 15+/macOS 13+) and 114 (captive portal URL), then 119,252;
    # newer versions append 95,44,46. The same client runs on phones and Macs, so no category.
    DhcpSignature(
        label="Apple-style option list",
        prl_pattern=r"1,121,3,6,15,(?:108,)?(?:114,)?119,252(?:,\d+)*",
        os="Apple (iOS/iPadOS/macOS)",
        vendor="Apple",
        heuristic=True,
    ),
    # medium: Windows 8/10/11 (normally also send "MSFT 5.0", so this matters only when option 60 is absent).
    DhcpSignature(
        label="Windows-style option list",
        prl_pattern=r"1,3,6,15,31,33,43,44,46,47,119,121,249,252",
        os="Windows",
        category=CATEGORY_COMPUTER,
        heuristic=True,
    ),
    # medium: Windows 7 order.
    DhcpSignature(
        label="Windows 7-style option list",
        prl_pattern=r"1,15,3,6,44,46,47,31,33,121,249,43(?:,252)?",
        os="Windows",
        category=CATEGORY_COMPUTER,
        heuristic=True,
    ),
    # medium: ISC dhclient with the Debian/Ubuntu default dhclient.conf request list
    # (subnet-mask, broadcast-address, time-offset, routers, domain-name, domain-name-servers, domain-search,
    # host-name, ...). Used by Debian/Ubuntu ifupdown and NetworkManager's dhclient backend.
    DhcpSignature(
        label="ISC dhclient-style option list",
        prl_pattern=r"1,28,2,3,15,6,119,12(?:,\d+)*",
        os="Linux",
        heuristic=True,
    ),
    # medium: systemd-networkd / NetworkManager internal client (sd-dhcp) order: 1,3,6,12,15,28,... — the
    # remaining codes vary by version and configuration, so only the distinctive start is matched.
    DhcpSignature(
        label="systemd/NetworkManager-style option list",
        prl_pattern=r"1,3,6,12,15,28(?:,\d+)*",
        os="Linux",
        heuristic=True,
    ),
)

# Default Android host names ("android-" + 16 hex digits of the Android ID). Random, so useless as a device
# name, but they do say "Android" (dhcpcd-era Android 4-9 send no android-dhcp vendor class).
_ANDROID_HOSTNAME_RE = re.compile(r"android-[0-9a-f]{8,}", re.IGNORECASE)
# Host names that say nothing about the device.
_USELESS_NAMES = frozenset({"localhost", "localhost.localdomain", "unknown", "none", "(none)", "host", "client"})
_MAC_LIKE_RE = re.compile(r"(?:[0-9a-f]{2}[-:._]?){5}[0-9a-f]{2}", re.IGNORECASE)


def _useful_name(name: str | None) -> str | None:
    """The name if it can identify a device for a person, else None (MAC-like, generic, random ids)."""
    if not name:
        return None
    name = name.strip().strip(".")
    if not name or name.lower() in _USELESS_NAMES:
        return None
    if _MAC_LIKE_RE.fullmatch(name) or _ANDROID_HOSTNAME_RE.fullmatch(name):
        return None
    return name


def _match_signature(obs: DhcpObservation) -> tuple[DhcpSignature, str | None] | None:
    """First matching rule and its formatted OS string."""
    prl = ",".join(str(code) for code in obs.param_request_list)
    for rule in DHCP_SIGNATURES:
        if rule.vendor_class is not None:
            if not obs.vendor_class:
                continue
            match = re.match(rule.vendor_class, obs.vendor_class, re.IGNORECASE)
            if match:
                os_name = rule.os.format(**match.groupdict()) if rule.os else None
                return rule, os_name
        elif rule.prl_pattern is not None and prl and re.fullmatch(rule.prl_pattern, prl):
            return rule, rule.os
    return None


def dhcp_evidence(obs: DhcpObservation) -> Evidence | None:
    """Evidence (source ``"dhcp"``) from one observation; None when it says nothing useful.

    Name: option 12 host name, else the first label of the option 81 FQDN; generic names, MAC-like names
    and Android's random ``android-<hex>`` default names are dropped (the latter still yield OS "Android").
    """
    fqdn_label = obs.client_fqdn.split(".")[0] if obs.client_fqdn else None
    name = _useful_name(obs.hostname) or _useful_name(fqdn_label)

    os_name = vendor = category = None
    details: list[str] = []
    matched = _match_signature(obs)
    if matched:
        rule, os_name = matched
        vendor, category = rule.vendor, rule.category
        if rule.heuristic:
            details.append(f"DHCP fingerprint: {rule.label}")
        else:
            details.append(f"DHCP vendor class '{obs.vendor_class}' ({rule.label})")
    elif obs.vendor_class:
        details.append(f"DHCP vendor class '{obs.vendor_class}'")

    raw_names = (obs.hostname or "", fqdn_label or "")
    if any(_ANDROID_HOSTNAME_RE.fullmatch(raw) for raw in raw_names) and (
        os_name is None or os_name.startswith("Linux")
    ):
        os_name, category = "Android", CATEGORY_MOBILE
        details.append("default Android host name")

    if not (name or os_name or vendor or category):
        return None
    if name:
        details.insert(0, f"host name '{name}'")
    return Evidence(
        source="dhcp",
        name=name,
        os=os_name,
        vendor=vendor,
        category=category,
        detail="; ".join(details) or None,
    )


# ---------------------------------------------------------------------------------------------------------
# Listener
# ---------------------------------------------------------------------------------------------------------

PERMISSION_HINT = (
    "needs root or CAP_NET_BIND_SERVICE (e.g. `sudo setcap cap_net_bind_service=+ep $(readlink -f .venv/bin/python)`)"
)
ADDR_IN_USE_HINT = "port 67 in use — a DHCP server runs on this machine; disable identification.dhcp_listen"
_WSAEACCES = 10013
_WSAEADDRINUSE = 10048


def _describe_bind_error(exc: OSError) -> str:
    """Human-readable reason why binding port 67 failed."""
    code = getattr(exc, "winerror", None) or exc.errno
    if isinstance(exc, PermissionError) or code in (errno.EACCES, errno.EPERM, _WSAEACCES):
        return f"Cannot listen for DHCP requests: {PERMISSION_HINT}"
    if code in (errno.EADDRINUSE, _WSAEADDRINUSE):
        return f"Cannot listen for DHCP requests: {ADDR_IN_USE_HINT}"
    return f"Cannot listen for DHCP requests: {exc}"


def _default_socket() -> socket.socket:
    return socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)


_DHCP_BROADCAST = "255.255.255.255"


def _linux_interface(routes: str) -> str:
    """Choose the lowest-metric active IPv4 default route, or refuse to listen."""
    candidates = []
    for line in routes.splitlines():
        fields = line.split()
        if len(fields) >= 8 and fields[1] == fields[7] == "00000000":
            try:
                if int(fields[3], 16) & 1:
                    candidates.append((int(fields[6]), fields[0]))
            except ValueError:
                continue
    if not candidates:
        raise OSError("No active default interface for DHCP")
    return min(candidates)[1]


class DhcpListener:
    """Background thread receiving DHCP client requests on UDP port 67 and remembering the latest per MAC.

    ``start()`` binds synchronously (so :attr:`error` is set when it returns) and then receives in a daemon
    thread. ``snapshot()`` returns a copy and keeps the entries; entries older than ``max_age`` expire.
    """

    def __init__(
        self,
        *,
        port: int = DHCP_SERVER_PORT,
        bind_address: str = _DHCP_BROADCAST,
        max_entries: int = 4096,
        max_age: timedelta = timedelta(hours=24),
        socket_factory: Callable[[], socket.socket] | None = None,
        clock: Callable[[], datetime] | None = None,
        poll_interval: float = 0.5,
    ) -> None:
        self._port = port
        if ipaddress.IPv4Address(bind_address).is_unspecified:
            raise ValueError("DHCP requires a specific address")
        self._bind_address = bind_address
        self._max_entries = max_entries
        self._max_age = max_age
        self._socket_factory = socket_factory or _default_socket
        self._clock = clock or (lambda: datetime.now(UTC))
        self._poll_interval = poll_interval
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, DhcpObservation] = OrderedDict()
        self._servers: OrderedDict[str, datetime] = OrderedDict()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._error: str | None = None

    @property
    def error(self) -> str | None:
        """Why the listener could not start, or None."""
        return self._error

    @property
    def running(self) -> bool:
        """True while the receive thread is alive."""
        return self._thread is not None and self._thread.is_alive()

    @property
    def address(self) -> tuple[str, int] | None:
        """The bound (host, port), e.g. to find an ephemeral test port; None when not running."""
        sock = self._sock
        if sock is None:
            return None
        try:
            host, port = sock.getsockname()[:2]
        except OSError:
            return None
        return str(host), int(port)

    def start(self) -> bool:
        """Bind and start receiving. Returns True when running; a second call while running is a no-op."""
        if self.running:
            return True
        self._error = None
        sock: socket.socket | None = None
        try:
            sock = self._socket_factory()
            if sys.platform != "win32":
                # On Windows SO_REUSEADDR would let us share port 67 with a DHCP server silently, hiding the
                # conflict and splitting its traffic, so it is only set elsewhere.
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if sys.platform.startswith("linux") and hasattr(socket, "SO_REUSEPORT"):
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                except OSError:
                    logger.debug("SO_REUSEPORT not supported", exc_info=True)
            if sys.platform.startswith("linux") and self._bind_address == _DHCP_BROADCAST:
                # A broadcast bind alone does not constrain the receiving interface.
                interface = _linux_interface(Path("/proc/net/route").read_text(encoding="ascii"))
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode() + b"\0")
            sock.settimeout(self._poll_interval)
            sock.bind((self._bind_address, self._port))
        except OSError as exc:
            if sock is not None:
                sock.close()
            self._error = _describe_bind_error(exc)
            logger.warning("%s", self._error)
            return False
        self._sock = sock
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, args=(sock,), name="dhcp-listener", daemon=True)
        self._thread.start()
        logger.info("Listening for DHCP requests on %s:%d", self._bind_address, self._port)
        return True

    def stop(self, timeout: float | None = None) -> None:
        """Stop the receive thread and close the socket; returns within about one poll interval."""
        self._stop.set()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout if timeout is not None else self._poll_interval * 4 + 1)
        self._thread = None
        if self._sock is not None:
            self._sock.close()
            self._sock = None

    def _run(self, sock: socket.socket) -> None:
        while not self._stop.is_set():
            try:
                data, _addr = sock.recvfrom(_MAX_PACKET)
            except TimeoutError:
                continue
            except OSError:
                if self._stop.is_set():
                    break
                logger.debug("DHCP listener receive error", exc_info=True)
                self._stop.wait(self._poll_interval)
                continue
            self.feed(data)

    def feed(self, data: bytes) -> DhcpObservation | None:
        """Parse one packet and store it; also usable without the socket (tests, other capture sources)."""
        obs = parse_dhcp_packet(data, self._clock())
        if obs is None or (obs.message_type is not None and obs.message_type not in _USEFUL_MESSAGE_TYPES):
            return None
        with self._lock:
            # Only a DHCPREQUEST names the server that was chosen.
            if obs.server_id and obs.seen_at and obs.message_type == DHCPREQUEST:
                self._servers[obs.server_id] = obs.seen_at
                self._servers.move_to_end(obs.server_id)
                while len(self._servers) > _MAX_SERVERS:  # forged requests must not fill the memory
                    self._servers.popitem(last=False)
            self._entries[obs.mac] = obs
            self._entries.move_to_end(obs.mac)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)
        logger.debug("DHCP request from %s (hostname=%r, vendor=%r)", obs.mac, obs.hostname, obs.vendor_class)
        return obs

    def servers(self) -> dict[str, datetime]:
        """DHCP servers chosen by clients recently, and when."""
        cutoff = self._clock() - self._max_age
        with self._lock:
            return {ip: seen for ip, seen in self._servers.items() if seen >= cutoff}

    def snapshot(self) -> dict[str, DhcpObservation]:
        """Latest observation per MAC (copy); expired entries are dropped first."""
        cutoff = self._clock() - self._max_age
        with self._lock:
            # Entries are in insertion/refresh order, so expired ones are at the front.
            while self._entries:
                oldest = next(iter(self._entries.values()))
                if oldest.seen_at is not None and oldest.seen_at >= cutoff:
                    break
                self._entries.popitem(last=False)
            return dict(self._entries)
