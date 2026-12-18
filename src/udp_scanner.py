"""UDP port probing: which ports answer, which are closed, and which stay silent.

UDP has no handshake. A service that gets a valid request answers (``open``); a closed port normally makes the
host send an ICMP "port unreachable", which a connected UDP socket reports as a refused connection (``closed``);
silence (``open|filtered``) is an open port that did not like the request, or a firewall, or an ICMP rate limit.
Probes carry a real request for the services that answer one and a single zero byte for the rest. No privileges
are needed. Results are kept apart from the TCP ports (``Device.open_udp_ports``).
"""

from __future__ import annotations

import logging
import socket
import struct
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable

logger = logging.getLogger(__name__)

OPEN = "open"
MAYBE = "open|filtered"
# A full scan lists silent ports only when there are few: a firewall or an ICMP rate limit makes every port silent.
MAX_SILENT_LISTED = 20

UDP_SERVICES: dict[int, str] = {
    53: "dns",
    67: "dhcp",
    69: "tftp",
    123: "ntp",
    137: "netbios-ns",
    161: "snmp",
    443: "quic",
    500: "ike",
    514: "syslog",
    1194: "openvpn",
    1900: "ssdp",
    3478: "stun",
    3702: "ws-discovery",
    4500: "ipsec-nat-t",
    5353: "mdns",
    5683: "coap",
    51820: "wireguard",
    7: "echo",
    37: "time",
    79: "finger",
    111: "rpcbind",
    1812: "radius",
    1701: "l2tp",
    1723: "pptp",
    5060: "sip",
    10001: "ubiquiti-discovery",
}
DEFAULT_UDP_PORTS = [53, 67, 69, 123, 137, 161, 500, 1900, 3478, 3702, 4500, 5353, 5683, 51820]


@dataclass
class UdpPort:
    """A UDP port that answered (``open``) or stayed silent (``open|filtered``)."""

    port: int
    service: str
    state: str = OPEN

    def __str__(self) -> str:
        return f"{self.port}/{self.service}" + ("" if self.state == OPEN else "?")

    @property
    def label(self) -> str:
        """``123/ntp``, or ``5353/mdns (silent)`` for a port that did not answer."""
        name = str(self.port) if self.service in ("", str(self.port)) else f"{self.port}/{self.service}"
        return name if self.state == OPEN else f"{name} (silent)"


def udp_service(port: int) -> str:
    """The usual service of a UDP port, or the number."""
    return UDP_SERVICES.get(port, str(port))


def _dns_query(name: str, qtype: int) -> bytes:
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".") if part)
    return struct.pack(">HHHHHH", 0x4E53, 0x0100, 1, 0, 0, 0) + labels + b"\x00" + struct.pack(">HH", qtype, 1)


_SSDP = b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n'
_WSD = (
    b'<?xml version="1.0"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
    b'xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
    b'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"><s:Header>'
    b"<a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action>"
    b"<a:MessageID>urn:uuid:00000000-0000-0000-0000-000000000001</a:MessageID>"
    b"<a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To></s:Header>"
    b"<s:Body><d:Probe/></s:Body></s:Envelope>"
)
PROBES: dict[int, bytes] = {
    53: _dns_query("", 2),  # NS of the root
    69: b"\x00\x01net-sentry\x00octet\x00",  # read request for a file that does not exist: the server answers an error
    123: b"\x1b" + 47 * b"\x00",  # NTP client request
    137: b"\x80\xf0\x00\x10\x00\x01\x00\x00\x00\x00\x00\x00\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01",
    161: bytes.fromhex("302602010004067075626c6963a019020400000001020100020100300b300906052b060102010500"),
    1900: _SSDP,
    3702: _WSD,
    5353: _dns_query("_services._dns-sd._udp.local", 12),
}
_GENERIC = b"\x00"


def probe_udp_port(ip_address: str, port: int, timeout: float, retries: int = 0) -> str:
    """``open`` when something answered, ``closed`` on ICMP port unreachable, else ``open|filtered``."""
    payload = PROBES.get(port, _GENERIC)
    for _ in range(retries + 1):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.connect((ip_address, port))
                sock.send(payload)
                sock.recv(2048)
                return OPEN
        except TimeoutError:
            continue
        except (ConnectionRefusedError, ConnectionResetError):
            return "closed"  # Windows reports the ICMP error as a reset
        except OSError:
            return "closed"
    return MAYBE


def scan_host_udp_ports(
    ip_address: str,
    ports: list[int],
    timeout: float = 1.0,
    max_workers: int = 20,
    retries: int = 1,
    list_silent: bool = True,
    on_progress: Callable[[int, list[UdpPort]], None] | None = None,
) -> list[UdpPort]:
    """Probe the UDP ports of a host. Silent ports are listed as ``open|filtered`` when ``list_silent`` and, for a
    long list, only if there are at most ``MAX_SILENT_LISTED`` of them (otherwise silence says nothing)."""
    if not ip_address:
        return []
    answered: list[UdpPort] = []
    silent: list[UdpPort] = []
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(probe_udp_port, ip_address, port, timeout, retries): port for port in ports}
        for done, future in enumerate(as_completed(futures), start=1):
            port, state = futures[future], future.result()
            if state == OPEN:
                answered.append(UdpPort(port, udp_service(port)))
            elif state == MAYBE:
                silent.append(UdpPort(port, udp_service(port), MAYBE))
            if on_progress is not None:
                on_progress(done, answered)
    keep_silent = list_silent and (len(ports) <= MAX_SILENT_LISTED or len(silent) <= MAX_SILENT_LISTED)
    found = sorted(answered + (silent if keep_silent else []), key=lambda item: item.port)
    logger.debug("UDP scan of %s: %d answered, %d silent of %d.", ip_address, len(answered), len(silent), len(ports))
    return found


def encode_udp_ports(ports: list[UdpPort]) -> str:
    """``"53/dns,123/ntp,5353/mdns?"``: a trailing ``?`` marks a silent (open|filtered) port."""
    return ",".join(str(port) for port in ports)


def decode_udp_ports(encoded: str | None) -> list[UdpPort]:
    """The ports of :func:`encode_udp_ports`; unreadable tokens are skipped."""
    found: list[UdpPort] = []
    for token in (encoded or "").split(","):
        token = token.strip()
        if not token:
            continue
        state = MAYBE if token.endswith("?") else OPEN
        number, _, service = token.rstrip("?").partition("/")
        try:
            found.append(UdpPort(int(number), service or number, state))
        except ValueError:
            logger.warning("Could not parse UDP port token: %r", token)
    return found


def merge_udp_ports(before: str | None, found: list[UdpPort]) -> list[UdpPort]:
    """Ports known before plus the new ones; a port seen again takes the new state and name."""
    merged = {port.port: port for port in decode_udp_ports(before)}
    merged.update({port.port: port for port in found})
    return [merged[number] for number in sorted(merged)]
