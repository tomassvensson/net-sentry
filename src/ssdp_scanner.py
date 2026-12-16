"""SSDP / UPnP device discovery.

Discovers devices advertising via SSDP (Simple Service Discovery Protocol)
which is used by UPnP devices like smart TVs, media servers, routers, etc.
"""

import logging
import re
import socket
import subprocess
from dataclasses import dataclass, field
from datetime import UTC, datetime

from src.oui_lookup import is_randomized_mac, lookup_vendor, normalize_mac
from src.platform_utils import console_encoding, multicast_interface_addresses, open_multicast_socket
from src.scan_health import report_failure

logger = logging.getLogger(__name__)

# SSDP multicast address and port
_SSDP_ADDR = "239.255.255.250"  # NOSONAR - standard SSDP multicast address (RFC 2608)
_SSDP_PORT = 1900
_SSDP_TIMEOUT = 3.0
_DRAIN_TIMEOUT = 0.1  # Seconds to wait on the remaining sockets

# SSDP M-SEARCH request
_MSEARCH_MSG = (
    f'M-SEARCH * HTTP/1.1\r\nHOST: {_SSDP_ADDR}:{_SSDP_PORT}\r\nMAN: "ssdp:discover"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n'
)


@dataclass
class SsdpDevice:
    """A device discovered via SSDP/UPnP."""

    ip_address: str
    mac_address: str = ""
    hostname: str = ""
    server: str = ""
    location: str = ""
    usn: str = ""
    device_type: str = ""
    vendor: str | None = None
    is_randomized: bool = False
    scan_time: datetime = field(default_factory=lambda: datetime.now(UTC))


def scan_ssdp_devices(timeout: float = _SSDP_TIMEOUT) -> list[SsdpDevice]:
    """Discover devices via SSDP M-SEARCH broadcast.

    Sends M-SEARCH requests and collects responses from UPnP devices
    on the local network.

    Args:
        timeout: How long to wait for responses (seconds).

    Returns:
        List of discovered SsdpDevice objects.
    """
    logger.info("Starting SSDP/UPnP discovery (timeout=%.1fs)...", timeout)
    devices: list[SsdpDevice] = []
    seen_ips: set[str] = set()

    interfaces: list[str | None] = list(multicast_interface_addresses()) or [None]
    sockets = [sock for sock in (open_multicast_socket(interface, ttl=2) for interface in interfaces) if sock]
    if not sockets:
        report_failure("could not open a multicast socket")
    sent = 0
    try:
        for sock in sockets:
            try:
                sock.sendto(_MSEARCH_MSG.encode("utf-8"), (_SSDP_ADDR, _SSDP_PORT))
                sent += 1
            except OSError:
                logger.debug("Failed to send SSDP M-SEARCH", exc_info=True)
        if sockets and not sent:
            report_failure("could not send the SSDP search on any interface")
        # Replies queue up on each socket, so only the first needs the full wait.
        for index, sock in enumerate(sockets):
            sock.settimeout(timeout if index == 0 else _DRAIN_TIMEOUT)
            _collect_ssdp_responses(sock, devices, seen_ips)
    finally:
        for sock in sockets:
            sock.close()

    logger.info("SSDP discovery complete: found %d devices.", len(devices))
    return devices


def _collect_ssdp_responses(sock: socket.socket, devices: list[SsdpDevice], seen_ips: set[str]) -> None:
    """Read M-SEARCH responses from *sock* until it times out."""
    while True:
        try:
            data, addr = sock.recvfrom(4096)
        except OSError:  # Includes TimeoutError
            return
        ip = addr[0]
        if ip in seen_ips:
            continue
        seen_ips.add(ip)
        device = _parse_ssdp_response(ip, data.decode("utf-8", errors="replace"))
        if device:
            devices.append(device)


def _parse_ssdp_response(ip: str, response: str) -> SsdpDevice | None:
    """Parse an SSDP response into a device record.

    Args:
        ip: IP address of the responding device.
        response: Raw SSDP response text.

    Returns:
        SsdpDevice if valid, None otherwise.
    """
    headers: dict[str, str] = {}
    for line in response.splitlines():
        if ":" in line:
            key, _, value = line.partition(":")
            headers[key.strip().upper()] = value.strip()

    server = headers.get("SERVER", "")
    location = headers.get("LOCATION", "")
    usn = headers.get("USN", "")
    st = headers.get("ST", "")

    # Try to resolve MAC from ARP cache
    mac = _arp_lookup_mac(ip)

    vendor = lookup_vendor(mac) if mac else None
    is_rand = is_randomized_mac(mac) if mac else False

    return SsdpDevice(
        ip_address=ip,
        mac_address=mac,
        server=server,
        location=location,
        usn=usn,
        device_type=st,
        vendor=vendor,
        is_randomized=is_rand,
    )


def _arp_lookup_mac(ip_address: str) -> str:
    """Look up a MAC from the ARP cache for a given IP.

    Args:
        ip_address: IP address to look up.

    Returns:
        Normalized MAC address, or empty string if not found.
    """
    try:
        result = subprocess.run(
            ["arp", "-a", ip_address],
            capture_output=True,
            text=True,
            encoding=console_encoding(),
            errors="replace",
            timeout=5,
            check=False,
        )
        if result.returncode == 0:
            match = re.search(
                r"([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})",
                result.stdout,
            )
            if match:
                return normalize_mac(match.group(1))
    except Exception:
        pass

    return ""
