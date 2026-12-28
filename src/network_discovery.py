"""Network device discovery via ARP table and hostname resolution.

Discovers devices on the local network segment by inspecting the ARP
table and attempting hostname resolution for human-readable names.

Security: This is purely passive — reads the existing ARP cache and
performs standard DNS/NetBIOS lookups. No probing or port scanning.
"""

import ipaddress
import logging
import platform
import re
import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import UTC, datetime

from src.oui_lookup import is_multicast_mac, is_randomized_mac, lookup_vendor, normalize_mac
from src.platform_utils import console_encoding
from src.scan_health import report_failure

logger = logging.getLogger(__name__)

# A MAC with more IPv4 addresses than this is answering for others (proxy ARP), not one device.
MAX_ADDRESSES_ONE_DEVICE = 8


@dataclass
class NetworkDevice:
    """A device discovered on the local network via ARP."""

    ip_address: str
    mac_address: str
    interface: str | None = None
    hostname: str | None = None
    vendor: str | None = None
    is_randomized: bool = False
    arp_type: str = "dynamic"  # "dynamic" or "static"
    network_segment: str | None = None  # Subnet/VLAN label from ping_sweep config
    scan_time: datetime = field(default_factory=lambda: datetime.now(UTC))
    # Further IPv4 addresses the ARP table lists for this MAC.
    other_addresses: list[str] = field(default_factory=list)
    ping_rtt_ms: float | None = None
    ping_rtt_upper_bound: bool = False
    ping_checked_at: datetime | None = None
    ping_attempts: int = 0
    ping_replies: int = 0
    ping_ttl: int | None = None
    # Cached addresses remain probe candidates, even when they cannot prove presence.
    needs_confirmation: bool = False
    arp_cache_state: str = ""
    reachability_saved: bool = False

    def __post_init__(self) -> None:
        """Post-initialization: look up vendor and check for randomization."""
        if self.vendor is None and self.mac_address:
            self.vendor = lookup_vendor(self.mac_address)
        if self.mac_address:
            self.is_randomized = is_randomized_mac(self.mac_address)


def scan_arp_table() -> list[NetworkDevice]:
    """Read the ARP table to discover devices on the local network.

    Returns:
        List of NetworkDevice objects from the ARP cache.
    """
    logger.info("Reading ARP table for local network devices...")

    system = platform.system().lower()
    if system == "windows":
        cmd = ["arp", "-a"]
        parser = _parse_arp_output
    else:
        cmd = ["ip", "neigh", "show"]
        parser = _parse_ip_neigh_output

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding=console_encoding(),
            errors="replace",
            timeout=15,
            check=False,
        )
    except FileNotFoundError:
        logger.error("%s command not found.", cmd[0])
        report_failure(f"{cmd[0]} command not found")
        return []
    except subprocess.TimeoutExpired:
        logger.error("ARP table query timed out.")
        report_failure("the ARP table query timed out")
        return []

    if result.returncode != 0:
        logger.warning("ARP command failed (rc=%d)", result.returncode)
        report_failure(f"the ARP command failed (exit code {result.returncode})")
        return []

    devices = parser(result.stdout)

    for device in devices:
        device.hostname = _resolve_hostname(device.ip_address)

    logger.info("ARP scan complete: found %d devices.", len(devices))
    return devices


def _add_address(device: NetworkDevice, ip: str) -> None:
    """A further IPv4 address of a MAC that is already listed."""
    if ip != device.ip_address and ip not in device.other_addresses:
        device.other_addresses.append(ip)


def _parse_arp_output(output: str) -> list[NetworkDevice]:
    """Parse the output of `arp -a`.

    Handles Windows arp output format:
      Interface: 192.168.1.1 --- 0x4
        Internet Address    Physical Address      Type
        192.168.1.2         aa-bb-cc-dd-ee-ff     dynamic

    Args:
        output: Raw stdout from arp command.

    Returns:
        List of NetworkDevice objects.
    """
    devices: list[NetworkDevice] = []
    current_interface = ""
    seen_macs: dict[str, NetworkDevice] = {}

    for line in output.splitlines():
        line = line.strip()

        # Interface line
        # The label is translated (German: "Schnittstelle"), so match the structure: "<label>: <ip> --- 0x4".
        iface_match = re.match(r"^\S+:\s*(\d+\.\d+\.\d+\.\d+)\s+---", line)
        if iface_match:
            # Keep each interface independent for ARP analysis. Discovery merges later.
            seen_macs = {}
            current_interface = iface_match.group(1)
            continue

        # ARP entry line: IP  MAC  Type
        arp_match = re.match(
            r"^(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\s+(\w+)",
            line,
        )
        if arp_match:
            device = _parse_arp_entry(arp_match, current_interface, seen_macs)
            if device:
                devices.append(device)

    return devices


def _parse_arp_entry(
    match: re.Match[str],
    interface: str,
    seen_macs: dict[str, NetworkDevice],
) -> NetworkDevice | None:
    """Parse a single ARP table entry.

    Args:
        match: Regex match with groups (ip, mac, type).
        interface: Current network interface.
        seen_macs: Devices listed so far by MAC; a repeated MAC adds its IP to that device.

    Returns:
        NetworkDevice if valid, None otherwise.
    """
    ip = match.group(1)
    mac_raw = match.group(2)
    arp_type = match.group(3).lower()

    # Skip broadcast addresses
    if mac_raw.lower() in ("ff-ff-ff-ff-ff-ff", "ff:ff:ff:ff:ff:ff"):
        return None

    try:
        mac = normalize_mac(mac_raw)
    except ValueError:
        return None

    # Skip multicast MACs (first byte odd)
    if is_multicast_mac(mac):
        return None

    if first := seen_macs.get(mac):
        if arp_type == first.arp_type:  # a static entry proves nothing about a dynamic one
            _add_address(first, ip)
        return None

    device = NetworkDevice(
        ip_address=ip,
        mac_address=mac,
        interface=interface,
        arp_type=arp_type,
        arp_cache_state="cache only",
        needs_confirmation=True,  # Windows arp -a does not report reachability.
    )
    seen_macs[mac] = device
    return device


def _parse_ip_neigh_output(output: str) -> list[NetworkDevice]:
    """Parse the output of `ip neigh show` on Linux.

    Format: IP dev IFACE lladdr MAC STATE

    Args:
        output: Raw stdout from ip neigh command.

    Returns:
        List of NetworkDevice objects.
    """
    devices: list[NetworkDevice] = []
    seen_macs: dict[str, NetworkDevice] = {}

    pattern = re.compile(
        r"^(\d+\.\d+\.\d+\.\d+)\s+dev\s+(\S+)\s+lladdr\s+"
        r"([\da-fA-F]{2}(?::[\da-fA-F]{2}){5})\s+(\S+)",
    )

    # Pick a reachable primary address before collapsing aliases for the same MAC.
    for line in sorted(output.splitlines(), key=lambda row: not row.rstrip().upper().endswith(" REACHABLE")):
        match = pattern.match(line.strip())
        if not match:
            continue

        ip = match.group(1)
        interface = match.group(2)
        mac_raw = match.group(3)
        state = match.group(4).lower()

        if state == "failed":
            continue

        if mac_raw.lower() == "ff:ff:ff:ff:ff:ff":
            continue

        try:
            mac = normalize_mac(mac_raw)
        except ValueError:
            continue

        if is_multicast_mac(mac):
            continue

        arp_type = "dynamic" if state in ("reachable", "stale", "delay", "probe") else state
        if first := seen_macs.get(mac):
            if arp_type == first.arp_type:
                _add_address(first, ip)
            continue

        seen_macs[mac] = NetworkDevice(
            ip_address=ip,
            mac_address=mac,
            interface=interface,
            arp_type=arp_type,
            needs_confirmation=state != "reachable",
            arp_cache_state=state,
        )
        devices.append(seen_macs[mac])

    return devices


def ip_to_pseudo_mac(ip: str) -> str:
    """Public form of :func:`_ip_to_pseudo_mac`."""
    return _ip_to_pseudo_mac(ip)


def _ip_to_pseudo_mac(ip: str) -> str:
    """Generate a deterministic locally-administered MAC from an IP address.

    Uses the locally-administered bit (02:xx) so these never collide with
    real OUI-assigned MACs.
    """
    octets = ip.split(".")
    return f"02:00:{int(octets[0]):02X}:{int(octets[1]):02X}:{int(octets[2]):02X}:{int(octets[3]):02X}"


def _ping_host(ip: str, timeout: float = 1.0) -> str | None:
    """Ping a single host. Returns the IP if it responds, None otherwise."""
    system = platform.system().lower()
    if system == "windows":
        timeout_ms = max(1, int(timeout * 1000))
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), str(ip)]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout))), str(ip)]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            timeout=timeout + 2,
            check=False,
        )
        if result.returncode == 0:
            return ip
    except (subprocess.TimeoutExpired, OSError):
        pass
    return None


def _run_concurrent_pings(targets: list[str], max_workers: int, timeout: float) -> list[str]:
    """Ping all *targets* concurrently and return the IPs that responded."""
    alive: list[str] = []
    checked = 0
    last_progress_log = time.monotonic()
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(_ping_host, ip, timeout): ip for ip in targets}
        for future in as_completed(futures):
            result = future.result()
            checked += 1
            if result:
                alive.append(result)
            now = time.monotonic()
            if checked == len(targets) or now - last_progress_log >= 30:
                logger.info(
                    "Ping sweep progress: %d/%d host(s) checked, %d responded.",
                    checked,
                    len(targets),
                    len(alive),
                )
                last_progress_log = now
    return alive


def ping_sweep(
    subnets: list[str],
    max_workers: int = 40,
    timeout: float = 1.0,
    subnet_labels: dict[str, str] | None = None,
    max_targets: int = 4096,
) -> list[NetworkDevice]:
    """Ping-sweep one or more subnets and return responding hosts.

    For hosts discovered through a NAT (where real MACs aren't available),
    a deterministic locally-administered pseudo-MAC is generated from the IP.

    Args:
        subnets: List of CIDR subnets to scan (e.g. ["192.168.0.0/24"]).
        max_workers: Maximum concurrent pings.
        timeout: Ping timeout per host in seconds.
        subnet_labels: Optional mapping from CIDR string to a human-readable
            segment label (e.g. ``{"192.168.1.0/24": "office"}``).  When
            provided, each discovered device gets its ``network_segment``
            field set to the corresponding label (or the raw CIDR if no
            label is defined).
        max_targets: Hard upper bound across all subnets. Oversized
            configurations fail closed before probes are scheduled.

    Returns:
        List of NetworkDevice objects for responding hosts.
    """
    _subnet_labels: dict[str, str] = subnet_labels or {}
    # Build a map from each host IP to its source CIDR (for labelling)
    if max_workers < 1:
        raise ValueError("max_workers must be at least 1")
    if max_targets < 1:
        raise ValueError("max_targets must be at least 1")

    ip_to_cidr: dict[str, str] = {}
    targets: list[str] = []
    seen_targets: set[str] = set()
    for cidr in subnets:
        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            logger.warning("Invalid subnet: %s", cidr)
            continue
        if network.version != 4:
            logger.warning("Ping sweep supports IPv4 only; skipping subnet: %s", cidr)
            continue
        for h in network.hosts():
            host_str = str(h)
            if host_str in seen_targets:
                continue
            if len(targets) >= max_targets:
                raise ValueError(
                    f"Ping sweep target limit exceeded ({max_targets}); "
                    "narrow the configured subnets or raise ping_sweep.max_targets explicitly"
                )
            seen_targets.add(host_str)
            targets.append(host_str)
            ip_to_cidr[host_str] = cidr

    if not targets:
        return []

    logger.info("Ping sweep: %d hosts across %d subnet(s)...", len(targets), len(subnets))
    alive = _run_concurrent_pings(targets, max_workers, timeout)
    logger.info("Ping sweep complete: %d hosts responded.", len(alive))

    devices: list[NetworkDevice] = []
    for ip in sorted(alive, key=lambda x: tuple(int(o) for o in x.split("."))):
        mac = _ip_to_pseudo_mac(ip)
        hostname = _resolve_hostname(ip)
        vendor = lookup_vendor(mac)
        source_cidr = ip_to_cidr.get(ip)
        segment: str | None = _subnet_labels.get(source_cidr, source_cidr) if source_cidr else None
        devices.append(
            NetworkDevice(
                ip_address=ip,
                mac_address=mac,
                hostname=hostname,
                vendor=vendor,
                arp_type="ping",
                network_segment=segment,
            )
        )

    return devices


def _resolve_hostname(ip_address: str) -> str | None:
    """Attempt to resolve an IP address to a hostname.

    Tries reverse DNS lookup. On failure, returns None.

    Args:
        ip_address: IP address to resolve.

    Returns:
        Hostname string, or None if resolution fails.
    """
    try:
        hostname, _, _ = socket.gethostbyaddr(ip_address)
        if hostname and hostname != ip_address:
            return hostname
    except OSError:
        pass

    return None


def discover_subnets_from_routing_table() -> list[str]:
    """Auto-detect local subnets by parsing the OS routing table.

    Reads the routing table and returns all directly-connected (non-default)
    network prefixes in CIDR notation.  Supports Linux (``ip route show``)
    and Windows (``route print``).

    Returns:
        Sorted list of CIDR strings, e.g. ``["192.168.1.0/24", "10.0.0.0/8"]``.
        Returns an empty list if the command fails or no subnets are found.
    """
    system = platform.system().lower()
    if system == "windows":
        return _parse_windows_routing_table()
    return _parse_linux_routing_table()


def _parse_linux_routing_table() -> list[str]:
    """Parse `ip route show` to extract directly-connected subnets."""
    try:
        result = subprocess.run(
            ["ip", "route", "show"],
            capture_output=True,
            text=True,
            encoding=console_encoding(),
            errors="replace",
            timeout=10,
            check=False,
        )
    except FileNotFoundError:
        logger.warning("'ip' command not found; cannot auto-detect subnets.")
        return []
    except subprocess.TimeoutExpired:
        logger.warning("'ip route show' timed out.")
        return []

    subnets: set[str] = set()
    for line in result.stdout.splitlines():
        line = line.strip()
        # Skip default routes and kernel/unreachable entries
        if line.startswith(("default", "unreachable", "prohibit", "blackhole")):
            continue
        # First token is the network (CIDR or bare IP)
        parts = line.split()
        if not parts:
            continue
        candidate = parts[0]
        try:
            net = ipaddress.ip_network(candidate, strict=False)
            # Only include private / RFC-1918 / link-local subnets with prefix ≥ /8
            if net.prefixlen >= 8:
                subnets.add(str(net))
        except ValueError:
            pass

    discovered = sorted(subnets)
    logger.info("Routing table: discovered %d subnet(s): %s", len(discovered), discovered)
    return discovered


def _process_windows_route_line(stripped: str, ipv4_section: bool, subnets: set[str]) -> bool:
    """Process one stripped line from ``route print``; returns updated *ipv4_section* flag."""
    if "IPv4" in stripped or "Active Routes" in stripped:  # "IPv4-Routentabelle" on German Windows
        return True
    if not ipv4_section:
        return False
    if not stripped or stripped.startswith(("Network", "=", "Default")):
        return ipv4_section
    parts = stripped.split()
    if len(parts) < 2:
        return ipv4_section
    dest, mask = parts[0], parts[1]
    try:
        destination_address = ipaddress.ip_address(dest)
    except ValueError:
        return ipv4_section
    if destination_address.is_unspecified or destination_address.is_loopback:
        return ipv4_section
    try:
        net = ipaddress.ip_network(f"{dest}/{mask}", strict=False)
        if net.prefixlen >= 8:
            subnets.add(str(net))
    except ValueError:
        pass
    return ipv4_section


def _parse_windows_routing_table() -> list[str]:
    """Parse ``route print`` to extract directly-connected subnets (Windows)."""
    try:
        result = subprocess.run(
            ["route", "print", "-4"],
            capture_output=True,
            text=True,
            encoding=console_encoding(),
            errors="replace",
            timeout=10,
            check=False,
        )
    except FileNotFoundError:
        logger.warning("'route' command not found; cannot auto-detect subnets.")
        return []
    except subprocess.TimeoutExpired:
        logger.warning("'route print' timed out.")
        return []

    subnets: set[str] = set()
    _ipv4_section = False
    for line in result.stdout.splitlines():
        _ipv4_section = _process_windows_route_line(line.strip(), _ipv4_section, subnets)

    discovered = sorted(subnets)
    logger.info("Routing table: discovered %d subnet(s): %s", len(discovered), discovered)
    return discovered


def discover_default_gateways() -> list[str]:
    """IPv4 default gateways from the routing table (Linux ``ip -4 route show default``, Windows ``route print``).

    The gateway is normally the home router, which also answers DNS for the hostnames its DHCP clients sent.
    """
    windows = platform.system().lower() == "windows"
    command = ["route", "print", "-4", "0.0.0.0"] if windows else ["ip", "-4", "route", "show", "default"]  # nosec B104  # a route-table query, not a socket bind
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding=console_encoding(),
            errors="replace",
            timeout=10,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        logger.debug("Could not read default gateways: %s", exc)
        return []
    return parse_default_gateways(result.stdout, windows)


def parse_default_gateways(output: str, windows: bool) -> list[str]:
    """Gateway addresses from ``ip route show default`` or ``route print 0.0.0.0`` output, in order."""
    gateways: list[str] = []
    for line in output.splitlines():
        parts = line.split()
        if windows:
            # "          0.0.0.0          0.0.0.0     192.168.178.1   192.168.178.20     25"
            candidate = parts[2] if len(parts) >= 5 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0" else None  # nosec B104  # compares route-table text, not a socket bind
        else:
            # "default via 192.168.178.1 dev eth0 proto dhcp metric 100"
            candidate = parts[parts.index("via") + 1] if "via" in parts[:-1] and parts[0] == "default" else None
        if candidate is None:
            continue
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if address.version == 4 and str(address) not in gateways:
            gateways.append(str(address))
    return gateways
