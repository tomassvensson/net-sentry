"""Look up a device's MAC address in the operating system's ARP or neighbour cache."""

import re
import subprocess

from src.oui_lookup import normalize_mac
from src.platform_utils import console_encoding

# A MAC address written with colons or hyphens, as `arp -a` and `ip neigh` print it.
_MAC_IN_TEXT = re.compile(r"[0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5}")


def run_neighbour_command(command: list[str], timeout: float) -> "subprocess.CompletedProcess[str]":
    """Run an ARP or neighbour-table command and capture its text output (never raises on exit code)."""
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        encoding=console_encoding(),
        errors="replace",
        timeout=timeout,
        check=False,
    )


def find_mac(text: str) -> str | None:
    """Return the first MAC address in *text* exactly as written, or ``None``."""
    match = _MAC_IN_TEXT.search(text)
    return match.group(0) if match else None


def arp_lookup_mac(ip_address: str) -> str:
    """Look up a MAC address from the ARP cache for *ip_address* with ``arp -a``.

    Returns:
        The normalized MAC address (``AA:BB:CC:DD:EE:FF``), or an empty string if it is not
        found or the command fails.
    """
    try:
        result = run_neighbour_command(["arp", "-a", ip_address], timeout=5)
        if result.returncode == 0:
            mac = find_mac(result.stdout)
            if mac:
                return normalize_mac(mac)
    except Exception:
        pass
    return ""
