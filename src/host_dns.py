"""The DNS servers this computer uses (read only)."""

import ipaddress
import logging
import platform
import subprocess
from pathlib import Path

from src.platform_utils import console_encoding

logger = logging.getLogger(__name__)

# systemd-resolved's real servers first: /etc/resolv.conf then only names its local stub.
RESOLVER_FILES = (Path("/run/systemd/resolve/resolv.conf"), Path("/etc/resolv.conf"))
_WINDOWS_COMMAND = "(Get-DnsClientServerAddress).ServerAddresses | Sort-Object -Unique"
_WINDOWS_PLACEHOLDERS = ipaddress.ip_network("fec0:0:0:ffff::/64")


def parse_resolv_conf(text: str) -> list[str]:
    """The nameserver lines."""
    rows = (line.split() for line in text.splitlines())
    return _valid(row[1] for row in rows if len(row) >= 2 and row[0] == "nameserver")


def _valid(values: object) -> list[str]:
    found = set()
    for value in values:  # type: ignore[attr-defined]
        try:
            address = ipaddress.ip_address(str(value).strip().partition("%")[0])
        except ValueError:
            continue
        if not address.is_unspecified and address not in _WINDOWS_PLACEHOLDERS:
            found.add(str(address))
    return sorted(found)


def host_dns_servers() -> list[str] | None:
    """The configured servers, or None if they cannot be read."""
    if platform.system().lower() == "windows":
        return _windows_servers()
    for path in RESOLVER_FILES:
        try:
            if found := parse_resolv_conf(path.read_text(encoding="utf-8", errors="replace")):
                return found
        except OSError:
            continue
    return None


def _windows_servers() -> list[str] | None:
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", _WINDOWS_COMMAND],
            capture_output=True,
            text=True,
            encoding=console_encoding(),
            errors="replace",
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        logger.debug("Could not read this computer's DNS servers.", exc_info=True)
        return None
    return (_valid(result.stdout.splitlines()) or None) if result.returncode == 0 else None
