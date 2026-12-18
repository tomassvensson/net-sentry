"""Helpers for differences between operating systems and network setups."""

import functools
import locale
import logging
import os
import platform
import socket
import sys

logger = logging.getLogger(__name__)


@functools.lru_cache(maxsize=1)
def console_encoding() -> str:
    """Return the encoding command-line tools such as netsh and arp use for their output.

    On Windows this is the console code page, which differs from Python's default encoding for
    subprocess output. Decoding with the wrong one garbles text, and can fail outright on bytes
    such as the "ue" umlaut in an SSID.
    """
    if sys.platform == "win32":
        import ctypes

        code_page = ctypes.windll.kernel32.GetConsoleOutputCP() or ctypes.windll.kernel32.GetOEMCP()
        return f"cp{code_page}"
    return locale.getpreferredencoding(False)


def is_wsl() -> bool:
    """Return True when running under Windows Subsystem for Linux."""
    if platform.system().lower() != "linux":
        return False
    if os.environ.get("WSL_DISTRO_NAME") or os.environ.get("WSL_INTEROP"):
        return True
    for version_path in ("/proc/sys/kernel/osrelease", "/proc/version"):
        try:
            with open(version_path, encoding="utf-8") as version_file:
                if "microsoft" in version_file.read().lower():
                    return True
        except OSError:
            continue
    return False


def configure_output_streams() -> None:
    """Stop text the console cannot encode from raising errors while logging or printing."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="replace")


def multicast_interface_addresses() -> list[str]:
    """Return this machine's IPv4 addresses that can send multicast to other devices.

    Without choosing an interface, the OS sends multicast through only one of them, which is
    often a VPN or virtual adapter rather than the LAN, so nothing on the LAN ever replies.
    """
    try:
        results = socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)
    except OSError:
        logger.debug("Could not list local IPv4 addresses", exc_info=True)
        return []
    addresses = dict.fromkeys(str(result[4][0]) for result in results)
    return [address for address in addresses if not address.startswith(("127.", "169.254."))]


def open_multicast_socket(interface: str | None, ttl: int) -> socket.socket | None:
    """Open a UDP socket for sending multicast through *interface* (``None`` lets the OS choose)."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    except OSError:
        logger.debug("Cannot create a multicast socket", exc_info=True)
        return None
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, ttl)
        if interface:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(interface))
            sock.bind((interface, 0))
    except OSError:
        logger.debug("Cannot send multicast through %s", interface, exc_info=True)
        sock.close()
        return None
    return sock
