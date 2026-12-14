"""Name devices from the home router's own client list.

Devices with private (randomized) MAC addresses have no manufacturer prefix, but the router knows the
hostname they sent with DHCP and any name the user gave them in the router's interface.

Supported router types (``RouterConfig.type``):

* ``fritzbox`` — AVM FRITZ!Box via TR-064 (:mod:`src.routers.fritzbox`)
* ``asuswrt`` — ASUS routers incl. ZenWiFi / AiMesh via the web API (:mod:`src.routers.asuswrt`)

Test a setup with ``python -m src.routers``. See docs/routers.md.
"""

from __future__ import annotations

import ipaddress
import re
from typing import TYPE_CHECKING

from src.identity import Evidence
from src.oui_lookup import normalize_mac
from src.routers import asuswrt, fritzbox
from src.routers.base import RouterClient, RouterError

if TYPE_CHECKING:
    from collections.abc import Callable

    from src.config import RouterConfig

__all__ = ["FETCHERS", "RouterClient", "RouterError", "fetch_router_clients", "is_placeholder_name", "router_evidence"]

FETCHERS: dict[str, Callable[[RouterConfig], list[RouterClient]]] = {
    "fritzbox": fritzbox.fetch_clients,
    "asuswrt": asuswrt.fetch_clients,
}

# FRITZ!Box names hosts without a hostname after their address: "PC-192-168-178-20", "PC-fd00-0-0-0-...".
_AUTO_NAME = re.compile(
    r"^(?:pc|device|host|client)-(?:\d{1,3}(?:-\d{1,3}){3}|[0-9a-f]{1,4}(?:-[0-9a-f]{0,4}){2,7})$", re.I
)
_PLACEHOLDERS = {"", "*", "-", "?", "unknown", "localhost", "none", "null", "(null)", "n/a", "client", "device"}


def fetch_router_clients(router: RouterConfig) -> list[RouterClient]:
    """Query one router's client list.

    Raises:
        RouterError: The router type is unsupported, or the router could not be queried; the message says what
            to fix.
    """
    fetcher = FETCHERS.get(router.type)
    if fetcher is None:
        raise RouterError(f"{router.label}: unsupported router type {router.type!r} (use {', '.join(FETCHERS)})")
    return fetcher(router)


def is_placeholder_name(name: str | None, client: RouterClient | None = None) -> bool:
    """True when a reported name says nothing about the device: empty, the MAC or IP, or an auto-generated name."""
    text = (name or "").strip()
    if text.lower() in _PLACEHOLDERS or _AUTO_NAME.match(text):
        return True
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        pass
    try:
        normalize_mac(text)
        return True
    except ValueError:
        pass
    return bool(client is not None and client.ip and text == client.ip.replace(".", "-"))


def router_evidence(client: RouterClient) -> Evidence:
    """What the router's client list says about one device (source ``"router"``)."""
    parts = [client.connection] if client.connection else []
    parts.append("online" if client.online else "offline")
    return Evidence(
        source="router",
        name=None if is_placeholder_name(client.name, client) else (client.name or "").strip(),
        vendor=client.vendor or None,
        detail=f"{client.router}: {', '.join(parts)}",
    )
