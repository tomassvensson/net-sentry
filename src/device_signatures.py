"""Turn already collected facts into identification evidence: open ports, ping TTL, mDNS model and services.

Rules are kept in plain tables so they are easy to review and extend. Each rule is a hint, not proof: an
open port 62078 is very typical of an iPhone or iPad, a TTL of 64 only narrows the OS down to a family.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from src.categorizer import (
    CATEGORY_CAMERA,
    CATEGORY_COMPUTER,
    CATEGORY_IOT,
    CATEGORY_MOBILE,
    CATEGORY_NAS,
    CATEGORY_PRINTER,
    CATEGORY_SPEAKER,
    CATEGORY_TABLET,
    CATEGORY_TV,
    CATEGORY_WEARABLE,
)
from src.identity import Evidence
from src.port_scanner import decode_open_ports

if TYPE_CHECKING:
    from src.dns_probe import MdnsIdentity

# Ports that the quick scan should include so these rules can match (added to the default port list).
IDENTIFYING_PORTS = (62078, 6466, 7000, 8008, 8009, 5555, 9100, 631, 548, 554, 5000, 1400, 3689)

# port -> (description, os, model, vendor, category). Strongest signatures first; the first match decides
# OS/model/vendor/category, all matches are listed in the detail text.
PORT_SIGNATURES: dict[int, tuple[str, str | None, str | None, str | None, str | None]] = {
    62078: ("iPhone/iPad sync", "iOS/iPadOS", None, "Apple", CATEGORY_MOBILE),
    6466: ("Android TV remote", "Android TV / Google TV", None, None, CATEGORY_TV),
    6467: ("Android TV remote pairing", "Android TV / Google TV", None, None, CATEGORY_TV),
    8009: ("Google Cast", None, "Chromecast / Google TV / Cast speaker", "Google", CATEGORY_TV),
    8008: ("Google Cast (HTTP)", None, None, None, CATEGORY_TV),
    5555: ("Android debugging (ADB)", "Android", None, None, CATEGORY_TV),
    1400: ("Sonos control", None, "Sonos speaker", "Sonos", CATEGORY_SPEAKER),
    7000: ("AirPlay", None, None, "Apple", None),
    3689: ("iTunes/DAAP sharing", None, None, None, None),
    548: ("Apple file sharing (AFP)", None, None, None, CATEGORY_NAS),
    9100: ("raw printing (JetDirect)", None, None, None, CATEGORY_PRINTER),
    631: ("IPP printing", None, None, None, CATEGORY_PRINTER),
    554: ("RTSP video stream", None, None, None, CATEGORY_CAMERA),
    5000: ("UPnP / Synology DSM / AirPlay", None, None, None, None),
    3389: ("Remote Desktop", "Windows", None, None, CATEGORY_COMPUTER),
    445: ("Windows file sharing (SMB)", None, None, None, None),
}


def port_evidence(open_ports: str | None) -> Evidence | None:
    """Evidence from cached open TCP ports ("port/service,..."), or None if no rule matches."""
    ports = [port.port for port in decode_open_ports(open_ports)]
    matches = [(port, PORT_SIGNATURES[port]) for port in ports if port in PORT_SIGNATURES]
    if not matches:
        return None
    matches.sort(key=lambda item: list(PORT_SIGNATURES).index(item[0]))

    def first(index: int) -> str | None:
        return next((rule[index] for _, rule in matches if rule[index]), None)

    detail = "open " + ", ".join(f"{port} ({rule[0]})" for port, rule in matches)
    return Evidence("ports", os=first(1), model=first(2), vendor=first(3), category=first(4), detail=detail)


# Starting TTLs in use: replies arrive with the start value minus one per router on the way. Mesh nodes,
# access points and switches do not count (they bridge, not route), so on a home network hops are usually 0.
_TTL_FAMILIES = (
    (64, "Linux/Android/Apple (TTL 64 family)"),
    (128, "Windows (TTL 128 family)"),
    (255, "Network equipment (TTL 255 family)"),
)
TTL_LOW_POWER = 32


def ttl_evidence(ttl: int | None) -> Evidence | None:
    """OS family from a ping reply's TTL, and how many routers lie in between.

    A reply with TTL 32 is not counted as "64 minus 32 hops" (impossible on a LAN): 32 is the start value of
    some embedded network stacks and very old Windows, and is also seen from devices whose Wi-Fi chip answers
    pings while the device sleeps. It gives no OS (see ``keep_os`` in the collector).
    """
    if ttl is None or not 0 < ttl <= 255:
        return None
    if ttl == TTL_LOW_POWER:
        return Evidence(
            "ttl",
            detail="ping reply TTL 32: a sleeping device's Wi-Fi chip answering, an embedded system or old Windows",
        )
    start, family = next((start, family) for start, family in _TTL_FAMILIES if ttl <= start)
    hops = start - ttl
    if ttl < TTL_LOW_POWER:
        return Evidence("ttl", detail=f"ping reply TTL {ttl}: unusual start value or many routers away")
    detail = f"ping reply TTL {ttl}"
    if hops:
        detail += f", {hops} router hop{'s' if hops > 1 else ''} away"
    return Evidence("ttl", os=family, detail=detail)


# Apple model identifier prefix -> (friendly family, os, category). Longest prefixes first where they overlap.
_APPLE_MODELS: tuple[tuple[str, str, str, str], ...] = (
    ("iPhone", "iPhone", "iOS", CATEGORY_MOBILE),
    ("iPad", "iPad", "iPadOS", CATEGORY_TABLET),
    ("iPod", "iPod touch", "iOS", CATEGORY_MOBILE),
    ("Watch", "Apple Watch", "watchOS", CATEGORY_WEARABLE),
    ("AppleTV", "Apple TV", "tvOS", CATEGORY_TV),
    ("AudioAccessory", "HomePod", "audioOS", CATEGORY_SPEAKER),
    ("MacBookPro", "MacBook Pro", "macOS", CATEGORY_COMPUTER),
    ("MacBookAir", "MacBook Air", "macOS", CATEGORY_COMPUTER),
    ("MacBook", "MacBook", "macOS", CATEGORY_COMPUTER),
    ("Macmini", "Mac mini", "macOS", CATEGORY_COMPUTER),
    ("MacPro", "Mac Pro", "macOS", CATEGORY_COMPUTER),
    ("iMac", "iMac", "macOS", CATEGORY_COMPUTER),
    ("Mac", "Mac", "macOS", CATEGORY_COMPUTER),
)
_APPLE_MODEL_RE = re.compile(r"^([A-Za-z]+)\d+,\d+$")

# mDNS service type -> (description, category). Only services that say something about the device kind.
_MDNS_SERVICES: dict[str, tuple[str, str | None]] = {
    "_companion-link._tcp": ("Apple Continuity", None),
    "_googlecast._tcp": ("Google Cast", CATEGORY_TV),
    "_airplay._tcp": ("AirPlay", None),
    "_raop._tcp": ("AirPlay audio", None),
    "_ipp._tcp": ("printer", CATEGORY_PRINTER),
    "_ipps._tcp": ("printer", CATEGORY_PRINTER),
    "_printer._tcp": ("printer", CATEGORY_PRINTER),
    "_pdl-datastream._tcp": ("printer", CATEGORY_PRINTER),
    "_uscan._tcp": ("scanner", CATEGORY_PRINTER),
    "_hap._tcp": ("HomeKit accessory", CATEGORY_IOT),
    "_matter._tcp": ("Matter device", CATEGORY_IOT),
    "_spotify-connect._tcp": ("Spotify Connect", CATEGORY_SPEAKER),
    "_sonos._tcp": ("Sonos", CATEGORY_SPEAKER),
    "_smb._tcp": ("file sharing", None),
    "_adisk._tcp": ("Time Machine disk", CATEGORY_NAS),
}


def apple_model(model: str | None) -> tuple[str, str, str] | None:
    """(family, os, category) for an Apple model identifier such as ``iPhone15,2``; None if not Apple."""
    if not model:
        return None
    match = _APPLE_MODEL_RE.match(model.strip())
    if not match:
        return None
    for prefix, family, os_name, category in _APPLE_MODELS:
        if match.group(1).startswith(prefix):
            return family, os_name, category
    return None


def mdns_evidence(info: MdnsIdentity) -> Evidence:
    """Evidence from a unicast mDNS answer: name, model, and what the model or services reveal."""
    os_name = vendor = category = None
    model = info.model
    apple = apple_model(info.model)
    if apple:
        family, os_name, category = apple
        vendor = "Apple"
        model = f"{family} ({info.model})"
    services = []
    for service in info.services:
        description, service_category = _MDNS_SERVICES.get(service, (None, None))
        if description:
            services.append(description)
        category = category or service_category
    if "_companion-link._tcp" in info.services and not vendor:
        vendor, os_name = "Apple", os_name or "Apple (iOS/iPadOS/macOS)"
    parts = []
    if info.hostname:
        parts.append(f"{info.hostname}.local")
    if services:
        parts.append("services: " + ", ".join(dict.fromkeys(services)))
    return Evidence(
        "mdns",
        name=info.instance or info.hostname,
        os=os_name,
        model=model,
        vendor=vendor,
        category=category,
        detail="; ".join(parts) or None,
    )


_PLACEHOLDER_NAME = re.compile(
    r"^(?:localhost|unknown|\*|[0-9a-f]{12}|(?:[0-9a-f]{2}[-:]){5}[0-9a-f]{2})$", re.IGNORECASE
)


def dns_evidence(source: str, fqdn: str | None, ip: str) -> Evidence | None:
    """Evidence from a reverse-DNS, LLMNR or NetBIOS name; the first label becomes the device name."""
    if not fqdn:
        return None
    label = fqdn.rstrip(".").split(".")[0].strip()
    ip_label = ip.replace(".", "-")
    if not label or _PLACEHOLDER_NAME.match(label) or ip_label in label or label == ip:
        return None
    return Evidence(source, name=label, detail=fqdn.rstrip(".") if fqdn.rstrip(".") != label else None)
