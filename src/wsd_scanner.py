"""WS-Discovery (WSD) device identification.

Windows PCs, network printers and scanners, ONVIF cameras and Samba file servers (``wsdd``) answer
WS-Discovery probes sent to the multicast group 239.255.255.250, UDP port 3702. A ProbeMatch reply gives
the device's endpoint id, its types (``pub:Computer``, ``wprt:PrintDeviceType``,
``dn:NetworkVideoTransmitter`` …) and transport addresses (XAddrs). A WS-Transfer ``Get`` on an XAddr
returns the device metadata: manufacturer, model, friendly name and, for Windows, the computer name.

This works for devices with private (randomized) MAC addresses, which have no manufacturer prefix.

Probes go out through every local IPv4 interface (see :func:`src.platform_utils.multicast_interface_addresses`),
falling back to the default route when none can be listed. Replies are unicast to the sending socket.
XAddrs of devices that only announce an endpoint id (no XAddrs) are not resolved; those devices get
evidence from their probe types alone.

XML is parsed with :mod:`xml.etree.ElementTree`: it never fetches external entities, and the expat bundled
with Python 3.13 limits entity expansion. Documents with a DOCTYPE are refused anyway. Matching uses local
element names, so any namespace prefix or version works.
"""

from __future__ import annotations

import contextlib
import logging
import time
import urllib.error
import urllib.request
import uuid

# ElementTree resolves no external entities, Python 3.13 expat limits entity expansion, DOCTYPE is refused.
import xml.etree.ElementTree as ET  # nosec B405
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from html import escape
from typing import TYPE_CHECKING
from urllib.parse import unquote, urlparse

from src.categorizer import CATEGORY_CAMERA, CATEGORY_COMPUTER, CATEGORY_PRINTER
from src.identity import Evidence
from src.platform_utils import multicast_interface_addresses, open_multicast_socket

if TYPE_CHECKING:
    import socket
    from collections.abc import Iterable, Iterator

logger = logging.getLogger(__name__)

_WSD_ADDR = "239.255.255.250"  # NOSONAR - standard WS-Discovery multicast address
_WSD_PORT = 3702
_WSD_TIMEOUT = 2.0
_DRAIN_TIMEOUT = 0.1  # Seconds to wait on the remaining sockets
_RESEND_DELAY = 0.1  # WS-Discovery repeats UDP messages after a short delay, as datagrams get lost
_MULTICAST_TTL = 1  # WS-Discovery: multicast stays on the local link
_MAX_DATAGRAM = 65535
_MAX_METADATA_BYTES = 1024 * 1024
_FETCH_TIMEOUT = 2.0
_FETCH_WORKERS = 8
_MAX_TEXT = 200

_NS_SOAP = "http://www.w3.org/2003/05/soap-envelope"
_NS_WSA = "http://schemas.xmlsoap.org/ws/2004/08/addressing"
_NS_WSD = "http://schemas.xmlsoap.org/ws/2005/04/discovery"
_DISCOVERY_TO = "urn:schemas-xmlsoap-org:ws:2005:04:discovery"
_PROBE_ACTION = "http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe"
_GET_ACTION = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Get"
_ANONYMOUS = "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous"

_PRINTER_TYPES = frozenset({"PrintDeviceType", "PrinterServiceType"})
_SCANNER_TYPES = frozenset({"ScanDeviceType", "ScannerServiceType"})
_CAMERA_TYPES = frozenset({"NetworkVideoTransmitter", "NetworkVideoStorage"})
_COMPUTER_TYPES = frozenset({"Computer"})
_ONVIF_SCOPE = "onvif://www.onvif.org/"


@dataclass(frozen=True)
class WsdDevice:
    """A device that answered a WS-Discovery probe, plus its metadata once fetched."""

    ip: str
    endpoint: str  # EndpointReference Address, usually "urn:uuid:…"
    types: tuple[str, ...] = ()  # local names, e.g. "Computer", "PrintDeviceType", "NetworkVideoTransmitter"
    xaddrs: tuple[str, ...] = ()
    scopes: tuple[str, ...] = ()  # ONVIF cameras put name and hardware model here
    friendly_name: str | None = None
    manufacturer: str | None = None
    model_name: str | None = None
    model_number: str | None = None
    computer_name: str | None = None  # Windows pub:Computer, e.g. "NAME/Workgroup:WORKGROUP" -> "NAME"


# --------------------------------------------------------------------------- XML helpers


def _local(tag: object) -> str:
    """Element or QName local name: "{ns}Name" or "prefix:Name" -> "Name"."""
    text = tag if isinstance(tag, str) else ""
    return text.rsplit("}", 1)[-1].rsplit(":", 1)[-1]


def _parse_xml(data: bytes) -> ET.Element | None:
    """Parse untrusted XML; None when malformed or carrying a DOCTYPE (entity tricks)."""
    if not data or b"<!DOCTYPE" in data.upper() or b"<!ENTITY" in data.upper():
        return None
    try:
        # Safe for untrusted input: Python 3.13's bundled expat limits entity expansion, ElementTree resolves
        # no external entities, and documents with a DOCTYPE never get here.
        return ET.fromstring(data)  # nosec B314
    except (ET.ParseError, ValueError):
        return None


def _iter_local(root: ET.Element, name: str) -> Iterator[ET.Element]:
    """All descendants (and *root*) whose local name is *name*."""
    return (elem for elem in root.iter() if _local(elem.tag) == name)


def _clean(value: str | None) -> str | None:
    """Trimmed printable text, or None; device strings are untrusted and may be long."""
    if value is None:
        return None
    text = "".join(ch for ch in value if ch.isprintable()).strip()
    return text[:_MAX_TEXT] or None


def _child_text(parent: ET.Element, name: str) -> str | None:
    """Text of the first direct child with local name *name* that has any (skips empty localized copies)."""
    for child in parent:
        if _local(child.tag) == name:
            text = _clean(child.text)
            if text:
                return text
    return None


def _first_text(root: ET.Element, name: str) -> str | None:
    """Text of the first descendant with local name *name* that has any."""
    for elem in _iter_local(root, name):
        text = _clean(elem.text)
        if text:
            return text
    return None


def _split_qnames(text: str | None) -> tuple[str, ...]:
    """Whitespace-separated QNames as unique local names, in order."""
    names = (_local(token) for token in (text or "").split())
    return tuple(dict.fromkeys(name for name in names if name))


def _split_words(text: str | None) -> tuple[str, ...]:
    """Whitespace-separated URIs, unique, in order, each capped in length."""
    return tuple(dict.fromkeys(token[: _MAX_TEXT * 4] for token in (text or "").split()))


# --------------------------------------------------------------------------- Probe


def build_probe(message_id: str, types: str | None = None) -> bytes:
    """A SOAP 1.2 WS-Discovery (2005/04) Probe.

    Args:
        message_id: Unique message id, e.g. ``"urn:uuid:…"``; replies carry it in RelatesTo.
        types: Optional QName list to match, e.g. ``"dn:NetworkVideoTransmitter"`` (the ``dn`` ONVIF prefix is
            declared). ``None`` probes for every device type.

    Returns:
        The UTF-8 encoded envelope.
    """
    types_xml = f"<wsd:Types>{escape(types)}</wsd:Types>" if types else ""
    envelope = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<soap:Envelope xmlns:soap="{_NS_SOAP}" xmlns:wsa="{_NS_WSA}" xmlns:wsd="{_NS_WSD}" '
        # ONVIF namespace identifier in the XML document, never a request destination.
        'xmlns:dn="http://www.onvif.org/ver10/network/wsdl">'
        "<soap:Header>"
        f"<wsa:To>{_DISCOVERY_TO}</wsa:To>"
        f"<wsa:Action>{_PROBE_ACTION}</wsa:Action>"
        f"<wsa:MessageID>{escape(message_id)}</wsa:MessageID>"
        "</soap:Header>"
        f"<soap:Body><wsd:Probe>{types_xml}</wsd:Probe></soap:Body>"
        "</soap:Envelope>"
    )
    return envelope.encode("utf-8")


def parse_probe_matches(data: bytes, sender_ip: str) -> list[WsdDevice]:
    """Devices in a ProbeMatches reply from *sender_ip*; empty for anything else or malformed XML."""
    root = _parse_xml(data)
    if root is None:
        return []
    devices: list[WsdDevice] = []
    for match in _iter_local(root, "ProbeMatch"):
        endpoint = None
        for ref in _iter_local(match, "EndpointReference"):
            endpoint = _child_text(ref, "Address")
            if endpoint:
                break
        if not endpoint:
            continue
        devices.append(
            WsdDevice(
                ip=sender_ip,
                endpoint=endpoint,
                types=_split_qnames(_child_text(match, "Types")),
                xaddrs=_split_words(_child_text(match, "XAddrs")),
                scopes=_split_words(_child_text(match, "Scopes")),
            )
        )
    return devices


def scan_wsd(timeout: float = _WSD_TIMEOUT) -> list[WsdDevice]:
    """Probe the LAN via WS-Discovery multicast and collect ProbeMatches.

    Sends a probe for all device types (twice, as UDP may be lost) and an ONVIF NetworkVideoTransmitter
    probe for cameras that ignore untyped probes, through every local IPv4 interface. Never raises.

    Args:
        timeout: How long to wait for replies (seconds).

    Returns:
        Devices, unique by IP and endpoint, without metadata.
    """
    logger.info("Starting WS-Discovery (timeout=%.1fs)...", timeout)
    devices: dict[tuple[str, str], WsdDevice] = {}
    try:
        interfaces: list[str | None] = list(multicast_interface_addresses()) or [None]
        sockets = [s for s in (open_multicast_socket(iface, ttl=_MULTICAST_TTL) for iface in interfaces) if s]
    except Exception:
        logger.debug("WS-Discovery: cannot open sockets", exc_info=True)
        return []
    try:
        probe_all = build_probe(f"urn:uuid:{uuid.uuid4()}")
        probe_cam = build_probe(f"urn:uuid:{uuid.uuid4()}", "dn:NetworkVideoTransmitter")
        _send_all(sockets, (probe_all, probe_cam))
        time.sleep(_RESEND_DELAY)
        _send_all(sockets, (probe_all,))  # same MessageID: devices treat it as a repeat
        deadline = time.monotonic() + max(timeout - _RESEND_DELAY, 0.0)
        # Replies queue up on each socket, so only the first needs the full wait.
        for sock in sockets:
            _collect(sock, deadline, devices)
    except Exception:
        logger.debug("WS-Discovery scan failed", exc_info=True)
    finally:
        for sock in sockets:
            with contextlib.suppress(OSError):
                sock.close()
    logger.info("WS-Discovery complete: found %d endpoints.", len(devices))
    return list(devices.values())


def _send_all(sockets: Iterable[socket.socket], messages: Iterable[bytes]) -> None:
    """Send each message to the WS-Discovery group through each socket, ignoring send errors."""
    payloads = list(messages)
    for sock in sockets:
        for payload in payloads:
            try:
                sock.sendto(payload, (_WSD_ADDR, _WSD_PORT))
            except OSError:
                logger.debug("Failed to send WS-Discovery probe", exc_info=True)


def _collect(sock: socket.socket, deadline: float, devices: dict[tuple[str, str], WsdDevice]) -> None:
    """Read ProbeMatches from *sock* until *deadline* (or a short drain once it has passed)."""
    while True:
        try:
            sock.settimeout(max(deadline - time.monotonic(), _DRAIN_TIMEOUT))
            data, addr = sock.recvfrom(_MAX_DATAGRAM)
        except OSError:  # Includes TimeoutError
            return
        ip = str(addr[0])
        for device in parse_probe_matches(data, ip):
            devices.setdefault((device.ip, device.endpoint), device)
        if time.monotonic() >= deadline + _DRAIN_TIMEOUT:
            return


# --------------------------------------------------------------------------- Metadata (WS-Transfer Get)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects: they could send the request to a host other than the device."""

    def redirect_request(self, *args: object, **kwargs: object) -> None:
        """Never follow."""
        return


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def _allowed_xaddrs(device: WsdDevice) -> list[str]:
    """XAddrs that are http(s) URLs on the device's own IP (SSRF guard)."""
    allowed = []
    for xaddr in device.xaddrs:
        try:
            parsed = urlparse(xaddr)
            host = parsed.hostname
            _ = parsed.port  # raises ValueError on a malformed port
        except ValueError:
            continue
        if parsed.scheme.lower() in ("http", "https") and host == device.ip:
            allowed.append(xaddr)
    return allowed


def build_get(endpoint: str, message_id: str) -> bytes:
    """A SOAP 1.2 WS-Transfer Get addressed to *endpoint*."""
    envelope = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<soap:Envelope xmlns:soap="{_NS_SOAP}" xmlns:wsa="{_NS_WSA}">'
        "<soap:Header>"
        f"<wsa:To>{escape(endpoint)}</wsa:To>"
        f"<wsa:Action>{_GET_ACTION}</wsa:Action>"
        f"<wsa:MessageID>{escape(message_id)}</wsa:MessageID>"
        f"<wsa:ReplyTo><wsa:Address>{_ANONYMOUS}</wsa:Address></wsa:ReplyTo>"
        "</soap:Header>"
        "<soap:Body/>"
        "</soap:Envelope>"
    )
    return envelope.encode("utf-8")


def _http_post(url: str, body: bytes, timeout: float) -> bytes | None:
    """POST a SOAP message; the reply body (at most ~1 MB), or None on any failure."""
    request = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={"Content-Type": "application/soap+xml; charset=utf-8", "User-Agent": "net-sentry-wsd"},
    )
    try:
        # Scheme and host are checked by _allowed_xaddrs: http(s) on the device's own IP only; no redirects.
        with _OPENER.open(request, timeout=timeout) as response:  # nosec B310
            data: bytes = response.read(_MAX_METADATA_BYTES + 1)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        logger.debug("WS-Transfer Get to %s failed: %s", url, exc)
        return None
    if len(data) > _MAX_METADATA_BYTES:
        logger.debug("WS-Transfer Get reply from %s exceeds %d bytes; ignored", url, _MAX_METADATA_BYTES)
        return None
    return data


def parse_metadata(data: bytes, device: WsdDevice) -> WsdDevice:
    """*device* with fields from a WS-Transfer GetResponse (ThisModel, ThisDevice, Relationship)."""
    root = _parse_xml(data)
    if root is None:
        return device
    model = next(_iter_local(root, "ThisModel"), None)
    this_device = next(_iter_local(root, "ThisDevice"), None)
    computer = _first_text(root, "Computer")
    hosted_types: list[str] = []
    for relationship in _iter_local(root, "Relationship"):
        for elem in relationship.iter():
            if _local(elem.tag) == "Types":
                hosted_types.extend(_split_qnames(elem.text))
    return replace(
        device,
        types=tuple(dict.fromkeys((*device.types, *hosted_types))),
        friendly_name=(_child_text(this_device, "FriendlyName") if this_device is not None else None)
        or device.friendly_name,
        manufacturer=(_child_text(model, "Manufacturer") if model is not None else None) or device.manufacturer,
        model_name=(_child_text(model, "ModelName") if model is not None else None) or device.model_name,
        model_number=(_child_text(model, "ModelNumber") if model is not None else None) or device.model_number,
        computer_name=_clean(computer.split("/", 1)[0]) if computer else device.computer_name,
    )


def fetch_metadata(device: WsdDevice, timeout: float = _FETCH_TIMEOUT) -> WsdDevice:
    """Fill in *device*'s metadata with a WS-Transfer Get to one of its XAddrs.

    Only http/https XAddrs on the device's own IP are used. Tries each until one answers with metadata.
    Never raises; on failure the device is returned unchanged.
    """
    try:
        body = build_get(device.endpoint, f"urn:uuid:{uuid.uuid4()}")
        for xaddr in _allowed_xaddrs(device):
            data = _http_post(xaddr, body, timeout)
            if data is None:
                continue
            updated = parse_metadata(data, device)
            if updated != device:
                return updated
    except Exception:
        logger.debug("WS-Discovery metadata fetch from %s failed", device.ip, exc_info=True)
    return device


# --------------------------------------------------------------------------- Evidence


def _onvif_scope(device: WsdDevice, key: str) -> str | None:
    """Value of an ONVIF scope such as ``onvif://www.onvif.org/name/Front%20Door`` for *key* "name"."""
    prefix = f"{_ONVIF_SCOPE}{key}/"
    for scope in device.scopes:
        if scope.lower().startswith(prefix.lower()):
            return _clean(unquote(scope[len(prefix) :]))
    return None


def _is_samba(device: WsdDevice) -> bool:
    """Samba hosts announce themselves through ``wsdd``, which also claims to be a pub:Computer."""
    return (device.manufacturer or "").strip().lower() == "wsdd" or (device.model_name or "").lower() == "wsdd"


def wsd_evidence(device: WsdDevice) -> Evidence:
    """What a WS-Discovery device tells about itself, as identity evidence (source ``"wsd"``)."""
    types = set(device.types)
    roles = []
    if types & _COMPUTER_TYPES:
        roles.append("computer")
    if types & _PRINTER_TYPES:
        roles.append("printer")
    if types & _SCANNER_TYPES:
        roles.append("scanner")
    if types & _CAMERA_TYPES:
        roles.append("camera")

    category: str | None = None
    if types & (_PRINTER_TYPES | _SCANNER_TYPES):
        category = CATEGORY_PRINTER
    elif types & _CAMERA_TYPES:
        category = CATEGORY_CAMERA
    elif types & _COMPUTER_TYPES:
        category = CATEGORY_COMPUTER

    samba = _is_samba(device)
    is_computer = bool(types & _COMPUTER_TYPES) or device.computer_name is not None
    # A Windows PC reports Microsoft's publication service as its "model", not the PC hardware.
    microsoft_service = is_computer and "microsoft" in (device.manufacturer or "").lower()
    os_name = "Windows" if is_computer and not samba else None
    if samba:
        category = None  # a Linux/NAS Samba server; let other sources decide
        roles.append("Samba wsdd")

    vendor = model = None
    if not samba and not microsoft_service:
        vendor = device.manufacturer
        model = device.model_name
        if device.model_number and device.model_number not in (model or ""):
            model = f"{model} {device.model_number}" if model else device.model_number
    if category == CATEGORY_CAMERA:
        model = model or _onvif_scope(device, "hardware")

    name = device.computer_name
    if not name and not microsoft_service and not samba:
        name = device.friendly_name
    if not name and category == CATEGORY_CAMERA:
        name = _onvif_scope(device, "name")

    detail = "WS-Discovery: " + (", ".join(roles) if roles else "device")
    return Evidence(
        source="wsd",
        name=name,
        os=os_name,
        model=_clean(model),
        vendor=vendor,
        category=category,
        detail=detail,
    )


def _merge(devices: Iterable[WsdDevice]) -> dict[str, WsdDevice]:
    """One record per IP: types, xaddrs and scopes combined, first known value per metadata field."""
    merged: dict[str, WsdDevice] = {}
    for device in devices:
        known = merged.get(device.ip)
        if known is None:
            merged[device.ip] = device
            continue
        merged[device.ip] = replace(
            known,
            types=tuple(dict.fromkeys((*known.types, *device.types))),
            xaddrs=tuple(dict.fromkeys((*known.xaddrs, *device.xaddrs))),
            scopes=tuple(dict.fromkeys((*known.scopes, *device.scopes))),
            friendly_name=known.friendly_name or device.friendly_name,
            manufacturer=known.manufacturer or device.manufacturer,
            model_name=known.model_name or device.model_name,
            model_number=known.model_number or device.model_number,
            computer_name=known.computer_name or device.computer_name,
        )
    return merged


def discover_wsd_evidence(timeout: float = _WSD_TIMEOUT, fetch: bool = True) -> dict[str, Evidence]:
    """Discover WS-Discovery devices and return identity evidence keyed by IP. Never raises.

    Args:
        timeout: Probe wait time; also the per-request timeout for metadata.
        fetch: Also fetch each device's metadata (WS-Transfer Get) for name, manufacturer and model.
    """
    try:
        devices = scan_wsd(timeout)
        if fetch and devices:
            with ThreadPoolExecutor(max_workers=_FETCH_WORKERS, thread_name_prefix="wsd-get") as pool:
                devices = list(pool.map(lambda d: fetch_metadata(d, timeout), devices))
        return {ip: wsd_evidence(device) for ip, device in _merge(devices).items()}
    except Exception:
        logger.warning("WS-Discovery failed", exc_info=True)
        return {}
