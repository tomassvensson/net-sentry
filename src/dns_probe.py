"""Name lookups that share the DNS message format: router DNS, unicast mDNS and LLMNR.

- Reverse DNS against the router (UDP 53): home routers register the hostnames their DHCP clients send
  (e.g. ``pixel-7.fritz.box``), even when this computer uses another DNS server.
- mDNS asked directly (unicast to the device's UDP 5353): Apple devices and many others answer with their
  ``.local`` name and, via ``_device-info._tcp``, a model identifier such as ``iPhone15,2`` — even when they
  advertise no services. A query from a port other than 5353 gets a unicast reply (RFC 6762 §6.7).
- LLMNR (UDP 5355): Windows name resolution, answering where NetBIOS is disabled.

Only a minimal, defensive DNS parser is needed: answers come from devices on the LAN and are untrusted.
"""

from __future__ import annotations

import ipaddress
import logging
import secrets
import select
import socket
import struct
import time
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)

TYPE_A = 1
TYPE_PTR = 12
TYPE_TXT = 16
CLASS_IN = 1
DNS_PORT = 53
MDNS_PORT = 5353
LLMNR_PORT = 5355
_MAX_PACKET = 9000
_MAX_POINTER_JUMPS = 32


@dataclass(frozen=True)
class Record:
    """One resource record: ``value`` is a name (PTR), text (TXT, joined with ';') or an address (A)."""

    name: str
    rtype: int
    value: str


@dataclass
class MdnsIdentity:
    """What a device said about itself over unicast mDNS."""

    hostname: str | None = None  # e.g. "Toms-iPhone" (without .local)
    instance: str | None = None  # e.g. "Tom’s iPhone" from _device-info._tcp
    model: str | None = None  # e.g. "iPhone15,2"
    services: list[str] = field(default_factory=list)  # e.g. ["_companion-link._tcp", "_airplay._tcp"]


def reverse_name(ip: str) -> str:
    """``192.0.2.7`` → ``7.2.0.192.in-addr.arpa`` (IPv6 → ip6.arpa)."""
    return ipaddress.ip_address(ip).reverse_pointer


def _encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("utf-8")
        if not 0 < len(raw) < 64:
            raise ValueError(f"Invalid DNS label in {name!r}")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def build_query(name: str, qtype: int, txid: int, flags: int = 0x0100) -> bytes:
    """A one-question query. ``flags`` 0x0100 asks for recursion (DNS); use 0 for mDNS and LLMNR."""
    return struct.pack("!HHHHHH", txid, flags, 1, 0, 0, 0) + _encode_name(name) + struct.pack("!HH", qtype, CLASS_IN)


def _read_name(data: bytes, offset: int) -> tuple[str, int]:
    """Read a possibly compressed name; returns (name, offset after it in the original position)."""
    labels: list[str] = []
    end: int | None = None
    jumps = 0
    while True:
        if offset >= len(data):
            raise ValueError("Name runs past the end of the packet")
        length = data[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("Truncated name pointer")
            if end is None:
                end = offset + 2
            jumps += 1
            if jumps > _MAX_POINTER_JUMPS:
                raise ValueError("Name pointer loop")
            offset = ((length & 0x3F) << 8) | data[offset + 1]
            continue
        if length & 0xC0:
            raise ValueError("Unsupported label type")
        offset += 1
        if length == 0:
            break
        if offset + length > len(data):
            raise ValueError("Label runs past the end of the packet")
        labels.append(data[offset : offset + length].decode("utf-8", errors="replace"))
        offset += length
    return ".".join(labels), end if end is not None else offset


def _txt_value(rdata: bytes) -> str:
    parts = []
    index = 0
    while index < len(rdata):
        length = rdata[index]
        parts.append(rdata[index + 1 : index + 1 + length].decode("utf-8", errors="replace"))
        index += 1 + length
    return ";".join(part for part in parts if part)


def parse_response(data: bytes, txid: int | None = None) -> list[Record]:
    """All answer, authority and additional records of a response; [] if malformed or not a response.

    ``txid`` is checked when given (mDNS responders may set it to 0 for multicast replies, so callers that
    accept those pass None).
    """
    try:
        if len(data) < 12:
            return []
        rid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", data[:12])
        if not flags & 0x8000 or (txid is not None and rid != txid):
            return []
        offset = 12
        for _ in range(qdcount):
            _, offset = _read_name(data, offset)
            offset += 4
        records: list[Record] = []
        for _ in range(min(ancount + nscount + arcount, 256)):
            name, offset = _read_name(data, offset)
            if offset + 10 > len(data):
                break
            rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", data[offset : offset + 10])
            offset += 10
            rdata_start, offset = offset, offset + rdlength
            if offset > len(data):
                break
            if rtype == TYPE_PTR:
                value, _ = _read_name(data, rdata_start)
            elif rtype == TYPE_TXT:
                value = _txt_value(data[rdata_start:offset])
            elif rtype == TYPE_A and rdlength == 4:
                value = socket.inet_ntoa(data[rdata_start:offset])
            else:
                continue
            records.append(Record(name.rstrip("."), rtype, value))
        return records
    except (ValueError, struct.error, OSError):
        return []


def _exchange(target: tuple[str, int], queries: list[bytes], timeout: float) -> list[bytes]:
    """Send queries from one ephemeral UDP socket and collect replies from ``target`` until the timeout."""
    replies: list[bytes] = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setblocking(False)
            for packet in queries:
                sock.sendto(packet, target)
            deadline = time.monotonic() + timeout
            while (remaining := deadline - time.monotonic()) > 0:
                ready, _, _ = select.select([sock], [], [], remaining)
                if not ready:
                    break
                try:
                    data, sender = sock.recvfrom(_MAX_PACKET)
                except (BlockingIOError, ConnectionResetError):
                    continue  # Windows reports ICMP "port unreachable" as a reset on the next read
                if sender[0] == target[0]:
                    replies.append(data)
                if len(replies) >= len(queries):
                    break
    except OSError as exc:
        logger.debug("Query to %s:%d failed: %s", target[0], target[1], exc)
    return replies


def _ptr_name(records: list[Record], name: str) -> str | None:
    wanted = name.rstrip(".").lower()
    for record in records:
        if record.rtype == TYPE_PTR and record.name.lower() == wanted and record.value:
            return record.value
    return None


def router_dns_name(ip: str, servers: list[str], timeout: float = 1.0) -> str | None:
    """Reverse-resolve ``ip`` at each server in turn; the first name wins (domain kept, e.g. ``x.fritz.box``)."""
    question = reverse_name(ip)
    for server in servers:
        txid = secrets.randbelow(0x10000)
        for reply in _exchange((server, DNS_PORT), [build_query(question, TYPE_PTR, txid)], timeout):
            name = _ptr_name(parse_response(reply, txid), question)
            if name:
                return name
    return None


def llmnr_name(ip: str, timeout: float = 1.0) -> str | None:
    """Ask the device itself for the name of its address over LLMNR (RFC 4795)."""
    question = reverse_name(ip)
    txid = secrets.randbelow(0x10000)
    for reply in _exchange((ip, LLMNR_PORT), [build_query(question, TYPE_PTR, txid, flags=0)], timeout):
        name = _ptr_name(parse_response(reply, txid), question)
        if name:
            return name
    return None


_DEVICE_INFO = "_device-info._tcp.local"
_SERVICES = "_services._dns-sd._udp.local"


def mdns_identity(ip: str, timeout: float = 1.0) -> MdnsIdentity | None:
    """Ask the device directly for its .local name, model and service types; None if it does not answer."""
    question = reverse_name(ip)
    ids = [secrets.randbelow(0x10000) for _ in range(3)]
    queries = [
        build_query(question, TYPE_PTR, ids[0], flags=0),
        build_query(_DEVICE_INFO, TYPE_PTR, ids[1], flags=0),
        build_query(_SERVICES, TYPE_PTR, ids[2], flags=0),
    ]
    records = [record for reply in _exchange((ip, MDNS_PORT), queries, timeout) for record in parse_response(reply)]
    if not records:
        return None
    result = MdnsIdentity()
    hostname = _ptr_name(records, question)
    if hostname:
        result.hostname = hostname.removesuffix(".local") or None
    suffix = "." + _DEVICE_INFO
    info_txt = [r for r in records if r.rtype == TYPE_TXT and r.name.lower().endswith(suffix)]
    instance = _ptr_name(records, _DEVICE_INFO) or (info_txt[0].name if info_txt else None)
    if instance and instance.lower().endswith(suffix):
        result.instance = instance[: -len(suffix)] or None
    for txt in info_txt:
        for part in txt.value.split(";"):
            key, _, value = part.partition("=")
            if key.lower() == "model" and value:
                result.model = value
    result.services = sorted(
        {r.value.removesuffix(".local") for r in records if r.rtype == TYPE_PTR and r.name.lower() == _SERVICES}
    )
    if not (result.hostname or result.instance or result.model or result.services):
        return None
    return result
