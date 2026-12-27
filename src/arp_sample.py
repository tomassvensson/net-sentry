"""Short, receive-only ARP evidence sample alongside discovery. No packet retention."""

import ipaddress
import logging
import sys
import threading
import time
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import Engine

from src.adapters import adapters
from src.database import get_session
from src.oui_lookup import is_multicast_mac, normalize_mac

logger = logging.getLogger(__name__)
Key = tuple[str, str, str]


@dataclass
class Sample:
    status: str = "Off"
    links: dict[str, dict[str, Any]] = field(default_factory=dict)
    replies: Counter[Key] = field(default_factory=Counter)
    announcements: Counter[Key] = field(default_factory=Counter)

    def observe(self, packet: Any, interface: str) -> None:
        try:
            frame = packet["ARP"]
            ip = ipaddress.IPv4Address(frame.psrc)
            mac = normalize_mac(str(frame.hwsrc))
            if ip.is_unspecified or ip.is_multicast or is_multicast_mac(mac) or mac == "00:00:00:00:00:00":
                return
            key = (interface, str(ip), mac)
            if frame.op not in (1, 2):
                return
            if str(ip) == frame.pdst or (frame.op == 2 and str(packet.dst).lower() == "ff:ff:ff:ff:ff:ff"):
                self.announcements[key] += 1
            elif frame.op == 2:
                self.replies[key] += 1
        except (IndexError, ValueError, AttributeError, TypeError):
            return


def _listen(sample: Sample) -> None:
    from scapy.all import conf, sniff

    conf.route.resync()
    iface, address, _ = conf.route.route("0.0.0.0")  # nosec B104 - routing lookup only
    if not address or address.startswith("127.") or address == "0.0.0.0":  # nosec B104
        raise RuntimeError("No default interface")
    interface = address if sys.platform == "win32" else str(getattr(iface, "name", iface))
    interfaces = {iface: interface}
    if sys.platform == "win32" and sample.links:
        interfaces = {
            nic: address
            for nic in conf.ifaces.values()
            for address, link in sample.links.items()
            if link["gateways"] and str(getattr(nic, "guid", "")).lower() == link["id"].lower()
        } or interfaces
    start = time.monotonic()
    sniff(
        iface=interfaces,
        filter="arp",
        store=False,
        count=4096,
        timeout=6,
        prn=lambda packet: sample.observe(packet, packet.sniffed_on),
    )
    sample.status = f"Sampled {', '.join(interfaces.values())} for {time.monotonic() - start:.1f}s (4,096 frame limit)"


@contextmanager
def sampling(engine: Engine, enabled: bool) -> Iterator[Sample]:
    from src.events.catalogue import ARP_SPOOFING
    from src.events.store import active_option

    sample = Sample()

    def capture() -> None:
        try:
            _listen(sample)
        except Exception:
            sample.status = "Unavailable · check packet capture permissions and the default interface"
            logger.debug("ARP sampling unavailable", exc_info=True)

    worker = None
    if enabled:
        try:
            with get_session(engine) as session:
                wanted = active_option(session, ARP_SPOOFING, "sample")
            if sys.platform == "win32":
                sample.links = {row["address"]: row for row in adapters()}
            if wanted is True:
                worker = threading.Thread(target=capture, daemon=True, name="arp-sample")
                worker.start()
        except Exception:
            worker = None
            sample.status = "Could not start sampling"
            logger.debug("Could not start ARP sample", exc_info=True)
    result = Sample()
    try:
        yield result
    finally:
        if worker:
            worker.join(timeout=8)
        result.links = sample.links
        if worker and worker.is_alive():
            result.status = "Capture timed out"
        else:
            result.status, result.replies, result.announcements = sample.status, sample.replies, sample.announcements
