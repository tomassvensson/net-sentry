"""Collect identification evidence each scan cycle (see src/identity.py for how evidence is combined).

One :class:`Identifier` lives for the whole collector run, because two sources need state across cycles:
the DHCP listener runs in the background between cycles, and devices are only asked again (DNS, mDNS,
LLMNR, WS-Discovery) every ``identification.reprobe_minutes``, so a scan cycle stays quick and the network
quiet. Routers are polled at most every ``router_poll_minutes`` (ASUS routers allow one admin session).
"""

from __future__ import annotations

import ipaddress
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from functools import partial
from typing import TYPE_CHECKING

from src.device_signatures import dns_evidence, mdns_evidence
from src.dns_probe import llmnr_name, mdns_identity, router_dns_name
from src.network_discovery import discover_default_gateways

if TYPE_CHECKING:
    from collections.abc import Callable
    from datetime import datetime

    from src.config import AppConfig, RouterConfig
    from src.identity import Evidence

logger = logging.getLogger(__name__)

ROUTER_POLL_MINUTES = 10


@dataclass(frozen=True)
class Target:
    """A network device to identify."""

    mac: str
    ip: str


def _probe_worthy(ip: str) -> bool:
    """Only ask devices on local networks (private or link-local IPv4)."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return address.version == 4 and (address.is_private or address.is_link_local) and not address.is_loopback


class Identifier:
    """Gathers evidence per MAC from routers, DHCP, DNS, mDNS, LLMNR and WS-Discovery."""

    def __init__(self, config: AppConfig, clock: Callable[[], float] = time.monotonic) -> None:
        self._config = config
        self._clock = clock
        self._probed_at: dict[str, float] = {}  # mac -> when DNS/mDNS/LLMNR last ran
        self._wsd_at: float | None = None
        self._router_at: dict[int, float] = {}
        self._router_cache: dict[int, dict[str, Evidence]] = {}
        self._dns_servers: list[str] | None = None
        self._dhcp: object | None = None

    # -- lifecycle -----------------------------------------------------------------------------------------
    def start(self) -> None:
        """Start background listeners (DHCP). Safe to call again; failures are logged, not raised."""
        if not self._config.identification.dhcp_listen or self._dhcp is not None:
            return
        from src.dhcp_listener import DhcpListener

        listener = DhcpListener()
        listener.start()
        self._dhcp = listener

    def stop(self) -> None:
        """Stop background listeners."""
        listener = self._dhcp
        self._dhcp = None
        if listener is not None:
            listener.stop()  # type: ignore[attr-defined]

    @property
    def dhcp_error(self) -> str | None:
        """Why the DHCP listener is not running, if it failed to start."""
        return getattr(self._dhcp, "error", None)

    # -- per cycle -------------------------------------------------------------------------------------------
    def collect(self, targets: list[Target]) -> dict[str, list[Evidence]]:
        """Evidence by MAC for this cycle. Sources that are not due yet contribute nothing (stored evidence
        from earlier cycles is kept on the device)."""
        evidence: dict[str, list[Evidence]] = {}

        def add(mac: str, item: Evidence | None) -> None:
            if item is not None:
                evidence.setdefault(mac, []).append(item)

        by_ip = {target.ip: target.mac for target in targets}
        for mac, item in self._router_evidence().items():
            add(mac, item)
        for mac, item in self._dhcp_evidence().items():
            add(mac, item)
        for ip, item in self._wsd_evidence().items():
            if ip in by_ip:
                add(by_ip[ip], item)
        for mac, items in self._probe(targets).items():
            for item in items:
                add(mac, item)
        return evidence

    def _router_evidence(self) -> dict[str, Evidence]:
        if not self._config.routers:
            return {}
        result: dict[str, Evidence] = {}
        now = self._clock()
        for index, router in enumerate(self._config.routers):
            last = self._router_at.get(index)
            if last is None or now - last >= ROUTER_POLL_MINUTES * 60:
                self._router_at[index] = now
                self._router_cache[index] = _poll_router(router)
            for mac, item in self._router_cache.get(index, {}).items():
                result.setdefault(mac, item)  # the first configured router wins for a MAC
        return result

    def _dhcp_evidence(self) -> dict[str, Evidence]:
        if self._dhcp is None:
            return {}
        from src.dhcp_listener import dhcp_evidence

        result = {}
        for mac, observation in self._dhcp.snapshot().items():  # type: ignore[attr-defined]
            item = dhcp_evidence(observation)
            if item is not None:
                result[mac] = item
        return result

    def dhcp_servers(self) -> dict[str, datetime] | None:
        """DHCP servers clients chose, or None while not listening."""
        if self._dhcp is None or not self._dhcp.running:  # type: ignore[attr-defined]
            return None
        return dict(self._dhcp.servers())  # type: ignore[attr-defined]

    def _due(self, last: float | None) -> bool:
        interval = self._config.identification.reprobe_minutes * 60
        return last is None or self._clock() - last >= interval

    def _wsd_evidence(self) -> dict[str, Evidence]:
        ident = self._config.identification
        if not ident.wsd or not self._due(self._wsd_at):
            return {}
        self._wsd_at = self._clock()
        from src.wsd_scanner import discover_wsd_evidence

        try:
            return discover_wsd_evidence(timeout=max(2.0, ident.timeout_seconds * 2))
        except Exception:
            logger.exception("WS-Discovery failed")
            return {}

    def dns_servers(self) -> list[str]:
        """Configured DNS servers, or the default gateways (looked up once)."""
        if self._config.identification.dns_servers:
            return list(self._config.identification.dns_servers)
        if self._dns_servers is None:
            self._dns_servers = discover_default_gateways()
            logger.info("Reverse DNS via router: %s", ", ".join(self._dns_servers) or "no default gateway found")
        return self._dns_servers

    def _probe(self, targets: list[Target]) -> dict[str, list[Evidence]]:
        """DNS, mDNS and LLMNR lookups for devices that are due, all in parallel."""
        ident = self._config.identification
        if not (ident.router_dns or ident.mdns_unicast or ident.llmnr):
            return {}
        servers = self.dns_servers() if ident.router_dns else []
        due = []
        for target in {t.mac: t for t in targets if _probe_worthy(t.ip)}.values():
            if self._due(self._probed_at.get(target.mac)):
                self._probed_at[target.mac] = self._clock()
                due.append(target)
        if not due:
            return {}
        timeout = ident.timeout_seconds
        jobs: list[tuple[str, Callable[[], Evidence | None]]] = []
        for target in due:
            ip = target.ip
            if servers and ip not in servers:
                jobs.append((target.mac, partial(_router_dns, ip, servers, timeout)))
            if ident.mdns_unicast:
                jobs.append((target.mac, partial(_mdns, ip, timeout)))
            if ident.llmnr:
                jobs.append((target.mac, partial(_llmnr, ip, timeout)))
        results: dict[str, list[Evidence]] = {}
        with ThreadPoolExecutor(max_workers=min(ident.max_workers, len(jobs)), thread_name_prefix="identify") as pool:
            futures = [(mac, pool.submit(job)) for mac, job in jobs]
            for mac, future in futures:
                try:
                    item = future.result()
                except Exception:
                    logger.debug("Identification probe failed for %s", mac, exc_info=True)
                    continue
                if item is not None:
                    results.setdefault(mac, []).append(item)
        logger.info("Identification: asked %d device(s), %d answered.", len(due), len(results))
        return results


def _poll_router(router: RouterConfig) -> dict[str, Evidence]:
    """Evidence by MAC from one router's client list; {} (and a log line) when the router cannot be read."""
    from src.routers import RouterError, fetch_router_clients, router_evidence_by_mac

    try:
        clients = fetch_router_clients(router)
    except RouterError as exc:
        logger.warning("%s: could not read the client list: %s", router.label, exc)
        return {}
    except Exception:
        logger.exception("%s: unexpected error reading the client list", router.label)
        return {}
    logger.info("%s: %d client(s) in the router's list.", router.label, len(clients))
    return router_evidence_by_mac(clients)


def _router_dns(ip: str, servers: list[str], timeout: float) -> Evidence | None:
    return dns_evidence("dns", router_dns_name(ip, servers, timeout), ip)


def _llmnr(ip: str, timeout: float) -> Evidence | None:
    return dns_evidence("llmnr", llmnr_name(ip, timeout), ip)


def _mdns(ip: str, timeout: float) -> Evidence | None:
    info = mdns_identity(ip, timeout)
    return mdns_evidence(info) if info else None


_identifier: Identifier | None = None
_identifier_lock = threading.Lock()


def observed_dhcp_servers(config: AppConfig) -> dict[str, datetime] | None:
    """For the second-DHCP-server alert."""
    if not config.identification.dhcp_listen:
        return None
    return get_identifier(config).dhcp_servers()


def get_identifier(config: AppConfig) -> Identifier:
    """The collector's identifier, created and started on first use."""
    global _identifier  # noqa: PLW0603  # lazily created module-level singleton
    with _identifier_lock:
        if _identifier is None or _identifier._config is not config:
            if _identifier is not None:
                _identifier.stop()
            _identifier = Identifier(config)
            _identifier.start()
        return _identifier
