"""SNMP scanner for Net Sentry.

Uses SNMPv2c to query devices on the local network for system information
(sysDescr, sysName, sysContact, sysLocation) via the SNMPv2-MIB.

The scanner is implemented as a :class:`~src.scanner_plugin.ScannerPlugin`
so it is automatically loaded and run if ``pysnmp-lextudio`` is installed and
SNMP scanning is enabled in config.

Typical workflow
----------------
1. Do an ARP or ping-sweep first to get candidate IPs.
2. For each responding IP, walk/get the standard System group OIDs.
3. Return :class:`~src.scanner_plugin.ScanResult` objects.

Configuration (config.yaml)
----------------------------
Typical keys:
- enabled: true
- community: "public"
- port: 161
- timeout_seconds: 2
- retries: 1
- subnet: "192.168.1.0/24"
- max_hosts: 254
- oids: standard System MIB OIDs (optional override)
"""

import asyncio
import logging
import platform
import threading
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from ipaddress import IPv4Network
from itertools import islice
from typing import Any

from src.platform_utils import console_encoding
from src.scan_health import report_failure
from src.scanner_plugin import ScannerPlugin, ScanResult

logger = logging.getLogger(__name__)

_MAX_CONCURRENT_QUERIES = 32

# Standard SNMP System MIB OIDs
_OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
_OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"
_OID_SYS_CONTACT = "1.3.6.1.2.1.1.4.0"
_OID_SYS_LOCATION = "1.3.6.1.2.1.1.6.0"
_DEFAULT_OIDS = (_OID_SYS_DESCR, _OID_SYS_NAME, _OID_SYS_CONTACT, _OID_SYS_LOCATION)


@dataclass
class SnmpDeviceInfo:
    """Information collected about a device via SNMP.

    Attributes:
        ip_address: IPv4 address of the device.
        sys_descr: SNMP sysDescr (OS and hardware description).
        sys_name: SNMP sysName (hostname).
        sys_contact: SNMP sysContact.
        sys_location: SNMP sysLocation.
        scan_time: When the information was collected.
        raw: Raw OID-value mapping.
    """

    ip_address: str
    sys_descr: str = ""
    sys_name: str = ""
    sys_contact: str = ""
    sys_location: str = ""
    scan_time: datetime = field(default_factory=lambda: datetime.now(UTC))
    raw: dict[str, str] = field(default_factory=dict)


def _resolve_mac_from_ip(ip_address: str) -> str | None:
    """Look up the MAC address for an IPv4 address via the OS ARP cache.

    This is a best-effort lookup; it will only work if the IP has been
    recently contacted (so it is in the local ARP table).

    Args:
        ip_address: IPv4 address string.

    Returns:
        MAC address string (colon-separated lower-case) or ``None``.
    """
    import re  # noqa: PLC0415
    import subprocess  # noqa: PLC0415

    try:
        is_windows = platform.system().lower() == "windows"
        result = subprocess.run(
            ["arp", "-a", ip_address] if is_windows else ["ip", "neigh", "show", ip_address],
            capture_output=True,
            text=True,
            encoding=console_encoding(),
            errors="replace",
            check=False,
            timeout=3,
        )
        # Look for a MAC address pattern in the output
        mac_match = re.search(r"([0-9a-fA-F]{2}[:\-]){5}[0-9a-fA-F]{2}", result.stdout)
        if mac_match:
            return mac_match.group(0).replace("-", ":").lower()
    except Exception:
        logger.debug("ARP lookup failed for %s", ip_address)
    return None


async def _snmp_get_async(
    ip_address: str,
    community: str,
    port: int,
    retries: int,
    var_binds: list[Any],
    timeout: float = 2,  # noqa: ASYNC109  # passed to pysnmp, which does the waiting
) -> "SnmpDeviceInfo | None":
    """Async SNMP GET coroutine (requires pysnmp to be importable)."""
    from pysnmp.hlapi.asyncio import (  # noqa: PLC0415
        CommunityData,
        ContextData,
        SnmpEngine,
        UdpTransportTarget,
        get_cmd,
    )

    engine = SnmpEngine()
    auth = CommunityData(community, mpModel=1)  # mpModel=1 → SNMPv2c
    try:
        transport = await UdpTransportTarget.create((ip_address, port), timeout=timeout, retries=retries)
        error_indication, error_status, error_index, result = await get_cmd(
            engine, auth, transport, ContextData(), *var_binds
        )
    finally:
        engine.close_dispatcher()

    if error_indication:
        logger.debug("SNMP error for %s: %s", ip_address, error_indication)
        return None
    if error_status:
        idx = int(error_index) - 1 if error_index else None
        faulty_oid = result[idx][0] if idx is not None and 0 <= idx < len(result) else "?"
        logger.debug("SNMP error-status for %s: %s at %s", ip_address, error_status.prettyPrint(), faulty_oid)
        return None

    raw: dict[str, str] = {}
    for var_bind in result:
        oid_str, val = str(var_bind[0]), str(var_bind[1])
        raw[oid_str] = val

    info = SnmpDeviceInfo(ip_address=ip_address, raw=raw)
    info.sys_descr = raw.get(_OID_SYS_DESCR, raw.get(f"{_OID_SYS_DESCR}.0", ""))
    info.sys_name = raw.get(_OID_SYS_NAME, raw.get(f"{_OID_SYS_NAME}.0", ""))
    info.sys_contact = raw.get(_OID_SYS_CONTACT, raw.get(f"{_OID_SYS_CONTACT}.0", ""))
    info.sys_location = raw.get(_OID_SYS_LOCATION, raw.get(f"{_OID_SYS_LOCATION}.0", ""))
    return info


def query_snmp_device(
    ip_address: str,
    community: str = "public",
    port: int = 161,
    timeout: int = 2,
    retries: int = 1,
    oids: tuple[str, ...] = _DEFAULT_OIDS,
) -> SnmpDeviceInfo | None:
    """Query a single device via SNMPv2c GET.

    Args:
        ip_address: Target IPv4 address.
        community: SNMP community string.
        port: SNMP UDP port (default 161).
        timeout: Per-request timeout in seconds.
        retries: Number of retries on timeout.
        oids: OID strings to GET.

    Returns:
        :class:`SnmpDeviceInfo` on success, ``None`` if unreachable or
        SNMP not supported.
    """
    try:
        from pysnmp.hlapi.asyncio import ObjectIdentity, ObjectType  # noqa: PLC0415
    except ImportError:
        logger.warning("pysnmp is not installed — SNMP scanning unavailable")
        return None

    var_binds: list[Any] = [ObjectType(ObjectIdentity(oid)) for oid in oids]

    async def _coro() -> SnmpDeviceInfo | None:
        try:
            # The extra second lets pysnmp's own per-try timeouts report the result first.
            async with asyncio.timeout(timeout * (retries + 1) + 1):
                return await _snmp_get_async(ip_address, community, port, retries, var_binds, timeout)
        except (TimeoutError, OSError):
            logger.debug("SNMP query failed for %s", ip_address, exc_info=True)
            return None

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(_coro())

    result: SnmpDeviceInfo | None = None
    error: Exception | None = None

    def _run_in_thread() -> None:
        nonlocal error, result
        try:
            result = asyncio.run(_coro())
        except Exception as exc:  # noqa: BLE001 — re-raised in caller
            error = exc

    thread = threading.Thread(target=_run_in_thread, name="snmp-query", daemon=True)
    thread.start()
    thread.join()
    if error is not None:
        raise error
    return result


def scan_snmp_devices(
    hosts: Iterable[str],
    community: str = "public",
    port: int = 161,
    timeout: int = 2,
    retries: int = 1,
    max_hosts: int = 254,
    oids: tuple[str, ...] = _DEFAULT_OIDS,
) -> list[SnmpDeviceInfo]:
    """Query a list of hosts via SNMP and return those that respond.

    Args:
        hosts: IPv4 address strings to query.
        community: SNMP community string.
        port: SNMP UDP port.
        timeout: Per-request timeout in seconds.
        retries: Number of retries.
        max_hosts: Maximum number of hosts to scan (protects against large
                   subnets).
        oids: OID strings to GET.

    Returns:
        List of :class:`SnmpDeviceInfo` for responding hosts.
    """
    targets = list(islice(hosts, max_hosts + 1))
    if len(targets) > max_hosts:
        targets.pop()
        logger.info("SNMP scan reached max_hosts limit (%d)", max_hosts)

    def query(host: str) -> SnmpDeviceInfo | None:
        return query_snmp_device(host, community=community, port=port, timeout=timeout, retries=retries, oids=oids)

    # Most addresses in a subnet never answer, so querying them one by one could take many minutes.
    with ThreadPoolExecutor(max_workers=_MAX_CONCURRENT_QUERIES) as pool:
        results = [info for info in pool.map(query, targets) if info is not None]

    logger.info("SNMP scan: %d/%d hosts responded", len(results), len(targets))
    return results


# ---------------------------------------------------------------------------
# Plugin implementation
# ---------------------------------------------------------------------------


class SnmpScanner(ScannerPlugin):
    """Net Sentry scanner plugin for SNMP device discovery.

    Registered automatically via the ``net_sentry.scanners`` entry-point
    group in :file:`pyproject.toml`.
    """

    name = "snmp"
    description = "SNMPv2c system-info query for local network devices (pysnmp)"

    def is_enabled(self, config: Any) -> bool:
        """Return True when either ``snmp.enabled`` or ``scan.snmp_enabled`` is set."""
        snmp_cfg: Any = getattr(config, "snmp", None)
        scan_cfg: Any = getattr(config, "scan", None)
        return getattr(snmp_cfg, "enabled", False) is True or getattr(scan_cfg, "snmp_enabled", False) is True

    def is_available(self) -> bool:
        """Return True when pysnmp is installed."""
        try:
            import pysnmp  # noqa: F401

            return True
        except ImportError:
            return False

    def scan(self, config: Any) -> list[Any]:
        """Perform an SNMP scan using config.snmp settings.

        Requires a list of target IPs.  If ``config.snmp`` provides a
        ``subnet`` (e.g. ``"192.168.1.0/24"``), all host addresses in that
        subnet are queried.  Otherwise returns an empty list.

        Args:
            config: :class:`~src.config.AppConfig` instance.

        Returns:
            List of :class:`~src.scanner_plugin.ScanResult` objects.
        """
        snmp_cfg: Any = getattr(config, "snmp", None)
        if snmp_cfg is None or not self.is_enabled(config):
            return []

        community = getattr(snmp_cfg, "community", "public")
        port = getattr(snmp_cfg, "port", 161)
        timeout = getattr(snmp_cfg, "timeout_seconds", getattr(snmp_cfg, "timeout", 2))
        retries = getattr(snmp_cfg, "retries", 1)
        max_hosts = getattr(snmp_cfg, "max_hosts", 254)
        subnet = getattr(snmp_cfg, "subnet", None)

        target_hosts = getattr(snmp_cfg, "target_hosts", None)
        hosts = target_hosts[:max_hosts] if isinstance(target_hosts, list) else []
        if subnet:
            try:
                hosts += [str(ip) for ip in islice(IPv4Network(subnet, strict=False).hosts(), max_hosts - len(hosts))]
            except ValueError:
                logger.error("SNMP scanner: invalid subnet %r", subnet)
                report_failure("snmp.subnet is not a valid subnet")
                return []
        if not hosts:
            logger.info("SNMP scanner: no subnet or target_hosts configured — skipping")
            report_failure("no snmp.subnet or snmp.target_hosts configured")
            return []

        infos = scan_snmp_devices(
            hosts,
            community=community,
            port=port,
            timeout=timeout,
            retries=retries,
            max_hosts=max_hosts,
        )

        scan_results: list[ScanResult] = []
        for info in infos:
            mac = _resolve_mac_from_ip(info.ip_address)
            if not mac:
                # Use a synthetic MAC derived from the IP as a fallback identifier
                from src.device_dedup import snmp_synthetic_mac

                mac = snmp_synthetic_mac(info.ip_address)
                logger.debug("No ARP entry for %s; using synthetic MAC %s", info.ip_address, mac)

            name = info.sys_name or info.ip_address
            scan_results.append(
                ScanResult(
                    mac_address=mac,
                    device_type="snmp",
                    source=self.name,
                    scan_time=info.scan_time,
                    device_name=name,
                    ip_address=info.ip_address,
                    extra={
                        "sys_descr": info.sys_descr,
                        "sys_contact": info.sys_contact,
                        "sys_location": info.sys_location,
                    },
                )
            )

        return scan_results
