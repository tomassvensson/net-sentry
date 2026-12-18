"""Bounded, on-demand port scans for devices already in the database."""

from collections.abc import Sized
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from threading import Lock
from typing import Any

from sqlalchemy import func
from sqlalchemy.engine import Engine

from src import identity
from src.config import PortScanConfig
from src.database import get_session
from src.device_signatures import port_evidence
from src.events.engine import evaluate_port_scan
from src.events.facts import PortScanObservation
from src.models import Device, VisibilityWindow
from src.network_latency import ping_latency, record_ping
from src.port_scanner import decode_open_ports, encode_open_ports, merge_open_ports, scan_host_ports
from src.service_probe import UDP_PREFIX, probe_port, probe_udp
from src.udp_scanner import UdpPort, decode_udp_ports, encode_udp_ports, merge_udp_ports, scan_host_udp_ports

FULL_TCP_PORTS = range(1, 65536)


def can_scan(address: str | None) -> bool:
    """Keep browser-initiated scans on private IPv4 networks."""
    try:
        value = ip_address(address or "")
        return (
            value.version == 4
            and value.is_private
            and not (
                value.is_loopback
                or value.is_link_local
                or value.is_multicast
                or value.is_unspecified
                or value.is_reserved
            )
        )
    except ValueError:
        return False


class WebPortScan:
    """Keep one job at a time, with progress shared by all browser tabs."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._status: dict[str, Any] = self._new_status("idle", 0)

    @staticmethod
    def _new_status(
        state: str, total: int, full: bool = False, udp: bool = False, kind: str = "scan"
    ) -> dict[str, Any]:
        return {
            "state": state,
            "total": total,
            "completed": 0,
            "failed": 0,
            "deferred": 0,
            "full": full,
            "udp": udp,
            "kind": kind,  # "scan", or "identify" for reading what answers on the open ports
            "ports_total": len(FULL_TCP_PORTS) * total if full else 0,
            "ports_done": 0,
            "open_found": 0,
            "open_before": 0,  # open ports of the devices already done in a full scan
        }

    def status(self) -> dict[str, Any]:
        """Return a snapshot of the current or most recent job."""
        with self._lock:
            return self._status.copy()

    def reserve(self, total: int, full: bool = False, udp: bool = False, kind: str = "scan") -> dict[str, Any]:
        """Reserve the worker before returning the HTTP response."""
        with self._lock:
            if self._status["state"] == "running":
                raise RuntimeError("A port scan is already running")
            self._status = self._new_status("running", total, full, udp, kind)
            return self._status.copy()

    def cancel_reservation(self) -> None:
        """Release the worker if the durable request could not be saved."""
        with self._lock:
            self._status["state"] = "failed"
            self._status["failed"] = self._status["total"]

    def run(
        self,
        engine: Engine,
        targets: list[tuple[str, str]],
        settings: PortScanConfig,
        gap_seconds: int = 300,
        merge: bool = False,
        udp: bool = False,
    ) -> None:
        """Scan outside DB transactions, persisting each completed host separately.

        ``merge`` keeps the ports found earlier next to the new ones; otherwise the new result replaces them.
        ``udp`` probes the UDP shortlist instead of the TCP ports.
        """
        try:
            with ThreadPoolExecutor(max_workers=max(1, min(settings.host_workers, 8))) as pool:
                list(
                    pool.map(
                        lambda target: self._scan(engine, target, settings, gap_seconds, merge=merge, udp=udp), targets
                    )
                )
        finally:
            with self._lock:
                self._status["state"] = "completed" if not self._status["failed"] else "failed"

    def run_full(
        self,
        engine: Engine,
        targets: list[tuple[str, str]],
        settings: PortScanConfig,
        gap_seconds: int = 300,
        merge: bool = False,
        udp: bool = False,
    ) -> None:
        """Scan every TCP (or UDP) port of each device, one device after the other, reporting per-port progress."""
        try:
            for target in targets:
                self._scan(engine, target, settings, gap_seconds, full=True, merge=merge, udp=udp)
        finally:
            with self._lock:
                self._status["state"] = "completed" if not self._status["failed"] else "failed"

    def run_identify(
        self, engine: Engine, targets: list[tuple[str, str]], settings: PortScanConfig, gap_seconds: int = 300
    ) -> None:
        """Read what answers on each open TCP port of each device, one device after the other."""
        try:
            for mac, address in targets:
                self._identify(engine, mac, address, settings, gap_seconds)
        finally:
            with self._lock:
                self._status["state"] = "completed" if not self._status["failed"] else "failed"

    def _identify(self, engine: Engine, mac: str, address: str, settings: PortScanConfig, gap_seconds: int) -> None:
        failed = deferred = False
        try:
            if not self._reachable(engine, mac, address, gap_seconds):
                deferred = True
                return
            with get_session(engine) as session:
                device = session.query(Device).filter_by(mac_address=mac, ip_address=address).first()
                ports = [port.port for port in decode_open_ports(device.open_ports if device else None)]
                udp_ports = [port.port for port in decode_udp_ports(device.open_udp_ports if device else None)]
            with ThreadPoolExecutor(max_workers=max(1, min(settings.probe_workers, 64))) as pool:
                timeout = settings.probe_timeout_seconds
                found = list(pool.map(lambda port: probe_port(address, port, timeout), ports))
                found_udp = list(pool.map(lambda port: probe_udp(address, port, timeout), udp_ports))
            with get_session(engine) as session:
                device = session.query(Device).filter_by(mac_address=mac, ip_address=address).first()
                if device is None:
                    raise ValueError("Device address changed during scan")
                device.service_info = {str(info.port): info.as_dict() for info in found} | {
                    UDP_PREFIX + str(info.port): info.as_dict() for info in found_udp
                }
                device.services_probed_at = datetime.now(UTC)
                device.keep_activity_time()
        except Exception:
            failed = True
        finally:
            with self._lock:
                self._status["completed"] += 1
                self._status["failed"] += int(failed)
                self._status["deferred"] += int(deferred)

    def _scan_udp(
        self, engine: Engine, mac: str, address: str, settings: PortScanConfig, full: bool, merge: bool
    ) -> int:
        """Probe the UDP ports of one device and store them in their own column. Returns how many answered."""
        if full:
            ports = scan_host_udp_ports(
                address,
                list(FULL_TCP_PORTS),
                timeout=settings.full_udp_timeout_seconds,
                max_workers=min(settings.full_udp_workers, 1024),
                retries=0,
                on_progress=self._full_progress,
            )
        else:
            ports = scan_host_udp_ports(
                address,
                settings.udp_ports,
                timeout=settings.udp_timeout_seconds,
                max_workers=min(settings.max_workers, 200),
                retries=settings.udp_retries,
            )
        with get_session(engine) as session:
            device = session.query(Device).filter_by(mac_address=mac, ip_address=address).first()
            if device is None:
                raise ValueError("Device address changed during scan")
            kept = merge_udp_ports(device.open_udp_ports, ports) if merge else ports
            device.open_udp_ports = encode_udp_ports(kept) if kept else ""
            if full:
                device.full_udp_scan_at = datetime.now(UTC)
            else:
                device.quick_udp_scan_at = datetime.now(UTC)
            device.keep_activity_time()
        return sum(1 for port in ports if isinstance(port, UdpPort) and port.state == "open")

    def _full_progress(self, done: int, found: Sized) -> None:
        if done % 256 and done != len(FULL_TCP_PORTS):
            return  # Keep lock traffic low.
        with self._lock:
            # Over all devices of the job: the ones before this one are counted in full.
            self._status["ports_done"] = self._status["completed"] * len(FULL_TCP_PORTS) + done
            self._status["open_found"] = self._status["open_before"] + len(found)

    def retry_pending(self, engine: Engine, settings: PortScanConfig, gap_seconds: int = 300) -> None:
        """Retry durable requests after each discovery cycle, even with automatic scans disabled."""
        with get_session(engine) as session:
            pending = (
                session.query(Device)
                .filter(Device.port_scan_requested_at.is_not(None), Device.merged_into.is_(None))
                .all()
            )
            targets = [(d.mac_address, d.ip_address) for d in pending if d.ip_address and can_scan(d.ip_address)]
        if not targets:
            return
        try:
            self.reserve(len(targets))
        except RuntimeError:
            return  # The active job will finish first; requests remain durable.
        # Nobody was asked about these: never delete what is known.
        self.run(engine, targets, settings, gap_seconds, merge=True)

    def _reachable(self, engine: Engine, mac: str, address: str, gap_seconds: int) -> bool:
        """A recent sighting is sufficient, including devices that block ICMP."""
        with get_session(engine) as session:
            if session.query(Device).filter_by(mac_address=mac, ip_address=address).first() is None:
                return False
            last_seen = (
                session.query(func.max(VisibilityWindow.last_seen)).filter(VisibilityWindow.mac_address == mac).scalar()
            )
        if last_seen is not None:
            last_seen = last_seen.replace(tzinfo=UTC) if last_seen.tzinfo is None else last_seen
            if last_seen >= datetime.now(UTC) - timedelta(seconds=gap_seconds):
                return True
        result = ping_latency(address)
        with get_session(engine) as session:
            device = session.query(Device).filter_by(mac_address=mac, ip_address=address).first()
            if device is not None:
                record_ping(session, device, result, datetime.now(UTC), gap_seconds=gap_seconds)
        return result.rtt_ms is not None and device is not None

    def _scan(
        self,
        engine: Engine,
        target: tuple[str, str],
        settings: PortScanConfig,
        gap_seconds: int,
        full: bool = False,
        merge: bool = False,
        udp: bool = False,
    ) -> None:
        mac, address = target
        failed = False
        deferred = False
        found = 0
        try:
            if not self._reachable(engine, mac, address, gap_seconds):
                deferred = True
                return
            if udp:
                found = self._scan_udp(engine, mac, address, settings, full, merge)
                return
            if full:
                ports = scan_host_ports(
                    address,
                    ports=list(FULL_TCP_PORTS),
                    timeout=settings.full_scan_timeout_seconds,
                    max_workers=min(settings.full_scan_workers, 1024),
                    on_progress=self._full_progress,
                )
            else:
                ports = scan_host_ports(
                    address,
                    ports=settings.ports,
                    timeout=settings.timeout_seconds,
                    max_workers=min(settings.max_workers, 200),
                )
            found = len(ports)
            with get_session(engine) as session:
                device = session.query(Device).filter_by(mac_address=mac, ip_address=address).first()
                if device is None:
                    raise ValueError("Device address changed during scan")
                before = device.open_ports
                kept = merge_open_ports(before, ports) if merge else ports
                device.open_ports = encode_open_ports(kept) if kept else ""
                if full:
                    device.full_port_scan_at = datetime.now(UTC)
                else:
                    device.quick_port_scan_at = datetime.now(UTC)
                device.port_scan_requested_at = None
                device.keep_activity_time()
                _apply_port_evidence(device)
            observation = PortScanObservation(
                mac=mac,
                ip=address,
                open_ports={port.port: port.service for port in ports},
                probed=frozenset(FULL_TCP_PORTS if full else settings.ports),
                before=before,
                reliable=(bool(ports) or not before) and not merge,  # a merge closes nothing
            )
            evaluate_port_scan(engine, observation, datetime.now(UTC))
        except Exception:
            # Keep cached results on errors, and expose failure counts without private identifiers.
            failed = True
        finally:
            with self._lock:
                self._status["completed"] += 1
                self._status["failed"] += int(failed)
                self._status["deferred"] += int(deferred)
                if full:
                    self._status["ports_done"] = self._status["completed"] * len(FULL_TCP_PORTS)
                    self._status["open_found"] = self._status["open_before"] + found
                    self._status["open_before"] = self._status["open_found"]


web_port_scan = WebPortScan()


def _apply_port_evidence(device: Device) -> None:
    """Use the new scan result for identification right away instead of in the next collector cycle."""
    evidence = port_evidence(device.open_ports)
    identity.apply(device, [evidence] if evidence else [], clear=() if evidence else ("ports",))
