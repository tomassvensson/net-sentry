"""Measure ICMP round-trip time for already discovered network devices."""

import ipaddress
import platform
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, update
from sqlalchemy.orm import Session

from src.history.pings import add_ping
from src.models import Device, VisibilityWindow
from src.network_discovery import NetworkDevice
from src.platform_utils import console_encoding


@dataclass(frozen=True)
class PingResult:
    """One ping check, distinguishing a missing reply from a local probe error."""

    rtt_ms: float | None
    upper_bound: bool = False
    attempted: bool = True
    ttl: int | None = None  # TTL of the reply: hints at the OS family (see src/device_signatures.py)


def ping_latency(address: str, timeout: float = 1.0) -> PingResult:
    """Return the reply's RTT in ms and whether it is an upper bound.

    Read the time reported by ping, excluding process startup overhead.
    No reply, command errors, and unsupported output return an unknown RTT.
    """
    try:
        ip = ipaddress.ip_address(address)
        if ip.version != 4 or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
            return PingResult(None, attempted=False)
        if platform.system().lower() == "windows":
            command = ["ping", "-n", "1", "-w", str(max(1, int(timeout * 1000))), str(ip)]
        else:
            command = ["ping", "-n", "-c", "1", "-W", str(max(1, int(timeout))), str(ip)]
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding=console_encoding(),
            errors="replace",
            timeout=timeout + 2,
            check=False,
        )
        if result.returncode == 0:
            # Works with English time=, German Zeit=, and sub-millisecond time<1ms replies.
            match = re.search(r"([=<])\s*(\d+(?:[.,]\d+)?)\s*ms", result.stdout, re.IGNORECASE)
            if match:
                ttl = re.search(r"\bttl[=:]\s*(\d{1,3})\b", result.stdout, re.IGNORECASE)
                return PingResult(float(match[2].replace(",", ".")), match[1] == "<", ttl=int(ttl[1]) if ttl else None)
        return PingResult(None, attempted=result.returncode in (0, 1))
    except (ValueError, OSError, subprocess.TimeoutExpired):
        pass
    return PingResult(None, attempted=False)


def record_ping(
    session: Session,
    device: Device,
    result: PingResult,
    checked_at: datetime,
    attempts: int = 1,
    replies: int | None = None,
    window: VisibilityWindow | None = None,
    gap_seconds: int = 300,
) -> None:
    """Atomically accumulate checks, and keep this one for the history; UI jobs and discovery can overlap."""
    if not result.attempted:
        return
    reply_count = int(result.rtt_ms is not None) if replies is None else replies
    session.execute(
        update(Device)
        .where(Device.id == device.id)
        .values(
            ping_attempts=Device.ping_attempts + attempts,
            ping_replies=Device.ping_replies + reply_count,
            ping_statistics_started_at=func.coalesce(Device.ping_statistics_started_at, checked_at),
            ping_rtt_ms=result.rtt_ms,
            ping_rtt_upper_bound=result.upper_bound,
            ping_checked_at=checked_at,
        )
    )
    session.refresh(
        device,
        attribute_names=[
            "ping_attempts",
            "ping_replies",
            "ping_statistics_started_at",
            "ping_rtt_ms",
            "ping_rtt_upper_bound",
            "ping_checked_at",
        ],
    )
    add_ping(session, device.mac_address, checked_at, attempts, reply_count, result.rtt_ms)
    if window is None:
        window = (
            session.query(VisibilityWindow)
            .filter(
                VisibilityWindow.mac_address == device.mac_address,
                VisibilityWindow.first_seen <= checked_at,
                VisibilityWindow.last_seen >= checked_at - timedelta(seconds=gap_seconds),
            )
            .order_by(VisibilityWindow.last_seen.desc())
            .first()
        )
    if window is not None:
        session.execute(
            update(VisibilityWindow)
            .where(VisibilityWindow.id == window.id)
            .values(
                ping_attempts=VisibilityWindow.ping_attempts + attempts,
                ping_replies=VisibilityWindow.ping_replies + reply_count,
                ping_statistics_started_at=func.coalesce(VisibilityWindow.ping_statistics_started_at, checked_at),
            )
        )
        session.refresh(window, attribute_names=["ping_attempts", "ping_replies", "ping_statistics_started_at"])


def measure_network_latency(devices: list[NetworkDevice]) -> None:
    """Ping each distinct known IP once, with bounded parallelism and timeouts."""
    targets = list(dict.fromkeys(device.ip_address for device in devices if device.ip_address))
    if not targets:
        return
    with ThreadPoolExecutor(max_workers=min(8, len(targets)), thread_name_prefix="ping-latency") as pool:
        results = dict(zip(targets, pool.map(ping_latency, targets), strict=True))
    checked_at = datetime.now(UTC)
    for device in devices:
        if device.ip_address in results:
            result = results[device.ip_address]
            device.ping_rtt_ms, device.ping_rtt_upper_bound = result.rtt_ms, result.upper_bound
            device.ping_ttl = result.ttl
            device.ping_checked_at = checked_at if result.attempted else None
            device.ping_attempts = int(result.attempted)
            device.ping_replies = int(result.attempted and result.rtt_ms is not None)
