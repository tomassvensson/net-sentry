"""Promiscuous/monitor mode WiFi scanner using scapy.

Captures raw 802.11 frames in monitor mode to detect devices
that are not associated with the network (probe requests, beacons, etc.).

Requires:
- A monitor-mode capable adapter (e.g. Goshyda AR9271) already switched to
  monitor mode, for example: ``sudo iw dev wlan0 set type monitor``
- Root privileges, or CAP_NET_RAW for capture and CAP_NET_ADMIN for channel hopping
- scapy (pip install net-sentry[monitor])
- ``iw`` for channel hopping (Linux)
- Npcap with raw 802.11 support and WlanHelper (Windows)

IMPORTANT: Devices detected this way do NOT get network access.
The adapter operates in passive receive-only monitor mode.
"""

import contextlib
import logging
import os
import platform
import shutil
import subprocess
import sys
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from src.models import RadioCapture
from src.radio_diagnostics import CaptureDiagnostics
from src.scan_health import report_failure
from src.wifi_metadata import merge_metadata, observe_wifi_packet

logger = logging.getLogger(__name__)
live_radio: dict[str, Any] = {}

# Channels to hop through. Ones the adapter or regulatory domain rejects are dropped at runtime.
_HOP_CHANNELS = (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 36, 40, 44, 48, 149, 153, 157, 161)
# Linux link types for monitor mode: ARPHRD_IEEE80211, ARPHRD_IEEE80211_PRISM, ARPHRD_IEEE80211_RADIOTAP.
_MONITOR_LINK_TYPES = frozenset({"801", "802", "803"})
_DOT11_MANAGEMENT = 0
_DOT11_DATA = 2


@dataclass
class MonitorModeDevice:
    """A device detected via monitor mode capture."""

    mac_address: str
    signal_dbm: float | None = None
    frame_type: str = ""  # beacon, probe_request, probe_response, data
    ssid: str | None = None
    vendor: str | None = None
    channel: int | None = None
    scan_time: datetime = field(default_factory=lambda: datetime.now(UTC))
    probed_ssids: list[str] = field(default_factory=list)
    """All unique SSIDs this device was observed probing for."""
    is_access_point: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)
    """True once the device has sent a beacon or probe response."""

    def __repr__(self) -> str:
        """Return string representation."""
        return f"<MonitorModeDevice(mac={self.mac_address}, signal={self.signal_dbm}dBm, type={self.frame_type})>"


class MonitorCapture(list[MonitorModeDevice]):
    """Device discoveries with the aggregate quality summary of their capture."""

    def __init__(self, devices: list[MonitorModeDevice], diagnostics: RadioCapture) -> None:
        super().__init__(devices)
        self.diagnostics = diagnostics
        stats: dict[str, Any] = {"requests": 0, "responses": 0, "channels": {}, "signals": {}}
        for device in devices:
            for kind, field_name in (("probe_request", "requests"), ("probe_response", "responses")):
                sample = device.metadata.get(kind, {})
                stats[field_name] += sample.get("count", 0)
                for group in ("channels", "signals"):
                    for label, count in sample.get(group, {}).items():
                        stats[group][label] = stats[group].get(label, 0) + count
        diagnostics.probe_stats = stats


@dataclass
class ProbeRequest:
    """A single 802.11 probe-request frame captured from a device.

    Probe requests are management frames broadcast by WiFi clients to find
    known networks.  Collecting these reveals which SSIDs a device has
    previously connected to.

    Attributes:
        mac_address: Source MAC of the probing device.
        probed_ssid: The SSID being probed (empty string = wildcard/broadcast probe).
        signal_dbm: Received signal strength in dBm, or ``None`` if unavailable.
        scan_time: When the frame was captured.
    """

    mac_address: str
    probed_ssid: str
    signal_dbm: float | None = None
    scan_time: datetime = field(default_factory=lambda: datetime.now(UTC))


def is_scapy_available() -> bool:
    """Check if scapy is installed.

    Returns:
        True if scapy can be imported.
    """
    try:
        import scapy.all  # noqa: F401

        return True
    except ImportError:
        return False


def _interface_problem(interface: str) -> str | None:
    """Return why *interface* cannot capture 802.11 frames, or ``None`` if it looks usable."""
    system_name = platform.system().lower()
    if system_name == "windows":
        return _windows_interface_problem(interface)
    if system_name != "linux":
        return "monitor mode capture is supported on Linux and Windows with Npcap"
    link_type_file = Path("/sys/class/net") / interface / "type"
    try:
        link_type = link_type_file.read_text(encoding="ascii").strip()
    except OSError:
        return f"interface {interface} does not exist"
    if link_type not in _MONITOR_LINK_TYPES:
        return f"interface {interface} is not in monitor mode (try: sudo iw dev {interface} set type monitor)"
    return None


def _windows_wlan_helper() -> str | None:
    """Find Npcap's WiFi mode/channel helper in its documented installation directory."""
    helper = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32" / "Npcap" / "WlanHelper.exe"
    return str(helper) if helper.is_file() else None


def _windows_raw_capture_enabled() -> bool:
    """Check Npcap's raw 802.11 installation option without changing the driver."""
    if sys.platform != "win32":
        return False
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\npcap\Parameters") as key:
            value, _ = winreg.QueryValueEx(key, "Dot11Support")
            return bool(value)
    except OSError:
        return False


def _windows_interface_problem(interface: str) -> str | None:
    """Require raw capture support and an explicitly prepared Windows monitor adapter."""
    helper = _windows_wlan_helper()
    if helper is None:
        return "install Npcap with 'Support raw 802.11 traffic (and monitor mode) for wireless adapters' enabled"
    if not _windows_raw_capture_enabled():
        return "Npcap raw 802.11 support is disabled; reinstall Npcap with its raw 802.11/monitor-mode option enabled"
    try:
        result = subprocess.run(
            [helper, interface, "mode"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return f"cannot query monitor mode on {interface}; run Npcap WlanHelper as Administrator"
    if result.returncode != 0:
        return f"cannot query monitor mode on {interface}; check the adapter name and Administrator permissions"
    if result.stdout.strip().lower() != "monitor":
        return f'{interface} is not in monitor mode; run as Administrator: "{helper}" "{interface}" mode monitor'
    return None


class _ChannelHopper:
    """Cycle a monitor-mode interface through WiFi channels on a background thread."""

    def __init__(self, interface: str, interval_seconds: float) -> None:
        self._interface = interface
        self._interval_seconds = interval_seconds
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True, name="wifi-channel-hopper")

    def __enter__(self) -> "_ChannelHopper":
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._stop.set()
        self._thread.join(timeout=5)

    def _set_channel(self, tool_path: str, channel: int) -> bool:
        if platform.system().lower() == "windows":
            command = [tool_path, self._interface, "channel", str(channel)]
        else:
            command = [tool_path, "dev", self._interface, "set", "channel", str(channel)]
        try:
            return subprocess.run(command, capture_output=True, timeout=5, check=False).returncode == 0  # noqa: S603
        except (OSError, subprocess.SubprocessError):
            return False

    def _run(self) -> None:
        windows = platform.system().lower() == "windows"
        tool_path = _windows_wlan_helper() if windows else shutil.which("iw")
        if tool_path is None:
            tool_name = "Npcap WlanHelper" if windows else "the iw command"
            logger.warning("Channel hopping needs %s; capturing on the current channel only.", tool_name)
            return
        channels = list(_HOP_CHANNELS)
        while channels and not self._stop.is_set():
            for channel in list(channels):
                if self._stop.is_set():
                    return
                if not self._set_channel(tool_path, channel):
                    channels.remove(channel)
                    continue
                live_radio["channel"] = channel
                self._stop.wait(self._interval_seconds)
        if not channels:
            logger.warning(
                "Could not change channel on %s; capturing on the current channel only. "
                "Hopping needs Administrator on Windows, or root/CAP_NET_ADMIN on Linux.",
                self._interface,
            )


def scan_monitor_mode(
    interface: str = "wlan0mon",
    duration_seconds: int = 30,
    channel_hop: bool = True,
    hop_interval_seconds: float = 0.5,
    should_stop: Callable[[], bool] | None = None,
) -> list[MonitorModeDevice]:
    """Capture WiFi frames in monitor mode.

    This puts the adapter in passive receive mode and captures
    802.11 management and data frames. The adapter does NOT
    transmit or associate — detected devices get no network access.

    Args:
        interface: Monitor mode interface name.
        duration_seconds: How long to capture.
        channel_hop: Whether to hop channels during capture.
        hop_interval_seconds: Time to stay on each channel when hopping.
        should_stop: Optional callable checked per frame; capture ends once it returns True.

    Returns:
        List of detected devices.
    """
    if not is_scapy_available():
        logger.warning(
            "scapy not installed. Install with: pip install net-sentry[monitor]. Monitor mode scanning disabled."
        )
        report_failure("scapy is not installed")
        return []

    problem = _interface_problem(interface)
    if problem:
        logger.warning("Monitor mode scanning skipped: %s.", problem)
        report_failure(problem)
        return []

    try:
        return _capture_frames(interface, duration_seconds, channel_hop, hop_interval_seconds, should_stop)
    except PermissionError:
        logger.error("Monitor mode requires Npcap permissions on Windows, or root/CAP_NET_RAW on Linux.")
        report_failure("no permission to capture")
        return []
    except Exception:
        logger.exception("Monitor mode capture failed on interface %s", interface)
        report_failure(f"capture failed on {interface}")
        return []


def _extract_signal(pkt: object) -> float | None:
    """Extract RSSI from RadioTap layer, or None if unavailable."""
    from scapy.all import RadioTap

    if pkt.haslayer(RadioTap):  # type: ignore[attr-defined]
        signal = getattr(pkt.getlayer(RadioTap), "dBm_AntSignal", None)  # type: ignore[attr-defined]
        if signal is not None:
            return float(signal)
    return None


def _has_bad_checksum(pkt: object) -> bool:
    """Return True if the driver flagged the frame as corrupted, which would yield a bogus MAC."""
    from scapy.all import RadioTap

    if not pkt.haslayer(RadioTap):  # type: ignore[attr-defined]
        return False
    flags = getattr(pkt.getlayer(RadioTap), "Flags", None)  # type: ignore[attr-defined]
    if not flags:
        return False
    return bool(flags.badFCS)


def _extract_ssid(pkt: object) -> str | None:
    """Return the frame's SSID, or ``None`` if it is missing or hidden (blank or all zero bytes)."""
    from scapy.all import Dot11Elt

    elt = pkt.getlayer(Dot11Elt)  # type: ignore[attr-defined]
    if not elt or elt.ID != 0:
        return None
    with contextlib.suppress(AttributeError):
        return elt.info.replace(b"\x00", b"").decode("utf-8", errors="replace") or None
    return None


def _extract_frame_info(pkt: object) -> tuple[str, str | None]:
    """Return (frame_type, ssid) for a Dot11 packet."""
    from scapy.all import Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp

    if pkt.haslayer(Dot11Beacon):  # type: ignore[attr-defined]
        return "beacon", _extract_ssid(pkt)
    if pkt.haslayer(Dot11ProbeResp):  # type: ignore[attr-defined]
        return "probe_response", _extract_ssid(pkt)
    if pkt.haslayer(Dot11ProbeReq):  # type: ignore[attr-defined]
        return "probe_request", _extract_ssid(pkt)
    return "data", None


def _update_existing_device(
    existing: MonitorModeDevice,
    signal: float | None,
    frame_type: str,
    ssid: str | None,
) -> None:
    """Update signal, frame_type, and ssid on an existing device entry."""
    if signal is not None and (existing.signal_dbm is None or signal > existing.signal_dbm):
        existing.signal_dbm = signal
    if frame_type != "data":
        existing.frame_type = frame_type
    if ssid and not existing.ssid:
        existing.ssid = ssid


def _track_probed_ssid(
    devices: dict[str, MonitorModeDevice],
    src_mac: str,
    frame_type: str,
    ssid: str | None,
) -> None:
    """Append ssid to the probed_ssids list when the frame is a probe request."""
    if frame_type == "probe_request":
        ssid_key = ssid or ""
        if ssid_key not in devices[src_mac].probed_ssids:
            devices[src_mac].probed_ssids.append(ssid_key)


def _update_device(
    devices: dict[str, MonitorModeDevice],
    src_mac: str,
    signal: float | None,
    frame_type: str,
    ssid: str | None,
    scan_time: datetime,
) -> None:
    """Insert a new device entry or update an existing one in-place."""
    if src_mac not in devices:
        devices[src_mac] = MonitorModeDevice(
            mac_address=src_mac,
            signal_dbm=signal,
            frame_type=frame_type,
            ssid=ssid,
            scan_time=scan_time,
        )
    else:
        _update_existing_device(devices[src_mac], signal, frame_type, ssid)
    if frame_type in ("beacon", "probe_response"):
        devices[src_mac].is_access_point = True
    _track_probed_ssid(devices, src_mac, frame_type, ssid)


def _record_probe(sample: dict[str, Any], evidence: dict[str, Any], ssid: str | None, signal: float | None) -> None:
    sample["count"] += 1
    network = "Any network" if evidence.get("wildcard_probe") else ssid
    if network and network not in sample["networks"] and len(sample["networks"]) < 16:
        sample["networks"].append(network)
    sample["traits"] = list(dict.fromkeys(sample.get("traits", []) + evidence["capabilities"]))[:48]
    if signal is not None and -127 <= signal < 0:
        sample["signal"] = signal
        bucket = str(int(signal // 10) * 10)
        signals = sample.setdefault("signals", {})
        signals[bucket] = signals.get(bucket, 0) + 1
    if channel := evidence.get("channel"):
        sample["channel"] = channel
        channels = sample.setdefault("channels", {})
        channels[str(channel)] = channels.get(str(channel), 0) + 1


def _process_dot11_packet(
    pkt: object,
    devices: dict[str, MonitorModeDevice],
    scan_time: datetime,
) -> None:
    """Process a single captured 802.11 frame and update the devices map."""
    from scapy.all import Dot11

    if not hasattr(pkt, "haslayer"):
        return
    if not pkt.haslayer(Dot11):
        return
    dot11 = pkt.getlayer(Dot11)  # type: ignore[attr-defined]
    if dot11 is None or dot11.type not in (_DOT11_MANAGEMENT, _DOT11_DATA) or _has_bad_checksum(pkt):
        return
    src_mac = dot11.addr2
    # The group bit is never set on a real transmitter address.
    if not src_mac or int(src_mac[:2], 16) & 1:
        return
    src_mac = src_mac.upper()
    signal = _extract_signal(pkt)
    frame_type, ssid = _extract_frame_info(pkt)
    _update_device(devices, src_mac, signal, frame_type, ssid, scan_time)
    device = devices[src_mac]
    evidence = observe_wifi_packet(pkt)
    evidence["captured_at"] = scan_time.isoformat()
    if dot11.type == 0 and dot11.subtype in (4, 5):
        key = "probe_request" if dot11.subtype == 4 else "probe_response"
        sample = device.metadata.setdefault(key, {"count": 0, "networks": [], "at": scan_time.isoformat()})
        _record_probe(sample, evidence, ssid, signal)
    device.metadata = merge_metadata(device.metadata, evidence)
    device.is_access_point = device.is_access_point or bool(evidence["ap_evidence"])
    device.channel = evidence.get("channel") or device.channel


def _capture_frames(
    interface: str,
    duration_seconds: int,
    channel_hop: bool,
    hop_interval_seconds: float = 0.5,
    should_stop: Callable[[], bool] | None = None,
) -> list[MonitorModeDevice]:
    """Perform the actual frame capture using scapy.

    Args:
        interface: Monitor mode interface.
        duration_seconds: Capture duration.
        channel_hop: Whether to hop channels.
        hop_interval_seconds: Time to stay on each channel when hopping.
        should_stop: Optional callable checked per frame; capture ends once it returns True.

    Returns:
        List of detected devices.
    """
    from scapy.all import sniff

    devices: dict[str, MonitorModeDevice] = {}
    scan_time = datetime.now(UTC)
    diagnostics = CaptureDiagnostics(interface, scan_time)

    logger.info(
        "Starting monitor mode capture on %s for %ds (channel_hop=%s)",
        interface,
        duration_seconds,
        channel_hop,
    )

    def handle_frame(pkt: object) -> None:
        # One malformed frame must not abort the capture and lose every device found so far.
        try:
            diagnostics.observe(pkt)
            _process_dot11_packet(pkt, devices, scan_time)
        except Exception:
            logger.debug("Skipping malformed 802.11 frame", exc_info=True)

    hopper = _ChannelHopper(interface, hop_interval_seconds) if channel_hop else contextlib.nullcontext()
    try:
        with hopper:
            sniff(
                iface=interface,
                prn=handle_frame,
                timeout=duration_seconds,
                store=False,
                monitor=True if platform.system().lower() == "windows" else None,
                stop_filter=(lambda _pkt: should_stop()) if should_stop else None,
            )
    except OSError:
        logger.exception("Cannot open interface %s", interface)
        report_failure(f"cannot open interface {interface}")
        return MonitorCapture([], diagnostics.finish(failed=True))

    logger.info("Monitor mode capture complete: %d unique devices", len(devices))
    return MonitorCapture(list(devices.values()), diagnostics.finish())


def scan_probe_requests(
    interface: str = "wlan0mon",
    duration_seconds: int = 30,
) -> list[ProbeRequest]:
    """Capture 802.11 probe-request frames and return per-frame records.

    Each returned :class:`ProbeRequest` represents one unique
    (mac_address, probed_ssid) pair observed during the capture window.
    This reveals which network names a client device has previously
    connected to.

    Args:
        interface: Monitor mode interface name.
        duration_seconds: How long to capture.

    Returns:
        List of :class:`ProbeRequest` objects (one per unique mac+ssid pair).
        Returns an empty list if scapy is unavailable or permissions are insufficient.
    """
    devices = scan_monitor_mode(interface=interface, duration_seconds=duration_seconds, channel_hop=False)
    probe_records: list[ProbeRequest] = []
    for dev in devices:
        probe_records.extend(
            ProbeRequest(
                mac_address=dev.mac_address,
                probed_ssid=ssid,
                signal_dbm=dev.signal_dbm,
                scan_time=dev.scan_time,
            )
            for ssid in dev.probed_ssids
        )
    logger.info("Probe request scan: %d unique (mac, ssid) pairs", len(probe_records))
    return probe_records
