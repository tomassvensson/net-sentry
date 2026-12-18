"""Bluetooth and BLE device scanner.

Classic Bluetooth scanning uses Windows PowerShell APIs. Linux BLE scanning
uses bleak when `ble_enabled` is set in the application config.

Security: This is purely passive scanning — no pairing or connections
are established with discovered devices.
"""

import asyncio
import json
import logging
import os
import platform
import re
import subprocess
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

from src.oui_lookup import is_randomized_mac, lookup_vendor, normalize_mac
from src.platform_utils import console_encoding
from src.scan_health import report_failure

logger = logging.getLogger(__name__)


@dataclass
class BluetoothDevice:
    """A discovered Bluetooth device."""

    mac_address: str
    device_name: str | None = None
    is_connected: bool = False
    is_paired: bool = False
    device_class: str | None = None
    vendor: str | None = None
    is_randomized: bool = False
    scan_time: datetime = field(default_factory=lambda: datetime.now(UTC))
    signal_dbm: float | None = None
    ble_metadata: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        """Post-initialization: look up vendor and check for randomization."""
        if self.ble_metadata and self.ble_metadata.get("address_type") == "random":
            self.is_randomized = True
            return
        if self.vendor is None and self.mac_address:
            self.vendor = lookup_vendor(self.mac_address)
        if self.mac_address:
            self.is_randomized = is_randomized_mac(self.mac_address)


# Platforms where bleak can scan for BLE devices and the scanner is supported.
BLE_PLATFORMS = frozenset({"linux", "windows"})

# PowerShell script to discover Bluetooth devices via PnP / WMI
_BT_DISCOVERY_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$devices = @()

# Method 1: Get-PnpDevice for Bluetooth devices
$btDevices = Get-PnpDevice -Class Bluetooth -ErrorAction SilentlyContinue |
    Where-Object { $_.FriendlyName -and $_.InstanceId -match 'BTHENUM|BTH' }

foreach ($dev in $btDevices) {
    $instanceId = $dev.InstanceId
    $mac = ''

    # Extract MAC from InstanceId (format: BTHENUM\...\XX:XX:XX:XX:XX:XX or similar)
    if ($instanceId -match '([0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}') {
        $mac = $matches[0]
    } elseif ($instanceId -match '([0-9A-Fa-f]{12})') {
        $raw = $matches[1]
        $mac = ($raw -replace '(.{2})', '$1:').TrimEnd(':')
    }

    $devices += @{
        Name = $dev.FriendlyName
        MAC = $mac
        Status = $dev.Status
        Class = $dev.Class
        InstanceId = $instanceId
    }
}

# Method 2: WMI Bluetooth devices
$wmiDevices = Get-CimInstance -Namespace root/cimv2 -ClassName Win32_PnPEntity -ErrorAction SilentlyContinue |
    Where-Object {
        ($_.PNPClass -eq 'Bluetooth' -or $_.Name -match 'Bluetooth') -and
        $_.DeviceID -notmatch '^SWD\\RADIO'  # This PC's own radio, not a nearby device
    }

foreach ($dev in $wmiDevices) {
    $instanceId = $dev.DeviceID
    $mac = ''

    if ($instanceId -match '([0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}') {
        $mac = $matches[0]
    } elseif ($instanceId -match '_([0-9A-Fa-f]{12})') {
        $raw = $matches[1]
        $mac = ($raw -replace '(.{2})', '$1:').TrimEnd(':')
    }

    # Avoid duplicates
    $existing = $devices | Where-Object { $_.MAC -eq $mac -and $mac -ne '' }
    if (-not $existing -and $mac) {
        $devices += @{
            Name = $dev.Name
            MAC = $mac
            Status = $dev.Status
            Class = 'Bluetooth'
            InstanceId = $instanceId
        }
    }
}

$devices | ConvertTo-Json -Depth 3
"""


def scan_bluetooth_devices() -> list[BluetoothDevice]:
    """Scan for nearby/known classic Bluetooth devices on the current platform.

    Returns:
        List of discovered BluetoothDevice objects.

    Raises:
        RuntimeError: If the Windows scan fails completely.
    """
    system_name = platform.system().lower()
    if system_name == "windows":
        return _scan_windows_bluetooth_devices()

    if system_name == "linux":
        if _is_wsl():
            logger.info("Skipping classic Bluetooth scan: direct Bluetooth access is not typically available under WSL")
            return []
        logger.info("Skipping classic Bluetooth scan on Linux; use ble_enabled for BLE discovery")
        return []

    logger.info("Skipping Bluetooth scan: unsupported platform %s", platform.system())
    return []


def _scan_windows_bluetooth_devices() -> list[BluetoothDevice]:
    """Scan for nearby/known Bluetooth devices using Windows APIs."""
    logger.info("Starting Bluetooth device scan...")

    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", _BT_DISCOVERY_SCRIPT],
            capture_output=True,
            text=True,
            encoding=console_encoding(),
            errors="replace",
            timeout=30,
            check=False,
        )
    except FileNotFoundError:
        logger.error("PowerShell not found. Bluetooth scanning requires Windows.")
        raise RuntimeError("Bluetooth scanning requires Windows PowerShell.") from None
    except subprocess.TimeoutExpired:
        logger.error("Bluetooth scan timed out after 30 seconds.")
        raise RuntimeError("Bluetooth scan timed out.") from None

    if result.returncode != 0:
        stderr = result.stderr.strip() if result.stderr else ""
        logger.warning("Bluetooth scan had warnings: %s", stderr)
        if not result.stdout.strip():
            report_failure(f"PowerShell failed (exit code {result.returncode}): {stderr}")

    return _parse_bt_output(result.stdout)


def scan_ble_devices(
    timeout_seconds: float = 10.0,
    scanning_mode: Literal["active", "passive"] = "passive",
) -> list[BluetoothDevice]:
    """Scan for BLE devices on Linux or Windows using bleak.

    Args:
        timeout_seconds: How long to scan.
        scanning_mode: ``"passive"`` (default, no connection established) or
            ``"active"`` (sends scan-request packets to elicit scan-responses).
            BlueZ cannot do an unfiltered passive scan, so Linux always scans actively.

    Returns:
        List of discovered BluetoothDevice objects.
    """
    system_name = platform.system().lower()
    if system_name not in BLE_PLATFORMS:
        return []
    if system_name == "linux" and scanning_mode == "passive":
        logger.debug("BlueZ needs advertisement filters for passive scanning; using active mode.")
        scanning_mode = "active"
    if _is_wsl():
        logger.info("Skipping BLE scan: direct Bluetooth access is not typically available under WSL")
        return []

    logger.info("Starting BLE device scan (mode=%s)...", scanning_mode)
    try:
        discovered_devices = _run_ble_discovery(timeout_seconds, scanning_mode=scanning_mode)
    except ImportError:
        logger.info("Skipping BLE scan: bleak is not installed")
        report_failure("bleak is not installed")
        return []
    except Exception as exc:
        logger.warning("Skipping BLE scan: %s", exc)
        report_failure(f"BLE scan failed: {exc}")
        return []

    devices = _parse_ble_discovery_results(discovered_devices)
    logger.info("BLE scan complete: found %d devices.", len(devices))
    return devices


async def _discover_ble_devices(
    timeout_seconds: float,
    scanning_mode: Literal["active", "passive"] = "passive",
) -> dict[str, Any]:
    """Run a bleak discovery round and return devices with their advertisement data.

    Windows often only has a device's name in the advertisement, not on the device object.

    Args:
        timeout_seconds: Scan duration.
        scanning_mode: ``"passive"`` or ``"active"`` (passed to BleakScanner).
    """
    from bleak import BleakScanner

    scanner = BleakScanner(scanning_mode=scanning_mode)
    return dict(await scanner.discover(timeout=timeout_seconds, return_adv=True))


def _run_ble_discovery(
    timeout_seconds: float, scanning_mode: Literal["active", "passive"] = "passive"
) -> dict[str, Any]:
    """Run BLE discovery even when the current thread already has an event loop."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(_discover_ble_devices(timeout_seconds, scanning_mode=scanning_mode))

    result: dict[str, Any] = {}
    error: list[Exception] = []

    def _runner() -> None:
        try:
            result.update(asyncio.run(_discover_ble_devices(timeout_seconds, scanning_mode=scanning_mode)))
        except Exception as exc:  # pragma: no cover  # NOSONAR
            error.append(exc)

    worker = threading.Thread(target=_runner, daemon=True)
    worker.start()
    worker.join()

    if error:
        raise error[0]

    return result


def _process_ble_item(
    ble_device: object,
    advertisement: object | None,
    seen_macs: set[str],
) -> BluetoothDevice | None:
    """Convert a single BLE discovery item to a BluetoothDevice, or None if invalid/duplicate."""
    mac_address = getattr(ble_device, "address", "")
    if not mac_address:
        return None
    try:
        normalized_mac = normalize_mac(mac_address)
    except ValueError:
        return None
    if normalized_mac in seen_macs:
        return None
    seen_macs.add(normalized_mac)
    device_name = getattr(ble_device, "name", None) or getattr(advertisement, "local_name", None)
    # Modern Bleak exposes RSSI on AdvertisementData; older versions put it on BLEDevice.
    rssi = getattr(advertisement, "rssi", None)
    if rssi is None:
        rssi = getattr(ble_device, "rssi", None)
    # 127 denotes unavailable RSSI. Reject malformed/non-finite readings too.
    signal_dbm = (
        float(rssi) if isinstance(rssi, (int, float)) and not isinstance(rssi, bool) and -127 <= rssi <= 20 else None
    )
    from src.ble_metadata import advertisement_metadata

    return BluetoothDevice(
        mac_address=normalized_mac,
        ble_metadata=advertisement_metadata(ble_device, advertisement),
        device_name=device_name,
        is_connected=False,
        is_paired=False,
        device_class="BLE",
        signal_dbm=signal_dbm,
    )


def _extract_ble_dict_items(discovered_devices: dict[str, Any]) -> list[tuple[object, object | None]]:
    """Extract (device, advertisement) pairs from a dict discovery result."""
    parsed_items: list[tuple[object, object | None]] = []
    for value in discovered_devices.values():
        if isinstance(value, tuple) and value:
            ble_device = value[0]
            advertisement = value[1] if len(value) > 1 else None
            parsed_items.append((ble_device, advertisement))
        else:
            parsed_items.append((value, None))
    return parsed_items


def _parse_ble_discovery_results(discovered_devices: object) -> list[BluetoothDevice]:
    """Convert bleak discovery output into BluetoothDevice objects."""
    if isinstance(discovered_devices, dict):
        parsed_items = _extract_ble_dict_items(discovered_devices)
    elif isinstance(discovered_devices, list):
        parsed_items = [(device, None) for device in discovered_devices]
    else:
        return []

    seen_macs: set[str] = set()
    devices: list[BluetoothDevice] = []
    for ble_device, advertisement in parsed_items:
        device = _process_ble_item(ble_device, advertisement, seen_macs)
        if device is not None:
            devices.append(device)
    return devices


def _parse_bt_output(output: str) -> list[BluetoothDevice]:
    """Parse the JSON output from the PowerShell Bluetooth scan.

    Args:
        output: JSON string from PowerShell script.

    Returns:
        List of BluetoothDevice objects.
    """
    output = output.strip()
    if not output:
        logger.info("No Bluetooth devices found.")
        return []

    try:
        data = json.loads(output)
    except json.JSONDecodeError:
        logger.warning("Failed to parse Bluetooth scan output as JSON.")
        logger.debug("Raw output: %s", output[:500])
        report_failure("the Bluetooth scan returned unreadable output")
        return []

    # Ensure we have a list
    if isinstance(data, dict):
        data = [data]

    devices: list[BluetoothDevice] = []
    seen_macs: set[str] = set()

    for item in data:
        device = _parse_bt_device(item, seen_macs)
        if device:
            devices.append(device)

    logger.info("Bluetooth scan complete: found %d devices.", len(devices))
    return devices


def _parse_bt_device(item: object, seen_macs: set[str]) -> BluetoothDevice | None:
    """Parse a single Bluetooth device entry from JSON.

    Args:
        item: Dictionary with device properties.
        seen_macs: Set of already-seen MAC addresses for dedup.

    Returns:
        BluetoothDevice if valid, None otherwise.
    """
    if not isinstance(item, dict):
        return None

    mac = item.get("MAC", "")
    name = item.get("Name", "")
    status = item.get("Status", "")

    if not mac and not name:
        return None

    if _is_bluetooth_adapter(name):
        logger.debug("Skipping Bluetooth adapter: %s", name)
        return None

    if mac:
        try:
            mac = normalize_mac(mac)
        except ValueError:
            logger.debug("Skipping device with invalid MAC: %s", mac)
            return None

        if mac in seen_macs:
            return None
        seen_macs.add(mac)

    return BluetoothDevice(
        mac_address=mac,
        device_name=name or None,
        is_connected=(status == "OK"),
        is_paired=True,
        device_class=item.get("Class"),
    )


def _is_bluetooth_adapter(name: str) -> bool:
    """Check if a device name indicates it's the local Bluetooth adapter.

    Args:
        name: Device friendly name.

    Returns:
        True if this appears to be the local adapter, not a remote device.
    """
    adapter_patterns = [
        r"(?i)bluetooth.*adapter",
        r"(?i)bluetooth.*radio",
        r"(?i)generic.*bluetooth.*adapter",
        r"(?i)intel.*wireless.*bluetooth$",
        r"(?i)realtek.*bluetooth.*adapter",
        r"(?i)qualcomm.*bluetooth.*adapter",
        r"(?i)broadcom.*bluetooth.*adapter",
        r"(?i)microsoft.*bluetooth.*enumerator",
    ]
    return any(re.search(pattern, name) for pattern in adapter_patterns)


def _is_wsl() -> bool:
    """Return True when running under Windows Subsystem for Linux."""
    if platform.system().lower() != "linux":
        return False
    if os.environ.get("WSL_DISTRO_NAME") or os.environ.get("WSL_INTEROP"):
        return True
    for version_path in ("/proc/sys/kernel/osrelease", "/proc/version"):
        try:
            with open(version_path, encoding="utf-8") as version_file:
                if "microsoft" in version_file.read().lower():
                    return True
        except OSError:
            continue
    return False
