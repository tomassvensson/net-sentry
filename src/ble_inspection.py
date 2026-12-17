"""One manual, short-lived GATT connection to a selected BLE peripheral."""

import asyncio
import threading
from typing import Any

from bleak import BleakClient, BleakScanner
from bleak.exc import BleakError

_busy = threading.Lock()
_BASE = "-0000-1000-8000-00805f9b34fb"
# Match both service and characteristic. Never read arbitrary custom or health data.
_FIELDS = {
    ("1800", "2a00"): "Device name",
    ("1800", "2a01"): "Appearance",
    ("180a", "2a29"): "Manufacturer",
    ("180a", "2a24"): "Model",
    ("180a", "2a25"): "Serial number",
    ("180a", "2a26"): "Firmware",
    ("180a", "2a27"): "Hardware",
    ("180a", "2a28"): "Software",
    ("180f", "2a19"): "Battery",
}


class InspectionError(Exception):
    """A user-facing message without backend errors or peripheral data."""


class InspectionBusyError(InspectionError):
    """Another inspection is using the adapter."""


def _short(uuid: str) -> str:
    value = uuid.lower()
    if len(value) == 36 and value.startswith("0000") and value.endswith(_BASE):
        return value[4:8]
    return value


def _decode(key: str, data: bytes) -> str:
    if key == "2a19":
        return f"{data[0]}%" if len(data) == 1 and data[0] <= 100 else "Invalid battery reading"
    if key == "2a01":
        return f"0x{int.from_bytes(data, 'little'):04X}" if len(data) == 2 else "Invalid appearance"
    return "".join(c for c in data[:256].decode(errors="replace") if c.isprintable()).strip() or "Empty"


def _read_error(exc: Exception) -> str:
    code = getattr(exc, "code", None)
    if code in (5, 8, 12, 15) or any(
        marker in str(exc).lower() for marker in ("notauthorized", "authentication", "encryption", "not paired")
    ):
        return "Authentication or encryption required"
    if code == 2 or "notpermitted" in str(exc).lower():
        return "Read denied"
    return "Read failed"


async def _services(client: BleakClient) -> list[dict[str, Any]]:
    services = []
    for service in client.services:
        characteristics = []
        for char in service.characteristics:
            key = _short(char.uuid)
            field = _FIELDS.get((_short(service.uuid), key))
            props = list(char.properties)
            value = None
            if any("encrypt" in p or "secure-read" in p for p in props if "read" in p):
                status = "Protected read"
            elif "read" not in props:
                status = "Not readable"
            elif not field:
                status = "Not requested"
            else:
                try:
                    async with asyncio.timeout(2):
                        raw = await client.read_gatt_char(char)
                    value = _decode(key, bytes(raw))
                    status = "Read"
                except TimeoutError:
                    status = "Read timed out"
                except (BleakError, OSError) as exc:
                    status = _read_error(exc)
            characteristics.append(
                {
                    "name": field or char.description,
                    "uuid": char.uuid,
                    "properties": props,
                    "value": value,
                    "status": status,
                }
            )
        services.append({"name": service.description, "uuid": service.uuid, "characteristics": characteristics})
    return services


async def inspect_device(mac: str) -> list[dict[str, Any]]:
    """Rediscover only the requested address. Never follow a name to another MAC."""
    if not _busy.acquire(blocking=False):
        raise InspectionBusyError("A BLE inspection is already running. Try again when it finishes.")
    try:
        async with asyncio.timeout(30):
            target = await BleakScanner.find_device_by_address(mac, timeout=8)
            if target is None or target.address.upper() != mac.upper():
                raise InspectionError("Address not seen nearby. Wake the device or check its latest Bluetooth address.")
            details = target.details if isinstance(target.details, dict) else {}
            if details.get("props", {}).get("Connected"):
                raise InspectionError(
                    "This device is already connected to this computer. Its connection was left alone."
                )
            async with BleakClient(target, pair=False, timeout=10) as client:
                return await _services(client)
    except TimeoutError as exc:
        raise InspectionError("Inspection timed out. Check that the device is awake and available.") from exc
    except (BleakError, OSError) as exc:
        raise InspectionError(
            "Bluetooth inspection failed. Check the adapter and whether the device accepts a connection."
        ) from exc
    finally:
        _busy.release()
