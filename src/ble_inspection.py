"""One manual, short-lived GATT connection to a selected BLE peripheral."""

import asyncio
import secrets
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
    """Inspection failure. Only fixed messages may cross the API boundary."""


class AddressUnavailableError(InspectionError):
    """The advertised address is no longer visible."""


class AlreadyConnectedError(InspectionError):
    """The device is in use."""


class InspectionTimeoutError(InspectionError):
    """The adapter did not complete the inspection in time."""


class InspectionBusyError(InspectionError):
    """Another inspection is using the adapter."""


def inspection_message(error: InspectionError) -> str:
    if isinstance(error, AddressUnavailableError):
        return "Address not seen nearby. Wake the device or check its latest Bluetooth address."
    if isinstance(error, AlreadyConnectedError):
        return "This device is already connected to this computer. Its connection was left alone."
    if isinstance(error, InspectionTimeoutError):
        return "Inspection timed out. Check that the device is awake and available."
    if isinstance(error, InspectionBusyError):
        return "A BLE inspection is already running. Try again when it finishes."
    return "Bluetooth inspection failed."


def inspection_allowed(device: Any, default: bool) -> bool:
    """Whether the operator has said they own this device or may inspect it (else the configured default)."""
    return default if device.inspection_allowed is None else bool(device.inspection_allowed)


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
                raise AddressUnavailableError
            details = target.details if isinstance(target.details, dict) else {}
            if details.get("props", {}).get("Connected"):
                raise AlreadyConnectedError
            async with BleakClient(target, pair=False, timeout=10) as client:
                return await _services(client)
    except TimeoutError as exc:
        raise InspectionTimeoutError from exc
    except (BleakError, OSError) as exc:
        raise InspectionError(
            "Bluetooth inspection failed. Check the adapter and whether the device accepts a connection."
        ) from exc
    finally:
        _busy.release()


class InspectionJob:
    """Inspect several devices one after the other, for the device table. Results stay in memory only.

    Like a single inspection, nothing read from a peripheral is saved: the results of the last job are kept until the
    next one starts or the server restarts.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._status: dict[str, Any] = {"state": "idle", "total": 0, "completed": 0, "results": []}
        self._owner = ""
        self._task: asyncio.Task[None] | None = None

    def status(self, owner: str | None = None) -> dict[str, Any]:
        """A copy of the current or last job."""
        with self._lock:
            if owner is not None and (not owner or not secrets.compare_digest(owner.encode(), self._owner.encode())):
                raise InspectionError("No current inspection for this browser.")
            return {**self._status, "results": [dict(result) for result in self._status["results"]]}

    def start(self, devices: list[tuple[str, str]], owner: str = "") -> dict[str, Any]:
        """Start inspecting ``(mac, name)`` pairs on the running event loop; refuses while a job or inspection runs."""
        with self._lock:
            if self._status["state"] == "running" or _busy.locked():
                raise InspectionBusyError("A BLE inspection is already running. Try again when it finishes.")
            self._owner = owner
            self._status = {"state": "running", "total": len(devices), "completed": 0, "results": []}
        self._task = asyncio.get_running_loop().create_task(self._run(devices))
        return self.status()

    async def _run(self, devices: list[tuple[str, str]]) -> None:
        try:
            for mac, name in devices:
                result: dict[str, Any] = {
                    "mac_address": mac,
                    "name": name,
                    "readings": {},
                    "services": 0,
                    "error": None,
                }
                try:
                    services = await inspect_device(mac)
                    result["services"] = len(services)
                    result["readings"] = {
                        item["name"]: item["value"]
                        for service in services
                        for item in service["characteristics"]
                        if item["value"] is not None
                    }
                except InspectionError as exc:
                    result["error"] = inspection_message(exc)
                except Exception:  # one device must not end the job; details stay out of the page
                    result["error"] = "Bluetooth inspection failed."
                with self._lock:
                    self._status["results"].append(result)
                    self._status["completed"] += 1
        finally:
            with self._lock:
                self._status["state"] = "completed"
            asyncio.get_running_loop().call_later(600, self._expire, self._task)

    def _expire(self, task: asyncio.Task[None] | None) -> None:
        with self._lock:
            if task is self._task:
                self._owner = ""
                self._status["results"] = []


inspection_job = InspectionJob()
