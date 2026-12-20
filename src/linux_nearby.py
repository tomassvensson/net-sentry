"""Opt-in Linux Wi-Fi Direct discovery through NetworkManager. No pairing or group creation."""

import asyncio
import hashlib
import time
from datetime import UTC, datetime
from typing import Any

from src.windows_nearby import NearbyCapture

NM = "org.freedesktop.NetworkManager"
ROOT = "/org/freedesktop/NetworkManager"
P2P = NM + ".Device.WifiP2P"
PEER = NM + ".WifiP2PPeer"
DURATION = 8


async def _call(bus: Any, path: str, interface: str, member: str, signature: str, body: list[Any]) -> Any:
    from dbus_fast import Message, MessageType

    reply = await bus.call(
        Message(destination=NM, path=path, interface=interface, member=member, signature=signature, body=body)
    )
    if reply is None or reply.message_type != MessageType.METHOD_RETURN:
        raise RuntimeError(f"NetworkManager {member} failed. Check the Wi-Fi Direct interface and service permissions.")
    return reply.body[0] if reply.body else None


def _device(fields: dict[str, Any], start: int) -> dict[str, Any] | None:
    # NetworkManager can keep a peer in its list long after it stopped transmitting.
    last = fields.get("LastSeen", -1)
    address = fields.get("HwAddress")
    if not isinstance(last, int) or last < start or not isinstance(address, str) or not address.strip():
        return None
    address = address.strip().upper()
    identity = hashlib.sha256(("linux-wifi-direct\0" + address).encode()).hexdigest()
    result: dict[str, Any] = {"identity": identity, "source": "Wi-Fi Direct", "address": address[:255]}
    for key in ("Name", "Manufacturer", "Model"):
        value = fields.get(key)
        result[key.lower()] = (" ".join(value.split())[:255] or None) if isinstance(value, str) else None
    return result


async def _discover(bus: Any, interface: str) -> list[dict[str, Any]]:
    from dbus_fast import Variant

    path = await _call(bus, ROOT, NM, "GetDeviceByIpIface", "s", [interface])
    boot_clock = vars(time).get("CLOCK_BOOTTIME")
    if boot_clock is None or not hasattr(time, "clock_gettime"):
        raise RuntimeError("NetworkManager peer timestamps require the Linux boot clock.")
    start = int(time.clock_gettime(boot_clock))
    # NetworkManager expires this request even if the collector is interrupted.
    await _call(bus, path, P2P, "StartFind", "a{sv}", [{"timeout": Variant("i", DURATION)}])
    await asyncio.sleep(DURATION)
    properties = "org.freedesktop.DBus.Properties"
    peers = await _call(bus, path, properties, "Get", "ss", [P2P, "Peers"])
    found = {}
    for peer in peers.value[:1000]:
        try:
            values = await _call(bus, peer, properties, "GetAll", "s", [PEER])
        except RuntimeError:
            continue  # peer disappeared between listing and reading
        device = _device({k: v.value for k, v in values.items()}, start)
        if device:
            found[device["identity"]] = device
    return list(found.values())


async def _round(interface: str) -> list[dict[str, Any]]:
    from dbus_fast import BusType
    from dbus_fast.aio import MessageBus

    async with asyncio.timeout(DURATION + 7):
        bus = await MessageBus(bus_type=BusType.SYSTEM).connect()
        try:
            return await _discover(bus, interface)
        finally:
            bus.disconnect()


def scan_linux_nearby(interface: str) -> NearbyCapture:
    capture = NearbyCapture()
    try:
        capture.extend(asyncio.run(_round(interface)))
        capture.protocols_started = 1
    except TimeoutError:
        capture.error = "NetworkManager Wi-Fi Direct discovery timed out."
    except (OSError, ValueError, RuntimeError, ImportError) as exc:
        capture.error = f"Wi-Fi Direct discovery failed. {str(exc)[:240]}"
    capture.completed_at = datetime.now(UTC)
    return capture
