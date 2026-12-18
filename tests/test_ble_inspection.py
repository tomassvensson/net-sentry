"""Fake services exercise the manual path without touching the Bluetooth adapter."""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from bleak.exc import BleakError

from src import ble_inspection as ble

MAC = "02:00:00:00:00:01"


def item(code, *props):
    return SimpleNamespace(uuid="0000" + code + ble._BASE, properties=props, description="Test")


@pytest.fixture
def adapter(monkeypatch):
    target = SimpleNamespace(address=MAC, details={})
    scanner = AsyncMock(return_value=target)
    monkeypatch.setattr(ble.BleakScanner, "find_device_by_address", scanner)
    factory = MagicMock()
    client = factory.return_value
    client.__aenter__.return_value = client
    client.services = []
    client.read_gatt_char = AsyncMock()
    monkeypatch.setattr(ble, "BleakClient", factory)
    return scanner, factory, client


@pytest.mark.asyncio
async def test_exact_address_standard_reads_only_and_disconnect(adapter):
    scanner, factory, client = adapter
    info, battery, other = item("180a"), item("180f"), item("ff00")
    info.characteristics = [
        item("2a29", "read"),
        item("2a24", "read"),
        item("2a25", "read", "encrypt-read"),
        item("2a26", "write"),
    ]
    battery.characteristics = [item("2a19", "read")]
    other.characteristics = [item("2a19", "read"), item("f101", "read")]
    client.services = [info, battery, other]
    client.read_gatt_char.side_effect = [b"Headphones\x00", BleakError("NotAuthorized"), b"\x00"]
    services = await ble.inspect_device(MAC)
    factory.assert_called_once_with(scanner.return_value, pair=False, timeout=10)
    assert client.read_gatt_char.await_count == 3
    assert [r["value"] for s in services for r in s["characteristics"]] == [
        "Headphones",
        None,
        None,
        None,
        "0%",
        None,
        None,
    ]
    assert [r["status"] for r in services[0]["characteristics"]] == [
        "Read",
        "Authentication or encryption required",
        "Protected read",
        "Not readable",
    ]
    assert services[2]["characteristics"][0]["status"] == "Not requested"
    client.__aexit__.assert_awaited_once()
    client.write_gatt_char.assert_not_called()
    client.pair.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "target",
    [
        None,
        SimpleNamespace(address="02:00:00:00:00:02"),
        SimpleNamespace(address=MAC, details={"props": {"Connected": True}}),
    ],
)
async def test_unknown_changed_or_in_use_address(adapter, target):
    scanner, factory, _ = adapter
    scanner.return_value = target
    with pytest.raises(ble.InspectionError):
        await ble.inspect_device(MAC)
    factory.assert_not_called()


@pytest.mark.asyncio
async def test_failure_does_not_leave_connection_or_lock(adapter):
    _, _, client = adapter
    client.services = MagicMock()
    client.services.__iter__.side_effect = BleakError("sensitive device text")
    with pytest.raises(ble.InspectionError, match="Bluetooth inspection failed"):
        await ble.inspect_device(MAC)
    client.__aexit__.assert_awaited_once()
    assert not ble._busy.locked()


@pytest.mark.asyncio
async def test_busy_rejects_parallel_connections(adapter):
    scanner, _, _ = adapter
    with ble._busy, pytest.raises(ble.InspectionBusyError):
        await ble.inspect_device(MAC)
    scanner.assert_not_called()


@pytest.mark.parametrize(
    ("error", "hint"),
    [
        (ble.AddressUnavailableError, "Address not seen nearby"),
        (ble.AlreadyConnectedError, "already connected"),
        (ble.InspectionTimeoutError, "timed out"),
        (ble.InspectionBusyError, "already running"),
        (ble.InspectionError, "Bluetooth inspection failed"),
    ],
)
def test_inspection_message_uses_only_error_type(error, hint):
    public = ble.inspection_message(error("private diagnostic"))
    assert hint in public
    assert "private diagnostic" not in public
