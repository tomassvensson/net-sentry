"""What is kept from Bluetooth advertisements: company IDs, services and message types, added up. Invented."""

from datetime import datetime
from types import SimpleNamespace

from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from src.ble_metadata import merge_metadata, message_kinds
from src.models import Base

NOW = datetime(2030, 3, 4, 12, 0)


def engine():
    made = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(made)
    return made


def test_apple_and_microsoft_message_types() -> None:
    # Two Apple messages in one advertisement: Nearby info (0x10, 2 bytes), then Find My (0x12, 1 byte).
    assert message_kinds(0x004C, bytes([0x10, 0x02, 0xAA, 0xBB, 0x12, 0x01, 0xCC])) == [
        "Apple: Nearby info (0x10)",
        "Apple: Find My (0x12)",
    ]
    assert message_kinds(0x004C, bytes([0x42, 0x00])) == ["Apple: unknown message (0x42)"]
    assert message_kinds(0x0006, bytes([0x03, 0x00, 0x80])) == ["Microsoft: Swift Pair (0x03)"]
    assert message_kinds(0x00E0, bytes([0x10, 0x02])) == []  # Google: no message types decoded
    assert message_kinds(0x004C, b"") == []


def test_advertisements_add_up_over_scans() -> None:
    first = {
        "address_type": "random",
        "companies": ["Apple, Inc. (0x004C)"],
        "kinds": ["Apple: Handoff (0x0C)"],
        "tx_power": 4,
    }
    later = {
        "address_type": "random",
        "kinds": ["Apple: Nearby info (0x10)"],
        "services": ["Google LLC (0xFE2C)"],
        "tx_power": 7,
    }
    merged = merge_metadata(first, later)
    assert merged["kinds"] == ["Apple: Handoff (0x0C)", "Apple: Nearby info (0x10)"]
    assert merged["companies"] == ["Apple, Inc. (0x004C)"] and merged["services"] == ["Google LLC (0xFE2C)"]
    assert merged["tx_power"] == 7  # the latest
    many = merge_metadata({"services": [f"s{i:02}" for i in range(40)]}, {"services": ["zz"]})
    assert len(many["services"]) == 32


def test_the_collector_keeps_every_advertised_message() -> None:
    from src.device_tracker import upsert_bluetooth_device

    with Session(engine()) as opened:
        for kinds in (["Apple: Handoff (0x0C)"], ["Apple: Nearby info (0x10)"]):
            seen = SimpleNamespace(
                mac_address="02:AA:00:00:00:01",
                vendor=None,
                device_name=None,
                scan_time=NOW,
                ble_metadata={"address_type": "random", "kinds": kinds},
            )
            device = upsert_bluetooth_device(opened, seen)
        assert device.ble_metadata["kinds"] == ["Apple: Handoff (0x0C)", "Apple: Nearby info (0x10)"]
