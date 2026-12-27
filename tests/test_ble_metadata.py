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


def test_fast_pair_requires_service_data_for_model_hint_and_never_retains_bytes():
    from src.ble_metadata import advertisement_metadata

    uuid = "0000fe2c-0000-1000-8000-00805f9b34fb"
    adv = SimpleNamespace(manufacturer_data={0x00E0: b"abcdef", 0x8802: b"other"})
    company = advertisement_metadata(None, adv)
    assert "kinds" not in company and "tx_power" not in company
    assert any("0x8802" in name for name in company["companies"])
    adv.service_uuids = [uuid]
    service = advertisement_metadata(None, adv)
    assert service["services"] == ["Google Fast Pair (0xFE2C)"]
    assert "kinds" not in service
    adv.service_data = {uuid: b"xyz"}
    structured = advertisement_metadata(None, adv)
    assert structured["kinds"] == ["Google Fast Pair: model ID advertised"]
    assert "xyz" not in str(structured) and "abcdef" not in str(structured)
    adv.service_data = {uuid: b"xyzw"}
    assert "kinds" not in advertisement_metadata(None, adv)
