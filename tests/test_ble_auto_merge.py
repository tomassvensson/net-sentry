"""Bluetooth devices that change their random address are followed while scanning and merged hourly. Invented."""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from src import ble_lookalikes
from src.bluetooth_scanner import BluetoothDevice
from src.config import BluetoothMergeConfig, load_config
from src.device_tracker import track_bluetooth_scan
from src.models import Base, Device, VisibilityWindow

T0 = datetime(2030, 3, 4, 12, 0, tzinfo=UTC)
TILE = {"address_type": "random", "services": ["Tile, Inc. (0xFEED)"]}
ON = BluetoothMergeConfig()


@pytest.fixture
def session():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    with Session(engine) as opened:
        yield opened
    engine.dispose()


def seen(mac: str, minute: int, signal: float = -60.0, name: str | None = None, metadata: dict | None = None):
    return BluetoothDevice(
        mac_address=mac,
        device_name=name,
        scan_time=T0 + timedelta(minutes=minute),
        signal_dbm=signal,
        ble_metadata=dict(TILE if metadata is None else metadata),
    )


def scan(session: Session, *devices: BluetoothDevice, merge: BluetoothMergeConfig | None = ON) -> None:
    track_bluetooth_scan(session, list(devices), gap_seconds=300, merge=merge)
    session.flush()


def table(session: Session) -> dict[str, list[tuple[datetime, datetime]]]:
    """The devices in the table with their sightings."""
    found: dict[str, list[tuple[datetime, datetime]]] = {}
    for device in session.query(Device).filter(Device.merged_into.is_(None)):
        found[device.mac_address] = [
            (w.first_seen.replace(tzinfo=UTC), w.last_seen.replace(tzinfo=UTC))
            for w in session.query(VisibilityWindow)
            .filter_by(mac_address=device.mac_address)
            .order_by(VisibilityWindow.first_seen)
        ]
    return found


def test_a_new_address_continues_the_device(session) -> None:
    scan(session, seen("02:00:00:00:00:01", 0))
    scan(session, seen("02:00:00:00:00:01", 1))
    scan(session, seen("02:00:00:00:00:02", 2, signal=-63.0))  # rotated
    scan(session, seen("02:00:00:00:00:02", 3))
    assert table(session) == {"02:00:00:00:00:01": [(T0, T0 + timedelta(minutes=3))]}  # one device, one sighting
    alias = session.query(Device).filter_by(mac_address="02:00:00:00:00:02").one()
    assert alias.merged_into == "02:00:00:00:00:01"


def test_four_identical_trackers_stay_four_records(session) -> None:
    """Each rotates at its own time; the others are still around, so only the one that went quiet qualifies."""
    trackers = {f"t{n}": -50.0 - 10 * n for n in range(4)}  # -50, -60, -70, -80 dBm
    addresses = {name: f"02:00:00:00:0{n}:00" for n, name in enumerate(trackers)}
    for minute in range(12):
        if minute and minute % 3 == 0:  # one tracker rotates every 3 minutes, in turn
            name = f"t{(minute // 3 - 1) % 4}"
            addresses[name] = addresses[name][:-2] + f"{minute:02d}"
        scan(session, *(seen(addresses[name], minute, signal) for name, signal in trackers.items()))
    assert len(table(session)) == 4
    assert session.query(Device).count() == 7  # 4 devices and 3 old addresses


def test_simultaneous_rotations_follow_the_closest_signal(session) -> None:
    scan(session, seen("02:00:00:00:0A:00", 0, -50.0), seen("02:00:00:00:0B:00", 0, -80.0))
    scan(session, seen("02:00:00:00:0A:01", 1, -79.0), seen("02:00:00:00:0B:01", 1, -52.0))
    assert set(table(session)) == {"02:00:00:00:0A:00", "02:00:00:00:0B:00"}
    assert session.query(Device).filter_by(mac_address="02:00:00:00:0A:01").one().merged_into == "02:00:00:00:0B:00"


@pytest.mark.parametrize(
    ("second", "why"),
    [
        (seen("02:00:00:00:00:02", 1, name="Other"), "another name"),
        (
            seen("02:00:00:00:00:02", 1, metadata={"address_type": "random", "services": ["Google LLC (0xFE2C)"]}),
            "advert",
        ),
        (seen("02:00:00:00:00:02", 1, signal=-85.0), "signal 25 dB away"),
        (seen("02:00:00:00:00:02", 9), "8 minutes later"),
    ],
)
def test_not_the_same_device(session, second, why) -> None:
    scan(session, seen("02:00:00:00:00:01", 0))
    scan(session, second)
    assert len(table(session)) == 2, why


def test_one_quiet_device_takes_over_one_new_address(session) -> None:
    scan(session, seen("02:00:00:00:00:01", 0))
    scan(session, seen("02:00:00:00:00:02", 1, -61.0), seen("02:00:00:00:00:03", 1, -60.0))
    assert len(table(session)) == 2  # two devices now: only one of them can continue the quiet one
    assert session.query(Device).filter_by(mac_address="02:00:00:00:00:02").one().merged_into == "02:00:00:00:00:01"


def test_a_device_still_around_is_another_device(session) -> None:
    scan(session, seen("02:00:00:00:00:01", 0))
    scan(session, seen("02:00:00:00:00:01", 1), seen("02:00:00:00:00:02", 1))
    assert len(table(session)) == 2


def test_nameless_silent_devices_follow_too_but_not_public_addresses(session) -> None:
    silent = {}  # no name, no vendor, nothing advertised: matches its like
    scan(session, seen("02:00:00:00:00:01", 0, metadata=silent))
    scan(session, seen("02:00:00:00:00:02", 1, metadata=silent))
    assert len(table(session)) == 1
    public = {"address_type": "public"}
    scan(session, seen("02:00:00:00:00:11", 3, name="Speaker", metadata=public))
    scan(session, seen("02:00:00:00:00:12", 4, name="Speaker", metadata=public))
    assert len(table(session)) == 3


def test_switched_off(session) -> None:
    scan(session, seen("02:00:00:00:00:01", 0), merge=BluetoothMergeConfig(enabled=False))
    scan(session, seen("02:00:00:00:00:02", 1), merge=BluetoothMergeConfig(enabled=False))
    assert len(table(session)) == 2


def test_stored_records_are_merged_hourly_and_old_addresses_deleted(session) -> None:
    for step in range(5):  # a rotating tracker stored before automatic merging
        scan(session, seen(f"02:00:00:00:01:{step:02X}", 4 * step, -60.0), merge=None)
    scan(session, seen("02:00:00:00:02:00", 0, -60.0, name="Buds"), merge=None)  # another group
    scan(session, seen("02:00:00:00:02:01", 3, -60.0, name="Buds"), merge=None)
    assert len(table(session)) == 7
    merged = ble_lookalikes.consolidate(session, timedelta(minutes=5), 10.0, T0 + timedelta(hours=1))
    session.flush()
    assert merged == 5 and set(table(session)) == {"02:00:00:00:01:00", "02:00:00:00:02:00"}
    assert len(table(session)["02:00:00:00:01:00"]) == 5  # the sightings came along
    assert ble_lookalikes.consolidate(session, timedelta(minutes=5), 10.0, T0 + timedelta(hours=1)) == 0
    assert ble_lookalikes.purge_aliases(session, 7, T0 + timedelta(days=1)) == 0
    assert ble_lookalikes.purge_aliases(session, 7, T0 + timedelta(days=8)) == 5
    assert session.query(Device).count() == 2


def test_hourly_maintenance(session, monkeypatch) -> None:
    from src.history.record import HistoryRecorder

    calls = []
    monkeypatch.setattr(ble_lookalikes, "consolidate", lambda *args: calls.append("merge") or 0)
    monkeypatch.setattr(ble_lookalikes, "purge_aliases", lambda *args: calls.append("purge") or 0)
    clock = iter([0.0, 10.0, 3601.0, 3601.0])  # read when checking and when noting a run
    recorder = HistoryRecorder(clock=lambda: next(clock))
    engine = session.get_bind()
    for _ in range(3):
        recorder.maintain_bluetooth(engine, ON, T0)
    assert calls == ["merge", "purge", "merge", "purge"]
    recorder.maintain_bluetooth(engine, BluetoothMergeConfig(enabled=False), T0)
    assert len(calls) == 4


def test_config(tmp_path) -> None:
    path = tmp_path / "config.yaml"
    assert load_config(str(path)).bluetooth_merge == BluetoothMergeConfig()
    path.write_text("bluetooth_merge:\n  enabled: false\n  handover_seconds: 120\n")
    settings = load_config(str(path)).bluetooth_merge
    assert (settings.enabled, settings.handover_seconds, settings.alias_days) == (False, 120, 7)
    for bad in ("handover_seconds: 5", "signal_db: 0", "alias_days: 0", "enabled: maybe"):
        path.write_text(f"bluetooth_merge:\n  {bad}\n")
        with pytest.raises(ValueError, match="bluetooth_merge"):
            load_config(str(path))


def test_stored_records_of_a_device_that_takes_turns_with_its_messages(session) -> None:
    """Before advertisements added up, each record kept only its last message; the company tells they belong."""
    apple = "Apple, Inc. (0x004C)"
    for step, kind in enumerate(["Nearby info (0x10)", "Handoff (0x0C)", "Nearby info (0x10)", "AirDrop (0x05)"]):
        metadata = {"address_type": "random", "companies": [apple], "kinds": [f"Apple: {kind}"]}
        scan(session, seen(f"02:00:00:00:03:{step:02X}", 4 * step, -60.0, metadata=metadata), merge=None)
    # A Tile in the same nameless group, in time to continue the chain: another company, so another device.
    scan(session, seen("02:00:00:00:04:00", 14, -60.0), merge=None)  # 2 minutes after the last Apple record
    merged = ble_lookalikes.consolidate(session, timedelta(minutes=5), 10.0, T0 + timedelta(hours=1))
    session.flush()
    assert merged == 3
    assert set(table(session)) == {"02:00:00:00:03:00", "02:00:00:00:04:00"}
    kinds = session.query(Device).filter_by(mac_address="02:00:00:00:03:00").one().ble_metadata["kinds"]
    assert kinds == ["Apple: AirDrop (0x05)", "Apple: Handoff (0x0C)", "Apple: Nearby info (0x10)"]
