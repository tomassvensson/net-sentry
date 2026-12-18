"""Bluetooth look-alikes, address chains and merging by hand. Invented devices."""

from collections.abc import Generator
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from src import ble_lookalikes
from src.api import app, get_db, set_engine
from src.database import get_session
from src.models import Base, Device, VisibilityWindow

NOW = datetime(2030, 3, 4, 12, 0)
AD = {"address_type": "random", "companies": ["Apple, Inc. (0x004C)"], "kinds": ["Apple: Nearby info (0x10)"]}


def mac(pair: int, step: int) -> str:
    return f"02:B1:E0:{pair:02X}:00:{step:02X}"


@pytest.fixture
def engine():
    made = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(made)
    yield made
    made.dispose()


@pytest.fixture
def session(engine) -> Generator[Session]:
    """Two pairs of buds rotating every 15 minutes at the same time (one near, one far), plus decoys."""
    with Session(engine) as opened:
        for pair, signal in ((0, -55.0), (1, -85.0)):
            for step in range(4):
                address = mac(pair, step)
                end = NOW - timedelta(minutes=16 * (3 - step) + pair)
                opened.add(
                    Device(mac_address=address, device_type="bluetooth", device_name="Buds", ble_metadata=dict(AD))
                )
                opened.add(
                    VisibilityWindow(
                        mac_address=address,
                        first_seen=end - timedelta(minutes=15),
                        last_seen=end,
                        signal_strength_dbm=signal,
                        scan_count=15,
                    )
                )
        decoys = [
            ("02:DE:C0:00:00:01", "bluetooth", " buds ", None, {"companies": ["Tile, Inc. (0x00C7)"]}),  # other advert
            ("02:DE:C0:00:00:02", "bluetooth", "Buds", "Acme", AD),  # another vendor
            ("02:DE:C0:00:00:03", "network", "Buds", None, AD),  # not Bluetooth
            ("02:DE:C0:00:00:04", "bluetooth", "Buds Pro", None, AD),  # another name
        ]
        for address, kind, name, vendor, metadata in decoys:
            opened.add(
                Device(mac_address=address, device_type=kind, device_name=name, vendor=vendor, ble_metadata=metadata)
            )
        opened.add(
            Device(mac_address="02:DE:C0:00:00:05", device_type="bluetooth", device_name="Buds", merged_into=mac(0, 0))
        )
        opened.flush()
        yield opened


def test_lookalikes_chains_and_what_tells_them_apart(session) -> None:
    device = session.query(Device).filter_by(mac_address=mac(0, 3)).one()
    found = ble_lookalikes.find(session, device)
    listed = {item.mac_address: item for item in found["lookalikes"]}
    # Same name ignoring case and spaces, both without vendor; other types, names, vendors and merged records left out.
    assert set(listed) == {mac(p, s) for p in (0, 1) for s in range(4)} - {mac(0, 3)} | {"02:DE:C0:00:00:01"}
    assert found["total"] == 8 and found["same_advertisement"] == 7
    assert not listed["02:DE:C0:00:00:01"].same_advertisement
    assert listed[mac(1, 3)].together  # the far pair at the same time: a different device
    assert listed[mac(0, 2)].handover == timedelta(minutes=1) and not listed[mac(0, 2)].together
    first, second = found["chains"]
    assert first.includes_device and [link["mac_address"] for link in first.links] == [mac(0, s) for s in range(4)]
    assert [link["mac_address"] for link in second.links] == [mac(1, s) for s in range(4)]  # 30 dB apart: not mixed
    assert first.links[1]["gap_before"] == timedelta(minutes=1)
    assert [item.chain for item in found["lookalikes"][:3]] == [1, 1, 1]  # grouped by chain, this device's first
    own = next(s for s in found["sightings"] if s.mac_address == mac(0, 3))
    assert (own.chain, own.gap_before, own.signal_dbm) == (1, timedelta(minutes=1), -55.0)


def test_unnamed_devices_match_unnamed_ones(session) -> None:
    session.add(Device(mac_address="02:00:00:00:00:A1", device_type="bluetooth"))
    session.add(Device(mac_address="02:00:00:00:00:A2", device_type="bluetooth", device_name=" "))
    session.flush()
    device = session.query(Device).filter_by(mac_address="02:00:00:00:00:A1").one()
    assert [item.mac_address for item in ble_lookalikes.find(session, device)["lookalikes"]] == ["02:00:00:00:00:A2"]


def test_merge_a_chain_and_refuse_what_was_seen_together(session) -> None:
    target = mac(0, 3)
    with pytest.raises(ble_lookalikes.MergeRefusedError, match="seen at the same time"):
        ble_lookalikes.merge_into(session, target, [mac(0, 0), mac(1, 3)])
    with pytest.raises(ble_lookalikes.MergeRefusedError, match="gone or were merged"):
        ble_lookalikes.merge_into(session, target, ["02:FF:FF:FF:FF:FF"])
    session.query(Device).filter_by(mac_address=mac(0, 0)).one().ble_metadata = {
        **AD,
        "services": ["Tile, Inc. (0xFEED)"],
    }
    assert ble_lookalikes.merge_into(session, target, [mac(0, s) for s in range(3)] + [target]) == 3
    session.flush()
    device = session.query(Device).filter_by(mac_address=target).one()
    assert session.query(VisibilityWindow).filter_by(mac_address=target).count() == 4
    assert device.ble_metadata["services"] == ["Tile, Inc. (0xFEED)"]
    assert {d.mac_address for d in session.query(Device).filter_by(merged_into=target)} == {
        mac(0, 0),
        mac(0, 1),
        mac(0, 2),
        "02:DE:C0:00:00:05",  # merged into an old address before: follows it
    }
    assert ble_lookalikes.find(session, device)["chains"][0].includes_device is False  # nothing left to chain


@pytest.fixture
def client(engine, session) -> Generator[TestClient]:
    session.commit()

    def _override_get_db() -> Generator[Session]:
        with get_session(engine) as opened:
            yield opened

    set_engine(engine)
    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app, base_url="http://localhost") as made:
        made.get("/")
        yield made
    app.dependency_overrides.clear()
    set_engine(None)


def test_device_page_and_merge_api(client) -> None:
    page = client.get(f"/devices/{mac(0, 3)}").text
    assert 'id="lookalikes"' in page and "Chain 1" in page and "includes this device" in page
    assert f'data-merge="{mac(0, 0)} {mac(0, 1)} {mac(0, 2)}"' in page
    assert "seen at the same time: a different device" in page
    assert 'id="lookalikes"' not in client.get("/devices/02:DE:C0:00:00:03").text  # not Bluetooth
    headers = {"X-CSRFToken": client.cookies["csrftoken"]}
    refused = client.post(f"/api/v1/devices/{mac(0, 3)}/merge", json={"sources": [mac(1, 3)]}, headers=headers)
    assert refused.status_code == 409 and "different devices" in refused.json()["detail"]
    merged = client.post(f"/api/v1/devices/{mac(0, 3)}/merge", json={"sources": [mac(0, 2)]}, headers=headers)
    assert merged.json() == {"merged": 1, "into": mac(0, 3)}
    assert mac(0, 2) not in client.get("/api/v1/devices-table?q=buds").text


def test_table_search_finds_advertised_companies(client) -> None:
    html = client.get("/api/v1/devices-table?q=tile").text
    assert 'value="02:DE:C0:00:00:01"' in html and mac(0, 0) not in html
    assert mac(0, 0) in client.get("/api/v1/devices-table?q=0x004c").text


def test_timeline_preserves_gaps_and_limits_disclosed_fields(session, monkeypatch):
    address = mac(0, 3)
    device = session.query(Device).filter_by(mac_address=address).one()
    device.ble_metadata = {**AD, "services": ["Battery"], "tx_power": 0, "private": "never expose"}
    session.add(
        VisibilityWindow(
            mac_address=address, first_seen=NOW + timedelta(days=1), last_seen=NOW + timedelta(days=1), scan_count=1
        )
    )
    monkeypatch.setattr(ble_lookalikes, "MAX_SIGHTINGS", 3)
    found = ble_lookalikes.find(session, device, {address, mac(0, 2)})
    timeline = found["timeline"]
    assert len(timeline["windows"]) == 3
    assert {win["chain"] for win in timeline["windows"]} == {1}
    assert timeline["windows"][-1]["start"] == "2030-03-05T12:00:00+00:00"
    assert timeline["windows"][-1]["signal"] is None
    assert timeline["windows"][-2]["signal"] == -55
    assert set(timeline["records"]) == {address, mac(0, 2)}
    assert timeline["records"][address]["power"] == 0
    assert "private" not in timeline["records"][address]
    monkeypatch.setattr(ble_lookalikes, "MAX_SIGHTINGS", 2)
    assert not ble_lookalikes.find(session, device, {address, mac(0, 2)})["sightings_shown_all"]
