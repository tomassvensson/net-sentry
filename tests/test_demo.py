"""Synthetic development data must be reproducible, isolated and hardware-free."""

import ipaddress
import json
import os
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from src.demo import DemoSafetyMiddleware, create_demo_database, generate_dataset, serve_demo
from src.models import Device, NearbyDevice, VisibilityWindow


def test_checked_in_fixture_is_reproducible_and_independent():
    fixture = Path(__file__).parents[1] / "examples" / "synthetic" / "dataset.json"
    with (
        patch("socket.socket", side_effect=AssertionError("No sockets in generation")),
        patch("subprocess.run", side_effect=AssertionError("No commands in generation")),
        patch("src.config.load_config", side_effect=AssertionError("No real config in generation")),
    ):
        data = generate_dataset()
    assert data == json.loads(fixture.read_text(encoding="utf-8"))
    assert data != generate_dataset(seed=123)
    blocks = [ipaddress.ip_network(block) for block in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
    addresses = set()
    for row in data["devices"]:
        mac = row["mac_address"]
        assert mac.startswith("02:") and mac not in addresses
        addresses.add(mac)
        assert row["device_name"] is None or row["device_name"].startswith("Demo ")
        if row["ip_address"]:
            assert any(ipaddress.ip_address(row["ip_address"]) in block for block in blocks)
            assert row["hostname"].endswith(".example")
        assert 0 <= row["ping_replies"] <= row["ping_attempts"]


def test_ui_snapshot_and_existing_database_protection(tmp_path):
    path = tmp_path / "demo.db"
    engine = create_demo_database(generate_dataset(), path)
    try:
        with Session(engine) as session:
            assert session.query(Device).count() == 96
            assert session.query(VisibilityWindow).count() == 192
            assert session.query(NearbyDevice).count() == 7
        original = path.read_bytes()
        with pytest.raises(FileExistsError):
            create_demo_database(generate_dataset(seed=1), path)
        assert path.read_bytes() == original
    finally:
        engine.dispose()


def test_collector_replay_uses_real_storage_without_hardware(tmp_path):
    with (
        patch("socket.socket", side_effect=AssertionError("No sockets in replay")),
        patch("subprocess.run", side_effect=AssertionError("No commands in replay")),
        patch("src.oui_lookup.lookup_vendor", side_effect=AssertionError("No vendor download in replay")),
        patch("src.main.lookup_vendor", side_effect=AssertionError("No vendor download in replay")),
    ):
        engine = create_demo_database(generate_dataset(), tmp_path / "replay.db", replay=True)
        try:
            with Session(engine) as session:
                assert session.query(Device).count() == 7
                assert session.query(VisibilityWindow).count() == 14
                assert session.query(VisibilityWindow).filter_by(scan_count=2).count() == 6
                network = session.query(Device).filter(Device.ping_attempts > 0).one()
                assert network.ping_attempts == network.ping_replies == 3
        finally:
            engine.dispose()


def test_demo_blocks_all_mutations_before_any_live_scan():
    app = FastAPI()

    @app.post("/api/v1/port-scan")
    def prohibited():
        raise AssertionError("Live scan endpoint must not run")

    @app.get("/")
    def homepage():
        return {"demo": True}

    with TestClient(DemoSafetyMiddleware(app)) as client:
        assert client.get("/").headers["x-net-sentry-demo"] == "synthetic"
        for path in ("/api/v1/port-scan", "/api/v1/devices/demo/notes", "/api/v1/devices/demo/photo"):
            response = client.post(path)
            assert response.status_code == 409
            assert "read-only" in response.json()["detail"]


def test_generated_raw_samples_work_with_production_parsers():
    from src.bluetooth_scanner import _parse_bt_output
    from src.network_discovery import _parse_arp_output
    from src.ssdp_scanner import _parse_ssdp_response
    from src.wifi_scanner import _parse_netsh_output

    data = generate_dataset()
    raw = data["raw_samples"]
    with (
        patch("src.wifi_scanner.lookup_vendor", return_value="Synthetic vendor"),
        patch("src.network_discovery.lookup_vendor", return_value="Synthetic vendor"),
        patch("src.bluetooth_scanner.lookup_vendor", return_value="Synthetic vendor"),
        patch("src.ssdp_scanner._arp_lookup_mac", return_value=""),
        patch("subprocess.run", side_effect=AssertionError("No live ARP in raw parser tests")),
    ):
        assert _parse_netsh_output(raw["netsh"])[0].bssid == data["devices"][1]["mac_address"]
        assert _parse_arp_output(raw["arp"])[0].ip_address == "192.0.2.1"
        assert _parse_bt_output(raw["bluetooth"])[0].device_name.startswith("Demo ")
        assert _parse_ssdp_response("192.0.2.6", raw["ssdp"]).server.startswith("DemoOS")


def test_demo_ignores_inherited_private_config(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("NET_SENTRY_CONFIG", "private-config-that-must-not-be-loaded.yaml")
    monkeypatch.setenv("DATABASE_URL", "sqlite:///private-database-that-must-not-be-loaded.db")
    directory = tmp_path / "isolated"
    directory.mkdir()
    with patch("uvicorn.run") as run:
        serve_demo(directory, 8002)
    assert Path(os.environ["NET_SENTRY_CONFIG"]) == directory / "config.yaml"
    assert os.environ["DATABASE_URL"] == "sqlite:///" + (directory / "demo.db").as_posix()
    assert run.call_args.kwargs == {"host": "127.0.0.1", "port": 8002}
