"""Diagnostics use synthetic records and local sockets only."""

from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from src.api import app, get_db
from src.config import AppConfig, _apply_env_overrides
from src.models import AccessPointSample, Device
from src.network_tools import review, wake_packet


def test_packet():
    assert wake_packet("02:01:02:03:04:05") == bytes([255] * 6 + [2, 1, 2, 3, 4, 5] * 16)
    with pytest.raises(ValueError, match="unicast"):
        wake_packet("FF:FF:FF:FF:FF:FF")


def test_profiles(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("NET_SENTRY_INVENTORY", "Office")
    assert _apply_env_overrides(AppConfig()).database.url.endswith(".Office.db")
    monkeypatch.setenv("NET_SENTRY_INVENTORY", "../bad")
    with pytest.raises(ValueError, match="inventory name"):
        _apply_env_overrides(AppConfig())


def test_review(db_session):
    mac = "02:01:02:03:04:05"
    db_session.add(Device(mac_address=mac, device_type="network", category="router", open_ports="23/telnet,554/rtsp"))
    for channel in [1, 6]:
        db_session.add(AccessPointSample(mac_address=mac, at=datetime.now(UTC), source="scan", channel=channel))
    db_session.commit()
    data = review(db_session)
    assert data["channels"] == [("Wi-Fi · Ch 6", 1)]
    assert "Telnet" in data["routers"][0]
    assert "RTSP" in data["cameras"][0]


def test_local_tools(db_session):
    app.dependency_overrides[get_db] = lambda: db_session
    try:
        client = TestClient(app, client=("127.0.0.1", 4444))
        path = "/api/v1/network-tool?tool=dns&host=localhost"
        assert client.get("/network-tools").status_code == 200
        assert client.post(path).status_code == 403
        headers = {"X-CSRFToken": client.cookies["csrftoken"]}
        assert "127.0.0.1" in client.post(path, headers=headers).json()["text"]
        remote = TestClient(app, client=("192.0.2.1", 1234))
        remote.cookies.update(client.cookies)
        assert remote.post(path, headers=headers).status_code == 403
    finally:
        app.dependency_overrides.pop(get_db)
