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
    assert data["routers"][0]["telnet"]
    assert data["routers"][0]["state"] == "unknown"
    assert "RTSP" in data["cameras"][0]


def test_router_review(db_session, monkeypatch):
    from unittest.mock import MagicMock

    from src.network_tools import diagnose

    dev = Device(
        mac_address="02:01:02:03:04:05",
        device_type="network",
        category="router",
        ip_address="192.168.1.1",
        open_ports="80/http,8443/https-alt",
    )
    db_session.add(dev)
    db_session.commit()
    item = review(db_session)["routers"][0]
    assert item["state"] == "warn"
    assert item["links"][0][1] == "https://192.168.1.1:8443/"
    connection = MagicMock()
    monkeypatch.setattr("src.network_tools.http.client.HTTPConnection", connection)
    response = connection.return_value.getresponse.return_value.__enter__.return_value
    response.status = 302
    response.getheader.return_value = "https://192.168.1.1:8443/login"
    assert diagnose(db_session, "redirect", "", dev.id)["state"] == "good"
    response.getheader.return_value = "https://example.org/"
    assert diagnose(db_session, "redirect", "", dev.id)["state"] == "warn"
    response.status = 200
    assert "no server redirect" in diagnose(db_session, "redirect", "", dev.id)["text"]
    dev.open_ports = "443/https"
    assert review(db_session)["routers"][0]["state"] == "good"
    dev.open_ports = "80/http"
    dev.ip_address = "127.0.0.1"
    item = review(db_session)["routers"][0]
    assert item["state"] == "risk" and not item["check"] and not item["links"][0][1]


def test_device_checks(db_session, monkeypatch):
    import ssl
    from unittest.mock import MagicMock

    from fastapi import HTTPException

    from src.models import LineSample
    from src.network_tools import diagnose

    dev = Device(
        mac_address="02:01:02:03:04:05",
        device_type="network",
        ip_address="192.168.1.2",
        open_ports="445/smb,5001/https",
    )
    db_session.add(dev)
    for day, version in enumerate(["1", "2", "2"], 1):
        db_session.add(LineSample(at=datetime(2026, 1, day, tzinfo=UTC), router="Demo", firmware=version))
    db_session.commit()
    data = review(db_session)
    assert data["firmware"][0]["previous"] == "1"
    assert data["firmware"][0]["version"] == "2"
    assert data["others"][0]["certificates"] == [5001]
    assert "SMB" in data["others"][0]["reviews"][0][1]
    connect = MagicMock()
    monkeypatch.setattr("src.network_tools.socket.create_connection", connect)
    context = MagicMock()
    monkeypatch.setattr("src.network_tools.ssl.create_default_context", context)
    for port in ("443", "22"):
        with pytest.raises(HTTPException):
            diagnose(db_session, "certificate", port, dev.id)
    connect.assert_not_called()
    assert diagnose(db_session, "certificate", "5001", dev.id)["state"] == "good"
    assert context.return_value.minimum_version == ssl.TLSVersion.TLSv1_2
    connect.assert_called_once_with(("192.168.1.2", 5001), timeout=3)
    connect.side_effect = TimeoutError
    assert diagnose(db_session, "certificate", "5001", dev.id)["state"] == "unknown"
    dev.ip_address = "127.0.0.1"
    with pytest.raises(HTTPException):
        diagnose(db_session, "certificate", "5001", dev.id)


def test_firmware_history_ignores_partial_builds(db_session):
    from src.history.queries import line_history
    from src.models import LineSample

    for hour, version in enumerate(["3.0.388.123", "3.0.388", "3.0.388.123", "3.0.388.124", "3.0.388"]):
        db_session.add(LineSample(at=datetime(2026, 1, 1, hour, tzinfo=UTC), router="Demo", firmware=version))
    db_session.flush()
    item = review(db_session)["firmware"][0]
    assert item["version"] == "3.0.388.123" and item["previous"] is None
    current = line_history(db_session, "Demo", 1, datetime(2026, 1, 1, 4, tzinfo=UTC))["current"]
    assert current["firmware"] == item["version"]


def test_header_summary():
    from unittest.mock import MagicMock

    from src.network_tools import _header_report

    response = MagicMock(status=401)
    response.getheader.side_effect = {"Server": "private", "Set-Cookie": "secret", "Content-Type": "text/html"}.get
    result = _header_report(response, True)
    assert "restricted" in result and "Strict-Transport-Security" in result
    assert "private" not in result and "secret" not in result


def test_web_checks_handle_failures_without_following_redirects(monkeypatch):
    import ssl
    from unittest.mock import MagicMock

    from fastapi import HTTPException

    from src.network_tools import _headers_check, _leaf_details

    dev = Device(ip_address="192.168.1.2", open_ports="443/https")
    client = MagicMock()
    monkeypatch.setattr("src.network_tools.http.client.HTTPSConnection", client)
    with pytest.raises(HTTPException):
        _headers_check(dev, "22")
    client.assert_not_called()
    response = client.return_value.getresponse.return_value.__enter__.return_value
    response.status = 302
    response.getheader.side_effect = {"Location": "https://example.org", "Referrer-Policy": "no-referrer"}.get
    assert "redirect not followed" in _headers_check(dev, "443")["text"]
    client.return_value.request.assert_called_once_with("GET", "/", headers={"Connection": "close"})
    client.return_value.request.side_effect = ssl.SSLCertVerificationError()
    assert _headers_check(dev, "443")["state"] == "warn"
    client.return_value.request.side_effect = TimeoutError
    assert _headers_check(dev, "443")["state"] == "unknown"
    monkeypatch.setattr(ssl, "get_server_certificate", MagicMock(return_value="invalid"))
    assert "unavailable" in _leaf_details(dev.ip_address, 443)


def test_watch_stops_and_keeps_only_metadata(monkeypatch):
    import sys
    from collections import deque
    from types import SimpleNamespace
    from unittest.mock import MagicMock

    from src import inbound

    fake = MagicMock()
    fake.conf.route.route.return_value = ("demo", "192.0.2.1", None)
    monkeypatch.setitem(sys.modules, "scapy.all", fake)
    monkeypatch.setattr(inbound, "_recent", deque())
    monkeypatch.setattr(inbound, "_events", deque())
    monkeypatch.setattr(inbound, "_worker", None)
    monkeypatch.setattr(inbound, "_status", {})

    def capture(**kwargs):
        assert not kwargs["store"]
        packet = SimpleNamespace(src="192.0.2.2", dst="192.0.2.1", proto=6, payload=SimpleNamespace(dport=443))
        for _ in range(20):
            kwargs["prn"]({"IP": packet})
        inbound.control("stopwatch")

    fake.sniff.side_effect = capture
    inbound.control("watch")
    inbound._worker.join(5)
    result = inbound.control("activity")
    assert not result["running"] and result["text"] == "Stopped"
    assert "repeated attempts" in result["events"][0]
    assert result["rows"][0]["destination"] == "192.0.2.1" and result["rows"][0]["source"] == "192.0.2.2"
    fake.conf.route.route.return_value = ("demo", "127.0.0.1", None)
    inbound._listen()
    assert "No default" in inbound.control("activity")["text"]


def test_continuous_capture_and_alerts(monkeypatch):
    import sys
    import threading
    from collections import deque
    from unittest.mock import MagicMock

    from src import inbound

    fake = MagicMock()
    fake.conf.route.route.return_value = ("demo", "192.0.2.1", None)
    started = threading.Event()

    def start():
        fake.AsyncSniffer.call_args.kwargs["started_callback"]()
        started.set()

    fake.AsyncSniffer.return_value.start.side_effect = start
    monkeypatch.setitem(sys.modules, "scapy.all", fake)
    monkeypatch.setattr(inbound, "_recent", deque(maxlen=32))
    monkeypatch.setattr(inbound, "_counts", {})
    monkeypatch.setattr(inbound, "_events", deque())
    monkeypatch.setattr(inbound, "_worker", None)
    monkeypatch.setattr(inbound, "_stop", threading.Event())
    monkeypatch.setattr(inbound, "_status", {})
    options = {"ports": 3, "attempts": 4, "pings": 5}
    try:
        assert not inbound.background(options)
        assert started.wait(3)
        assert inbound.control("stopwatch")["continuous"]
        for port in (80, 80, 81, 82, 80, 80, 80):
            inbound._record("192.0.2.2", port, 1)
        for _ in range(5):
            inbound._record("192.0.2.3", 0, 2)
        incidents = inbound.background(options)
        assert len(incidents) == 3
        assert "5 TCP" in incidents[1][2]
        assert "Ping burst" in incidents[2][1]
        assert not inbound.background(options)
        fake.AsyncSniffer.assert_called_once()
        assert fake.AsyncSniffer.call_args.kwargs["store"] is False
    finally:
        inbound.background(None)
        inbound._worker.join(3)
    fake.AsyncSniffer.return_value.stop.assert_called_once()
    assert not inbound.control("activity")["running"]


def test_activity_patterns(monkeypatch):
    from collections import deque

    from src import inbound

    monkeypatch.setattr(inbound, "_recent", deque())
    monkeypatch.setattr(inbound, "_counts", {})
    monkeypatch.setattr(inbound, "_events", deque())
    for port in range(1, 11):
        inbound._record("192.0.2.1", port, float(port))
    assert "possible port scan" in inbound.control("activity")["events"][0]
    inbound._record("192.0.2.1", 0, 80)
    assert "ICMP echo request" in inbound.control("activity")["events"][0]
    assert len(inbound._recent) == 1


def test_decoy_denies_without_logging_credentials(capsys):
    from unittest.mock import MagicMock

    from src.decoy import Reject

    request = MagicMock()
    request.recv.return_value = b"POST "
    Reject(request, ("192.0.2.2", 1234), MagicMock())
    request.recv.assert_called_once_with(5)
    assert b"403" in request.sendall.call_args.args[0]
    assert "possible login" in capsys.readouterr().out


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
