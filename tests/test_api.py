"""Tests for FastAPI application and REST API endpoints."""

from collections.abc import Generator
from datetime import UTC, datetime
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from src.api import app, get_db, set_engine
from src.database import get_session
from src.models import Base, Device, VisibilityWindow
from src.network_latency import PingResult


@pytest.fixture(autouse=True)
def reset_api_rate_limits():
    """Independent API tests should not consume each other's request allowance."""
    from src.api import limiter

    limiter.reset()


@pytest.fixture
def db_engine():
    """Create an in-memory database engine for testing."""
    engine = create_engine(
        "sqlite:///:memory:",
        echo=False,
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture
def client(db_engine):
    """Create a test client with dependency override."""

    def _override_get_db() -> Generator[Session]:
        with get_session(db_engine) as session:
            yield session

    set_engine(db_engine)
    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app, base_url="http://localhost") as c:
        yield c
    app.dependency_overrides.clear()
    set_engine(None)


@pytest.fixture
def seeded_client(db_engine):
    """Create a test client with seeded data."""
    now = datetime.now(UTC)
    with get_session(db_engine) as session:
        d = Device(
            mac_address="AA:BB:CC:DD:EE:FF",
            device_type="wifi_ap",
            vendor="TestVendor",
            device_name="TestDevice",
            ssid="TestNet",
            category="access_point",
            is_whitelisted=False,
            created_at=now,
            updated_at=now,
        )
        session.add(d)
        session.flush()
        w = VisibilityWindow(
            mac_address="AA:BB:CC:DD:EE:FF",
            first_seen=now,
            last_seen=now,
            signal_strength_dbm=-50.0,
            min_signal_dbm=-55.0,
            max_signal_dbm=-45.0,
            scan_count=3,
        )
        session.add(w)

    def _override_get_db() -> Generator[Session]:
        with get_session(db_engine) as session:
            yield session

    set_engine(db_engine)
    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app, base_url="http://localhost") as c:
        yield c
    app.dependency_overrides.clear()
    set_engine(None)


class TestNearbyDiscovery:
    def test_network_filter_wildcard_exclusion_and_future(self, client, db_engine):
        import json

        from src.api import _network_key

        def add(index, names):
            with get_session(db_engine) as session:
                session.add(
                    Device(
                        mac_address=f"02:00:00:00:00:0{index}",
                        device_type="wifi_client",
                        wifi_metadata=json.dumps({"frame_types": ["Probe request"], "probed_ssids": names}),
                    )
                )

        add(1, ["Any network"])
        add(2, ["Any network", "A&B"])
        add(3, [])
        rules = {_network_key("Any network"): "include", _network_key("A&B"): "exclude", "net_future": "include"}
        page = client.get("/nearby", params=rules).text
        assert "02:00:00:00:00:01" in page and "02:00:00:00:00:02" not in page
        assert "02:00:00:00:00:03" not in page
        assert "A&amp;B" in page
        add(4, ["New"])
        page = client.get("/nearby", params=rules).text
        assert "02:00:00:00:00:04" in page
        rules["net_future"] = "exclude"
        assert "02:00:00:00:00:04" not in client.get("/nearby", params=rules).text
        assert "02:00:00:00:00:03" in client.get("/nearby?net_missing=include").text

    def test_probe_filters_are_independent(self, client, db_engine):
        now = datetime.now(UTC).timestamp()
        with get_session(db_engine) as session:
            for suffix, attrs in enumerate(
                [
                    {"label": "Demo Tablet", "model": "TestPad", "observations": {"signals": {"Wi-Fi frame": now}}},
                    {"vendor": "Demo Vendor", "observations": {"signals": {"IPv6 neighbour": now}}},
                    {
                        "trust_status": "family",
                        "observations": {"routers": {"ap": {"confirmed": now, "online": False, "checked": now}}},
                    },
                    {"observations": {"signals": {"Ping reply": now - 900}}},
                ]
            ):
                session.add(
                    Device(
                        mac_address=f"02:00:00:00:00:0{suffix}",
                        device_type="wifi_client",
                        wifi_metadata='{"frame_types":["Probe request"]}',
                        **attrs,
                    )
                )
        page = client.get("/nearby?recognition=known&lan=none").text
        assert "Demo Tablet · TestPad" in page and "Private MAC" in page
        assert "Demo Vendor" not in page
        recent = client.get("/nearby?recognition=unknown&lan=recent").text
        assert "Demo Vendor" in recent and "Demo Tablet" not in recent
        assert "02:00:00:00:00:03" not in recent
        past = client.get("/nearby?lan=past").text
        assert "02:00:00:00:00:02" in past and "02:00:00:00:00:03" in past
        assert "No probe records match" in client.get("/nearby?lan=recent&recognition=known").text

    def test_probe_capture_and_history(self, client, db_engine):
        import json

        data = {
            "frame_types": ["Probe request", "Probe response"],
            "frames": 999,
            "probed_ssids": ["<script>"],
            "wildcard_probe": True,
            "probe_response": {
                "at": "2026-03-01T10:01:00+00:00",
                "networks": ["DemoNet"],
                "count": 17,
                "signal": -42,
                "channel": 6,
            },
        }
        with get_session(db_engine) as session:
            session.add(Device(mac_address="02:00:00:00:00:01", device_type="wifi_ap", wifi_metadata=json.dumps(data)))
        page = client.get("/nearby").text
        assert "Probe request" in page and "Probe response" in page
        assert "Any network, &lt;script&gt;" in page and "Historical" in page
        assert "DemoNet" in page and "-42 dBm" in page and "<td>17</td>" in page
        assert "<td>999</td>" not in page

    def test_empty_nearby_page_explains_discovery(self, client):
        response = client.get("/nearby")
        assert response.status_code == 200
        assert "No nearby scan has completed" in response.text
        assert "not proof of LAN access" in response.text

    def test_nearby_pagination_escaping_and_diagnostics(self, client, db_engine):
        from src.models import NearbyDevice, NearbyScan

        now = datetime.now(UTC)
        with get_session(db_engine) as session:
            for i in range(51):
                session.add(
                    NearbyDevice(
                        identity=f"{i:064x}",
                        source="WCN",
                        name="<script>device</script>",
                        first_seen=now,
                        last_seen=now,
                        scan_count=1,
                    )
                )
            session.add(
                NearbyScan(
                    started_at=now,
                    completed_at=now,
                    protocols_started=2,
                    device_count=0,
                    error="Bluetooth: discovery unavailable",
                )
            )
        first = client.get("/nearby").text
        assert "&lt;script&gt;device&lt;/script&gt;" in first
        assert "Bluetooth: discovery unavailable" in first
        assert "Page 1 of 2" in first
        assert first.count("&lt;script&gt;device&lt;/script&gt;") == 50
        assert client.get("/nearby?page=2").text.count("&lt;script&gt;device&lt;/script&gt;") == 1
        assert "Page 2 of 2" in client.get("/nearby?page=999").text


class TestHealthCheck:
    """Tests for /api/v1/health endpoint."""

    @pytest.mark.timeout(30)
    def test_healthy_with_db(self, client) -> None:
        resp = client.get("/api/v1/health")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "healthy"
        assert data["database"]["connected"] is True
        assert "timestamp" in data

    @pytest.mark.timeout(30)
    def test_startup_fails_without_database(self) -> None:
        set_engine(None)
        app.dependency_overrides.clear()
        with (
            patch("src.api.init_database", side_effect=RuntimeError("no db")),
            pytest.raises(RuntimeError, match="no db"),
            TestClient(app, base_url="http://localhost"),
        ):
            pass

    @pytest.mark.timeout(30)
    def test_lifespan_disposes_database_engine_it_creates(self) -> None:
        set_engine(None)
        app.dependency_overrides.clear()
        owned_engine = MagicMock()

        with (
            patch("src.api.init_database", return_value=owned_engine),
            TestClient(
                app,
                base_url="http://localhost",
            ),
        ):
            pass

        owned_engine.dispose.assert_called_once_with()


class TestPrometheusMetrics:
    """Tests for /metrics endpoint."""

    @pytest.mark.timeout(30)
    def test_metrics_returns_text(self, client) -> None:
        import src.metrics  # noqa: F401 — ensure metrics registered

        resp = client.get("/metrics")
        assert resp.status_code == 200
        assert "net_sentry" in resp.text


class TestListDevices:
    """Tests for GET /api/v1/devices."""

    @pytest.mark.timeout(30)
    def test_empty_db(self, client) -> None:
        resp = client.get("/api/v1/devices")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total"] == 0
        assert data["devices"] == []

    @pytest.mark.timeout(30)
    def test_with_data(self, seeded_client) -> None:
        resp = seeded_client.get("/api/v1/devices")
        data = resp.json()
        assert data["total"] == 1
        assert data["devices"][0]["mac_address"] == "AA:BB:CC:DD:EE:FF"

    @pytest.mark.timeout(30)
    def test_pagination_params(self, client) -> None:
        resp = client.get("/api/v1/devices?page=2&page_size=10")
        data = resp.json()
        assert data["page"] == 2
        assert data["page_size"] == 10

    @pytest.mark.timeout(30)
    def test_device_type_filter(self, seeded_client) -> None:
        resp = seeded_client.get("/api/v1/devices?device_type=bluetooth")
        data = resp.json()
        assert data["total"] == 0

        resp = seeded_client.get("/api/v1/devices?device_type=wifi_ap")
        data = resp.json()
        assert data["total"] == 1


class TestGetDevice:
    """Tests for GET /api/v1/devices/{mac_address}."""

    @pytest.mark.timeout(30)
    def test_existing_device(self, seeded_client) -> None:
        resp = seeded_client.get("/api/v1/devices/AA:BB:CC:DD:EE:FF")
        data = resp.json()
        assert data["mac_address"] == "AA:BB:CC:DD:EE:FF"
        assert data["vendor"] == "TestVendor"
        assert data["latest_window"] is not None
        assert data["latest_window"]["scan_count"] == 3

    @pytest.mark.timeout(30)
    def test_missing_device(self, client) -> None:
        resp = client.get("/api/v1/devices/00:00:00:00:00:00")
        assert resp.status_code == 404
        data = resp.json()
        assert data["detail"] == "Device not found"


class TestGetDeviceWindows:
    """Tests for GET /api/v1/devices/{mac}/windows."""

    @pytest.mark.timeout(30)
    def test_device_windows(self, seeded_client) -> None:
        resp = seeded_client.get("/api/v1/devices/AA:BB:CC:DD:EE:FF/windows")
        data = resp.json()
        assert data["total"] == 1
        assert data["windows"][0]["signal_strength_dbm"] == pytest.approx(-50.0)

    @pytest.mark.timeout(30)
    def test_no_windows(self, client) -> None:
        resp = client.get("/api/v1/devices/00:00:00:00:00:00/windows")
        data = resp.json()
        assert data["total"] == 0


class TestSummary:
    """Tests for GET /api/v1/summary."""

    @pytest.mark.timeout(30)
    def test_summary_empty(self, client) -> None:
        resp = client.get("/api/v1/summary")
        data = resp.json()
        assert data["total_devices"] == 0
        assert "timestamp" in data

    @pytest.mark.timeout(30)
    def test_summary_with_data(self, seeded_client) -> None:
        resp = seeded_client.get("/api/v1/summary")
        data = resp.json()
        assert data["total_devices"] == 1
        assert data["device_types"]["wifi_ap"] == 1


class TestDashboard:
    """Tests for GET / (HTMX dashboard)."""

    @pytest.mark.timeout(30)
    def test_dashboard_renders(self, client) -> None:
        resp = client.get("/")
        assert resp.status_code == 200
        assert "Net Sentry" in resp.text

    @pytest.mark.timeout(30)
    def test_dashboard_with_data(self, seeded_client) -> None:
        resp = seeded_client.get("/")
        assert resp.status_code == 200
        assert "AA:BB:CC:DD:EE:FF" in resp.text


class TestDevicesTableFragment:
    """Tests for GET /api/v1/devices-table (HTMX fragment)."""

    @pytest.mark.timeout(30)
    def test_fragment_renders(self, client) -> None:
        resp = client.get("/api/v1/devices-table")
        assert resp.status_code == 200


class TestSetEngine:
    """Tests for set_engine helper."""

    @pytest.mark.timeout(30)
    def test_set_and_clear(self, db_engine) -> None:
        from collections.abc import Generator

        def _override() -> Generator[Session]:
            with get_session(db_engine) as session:
                yield session

        set_engine(db_engine)
        app.dependency_overrides[get_db] = _override
        with TestClient(app, base_url="http://localhost") as c:
            resp = c.get("/api/v1/health")
            assert resp.json()["database"]["connected"] is True
        app.dependency_overrides.clear()
        set_engine(None)


class TestSerializeDevice:
    """Tests for _serialize_device helper."""

    @pytest.mark.timeout(30)
    def test_serialize_fields(self, seeded_client) -> None:
        resp = seeded_client.get("/api/v1/devices/AA:BB:CC:DD:EE:FF")
        data = resp.json()
        assert "id" in data
        assert "created_at" in data
        assert "updated_at" in data
        assert data["ssid"] == "TestNet"


class TestWebPortScan:
    """Manual scans persist results and respect API boundaries."""

    @pytest.fixture(autouse=True)
    def isolated_job(self, monkeypatch):
        from src.web_port_scan import WebPortScan

        monkeypatch.setattr("src.api._web_port_scan", WebPortScan())

    def _post(self, client, suffix=""):
        client.get("/")
        return client.post("/api/v1/port-scan" + suffix, headers={"X-CSRFToken": client.cookies["csrftoken"]})

    def test_scan_results_and_ui(self, seeded_client, db_engine):
        from src.port_scanner import OpenPort

        with get_session(db_engine) as session:
            session.query(Device).first().ip_address = "192.168.1.25"
        with patch("src.web_port_scan.scan_host_ports", return_value=[OpenPort(22, "ssh")]) as scanner:
            response = self._post(seeded_client, "?mac_address=AA:BB:CC:DD:EE:FF")
        assert response.status_code == 202
        assert scanner.call_args.args[0] == "192.168.1.25"
        job = seeded_client.get("/api/v1/port-scan").json()
        assert (
            job.items()
            >= {"state": "completed", "total": 1, "completed": 1, "failed": 0, "deferred": 0, "full": False}.items()
        )
        device = seeded_client.get("/api/v1/devices/AA:BB:CC:DD:EE:FF").json()
        assert device["open_ports"] == [{"port": 22, "service": "ssh"}]
        assert device["ports_scanned"] is True
        for url in ("/", "/api/v1/devices-table", "/devices/AA:BB:CC:DD:EE:FF"):
            html = seeded_client.get(url).text
            assert "22/ssh" in html
            assert 'data-port-scan="AA:BB:CC:DD:EE:FF"' in html

    def test_bulk_skips_no_ip_and_rescans_cached(self, seeded_client, db_engine):
        with get_session(db_engine) as session:
            device = session.query(Device).first()
            device.ip_address = "192.168.1.25"
            device.open_ports = "22/ssh"
            session.add(Device(mac_address="00:11:22:33:44:55", device_type="bluetooth"))
        with patch("src.web_port_scan.scan_host_ports", return_value=[]) as scanner:
            assert self._post(seeded_client).status_code == 202
        assert scanner.call_count == 1
        device = seeded_client.get("/api/v1/devices/AA:BB:CC:DD:EE:FF").json()
        assert device["open_ports"] == []
        assert device["ports_scanned"] is True
        assert "None found" in seeded_client.get("/").text

    def test_invalid_targets_and_csrf(self, seeded_client):
        assert seeded_client.post("/api/v1/port-scan").status_code == 403
        assert self._post(seeded_client).status_code == 422
        assert self._post(seeded_client, "?mac_address=missing").status_code == 404
        assert "Not scanned" in seeded_client.get("/").text
        assert "No usable IP address" in seeded_client.get("/devices/AA:BB:CC:DD:EE:FF").text

    def test_busy_and_failed_scan_preserves_cache(self, seeded_client, db_engine):
        from src.api import _web_port_scan

        with get_session(db_engine) as session:
            device = session.query(Device).first()
            device.ip_address = "192.168.1.25"
            device.open_ports = "80/http"
        _web_port_scan.reserve(1)
        assert self._post(seeded_client).status_code == 409
        from src.config import PortScanConfig

        with patch("src.web_port_scan.scan_host_ports", side_effect=RuntimeError("scan failure")):
            _web_port_scan.run(db_engine, [("AA:BB:CC:DD:EE:FF", "192.168.1.25")], PortScanConfig())
        assert _web_port_scan.status()["failed"] == 1
        assert _web_port_scan.status()["state"] == "failed"
        assert "80/http" in seeded_client.get("/").text

    @pytest.mark.parametrize(
        "address",
        [
            None,
            "host.example",
            "127.0.0.1",
            "169.254.169.254",
            "8.8.8.8",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "255.255.255.255",
        ],
    )
    def test_unscannable_addresses(self, address):
        from src.web_port_scan import can_scan

        assert not can_scan(address)


@pytest.mark.parametrize(
    ("rtt", "bound", "text", "detail_text"),
    [
        (3.2, False, "3.2 ms", "3.2 ms"),
        (59.5, False, "60 ms", "59.5 ms"),
        (1, True, "&lt;1 ms", "&lt;1.0 ms"),
        (None, False, "No ping reply", "No ping reply"),
    ],
)
def test_network_ping_in_table_detail_and_api(seeded_client, db_engine, rtt, bound, text, detail_text):
    with get_session(db_engine) as session:
        device = session.query(Device).first()
        device.device_type = "network"
        device.ip_address = "192.168.1.25"
        device.ping_rtt_ms = rtt
        device.ping_rtt_upper_bound = bound
        device.ping_checked_at = datetime.now(UTC)
    for url in ("/", "/api/v1/devices-table"):
        assert text in seeded_client.get(url).text
    assert detail_text in seeded_client.get("/devices/AA:BB:CC:DD:EE:FF").text
    data = seeded_client.get("/api/v1/devices/AA:BB:CC:DD:EE:FF").json()
    assert data["ping_rtt_ms"] == rtt
    assert data["ping_rtt_upper_bound"] == bound
    assert data["ping_checked_at"]


@pytest.mark.parametrize("responds", [True, False])
def test_stale_manual_scan_pings_before_scanning_or_deferring(seeded_client, db_engine, responds, monkeypatch):
    from datetime import timedelta

    from src.web_port_scan import WebPortScan

    monkeypatch.setattr("src.api._web_port_scan", WebPortScan())
    with get_session(db_engine) as session:
        device = session.query(Device).first()
        device.ip_address = "192.168.1.25"
        device.open_ports = "22/ssh"
        session.query(VisibilityWindow).first().last_seen = datetime.now(UTC) - timedelta(days=180)
    seeded_client.get("/")
    with (
        patch("src.web_port_scan.ping_latency", return_value=PingResult(2 if responds else None)) as ping,
        patch("src.web_port_scan.scan_host_ports", return_value=[]) as scanner,
    ):
        response = seeded_client.post(
            "/api/v1/port-scan?mac_address=AA:BB:CC:DD:EE:FF",
            headers={"X-CSRFToken": seeded_client.cookies["csrftoken"]},
        )
    assert response.status_code == 202
    ping.assert_called_once_with("192.168.1.25")
    assert scanner.call_count == int(responds)
    device = seeded_client.get("/api/v1/devices/AA:BB:CC:DD:EE:FF").json()
    assert device["port_scan_pending"] is (not responds)
    assert device["ping_attempts"] == 1
    assert device["ping_replies"] == int(responds)
    assert device["open_ports"] == ([] if responds else [{"port": 22, "service": "ssh"}])
    job = seeded_client.get("/api/v1/port-scan").json()
    assert job["deferred"] == int(not responds)
    if not responds:
        assert "Waiting for device" in seeded_client.get("/").text
        assert "Scan pending" in seeded_client.get("/devices/AA:BB:CC:DD:EE:FF").text


@pytest.mark.parametrize("fresh_detection", [True, False])
def test_persisted_pending_scan_retries_after_restart(seeded_client, db_engine, fresh_detection):
    from datetime import timedelta

    from src.config import PortScanConfig
    from src.port_scanner import OpenPort
    from src.web_port_scan import WebPortScan

    with get_session(db_engine) as session:
        device = session.query(Device).first()
        device.port_scan_requested_at = datetime.now(UTC) - timedelta(days=1)
        device.ip_address = "192.168.1.99"  # Rediscovery may change the old IP.
        device.open_ports = "22/ssh"
        if not fresh_detection:
            session.query(VisibilityWindow).first().last_seen = datetime.now(UTC) - timedelta(days=180)
    restarted_worker = WebPortScan()
    with (
        patch("src.web_port_scan.ping_latency", return_value=PingResult(1, True)) as ping,
        patch("src.web_port_scan.scan_host_ports", return_value=[OpenPort(80, "http")]) as scanner,
    ):
        restarted_worker.retry_pending(db_engine, PortScanConfig(enabled=False))
    scanner.assert_called_once()
    assert scanner.call_args.args[0] == "192.168.1.99"
    assert ping.call_count == int(not fresh_detection)
    with get_session(db_engine) as session:
        device = session.query(Device).first()
        assert device.port_scan_requested_at is None
        assert device.open_ports == "22/ssh,80/http"  # nobody was asked, so nothing known is deleted


def test_failed_pending_retry_preserves_request_and_cached_ports(seeded_client, db_engine):
    from src.config import PortScanConfig
    from src.web_port_scan import WebPortScan

    with get_session(db_engine) as session:
        device = session.query(Device).first()
        device.port_scan_requested_at = datetime.now(UTC)
        device.ip_address = "192.168.1.25"
        device.open_ports = "22/ssh"
    worker = WebPortScan()
    with patch("src.web_port_scan.scan_host_ports", side_effect=RuntimeError("scan failure")):
        worker.retry_pending(db_engine, PortScanConfig())
    assert worker.status()["failed"] == 1
    with get_session(db_engine) as session:
        device = session.query(Device).first()
        assert device.port_scan_requested_at is not None
        assert device.open_ports == "22/ssh"


@pytest.mark.parametrize(
    ("attempts", "replies", "loss", "text"),
    [
        (20, 18, 10.0, "18/20 pings"),
        (4, 0, 100.0, "0/4 pings"),
        (0, 0, None, "Not measured"),
    ],
)
def test_ping_reply_statistics_in_ui_and_api(seeded_client, db_engine, attempts, replies, loss, text):
    with get_session(db_engine) as session:
        device = session.query(Device).first()
        device.device_type = "network"
        device.ip_address = "192.168.1.25"
        device.ping_attempts = attempts
        device.ping_replies = replies
        device.ping_statistics_started_at = datetime.now(UTC) if attempts else None
    for url in ("/", "/api/v1/devices-table", "/devices/AA:BB:CC:DD:EE:FF"):
        html = seeded_client.get(url).text
        assert text in html
        if loss is not None:
            # The table drops decimals it does not need; the device page keeps one.
            assert (f"{loss:.1f}%" if url.startswith("/devices/") else f">{loss:g}%<") in html
    data = seeded_client.get("/api/v1/devices/AA:BB:CC:DD:EE:FF").json()
    assert data["ping_attempts"] == attempts
    assert data["ping_replies"] == replies
    assert data["ping_loss_percent"] == loss


@pytest.mark.parametrize(("attempts", "replies", "loss"), [(10, 8, 20.0), (3, 0, 100.0), (0, 0, None)])
def test_visibility_window_ping_loss_in_details_fragment_and_export(seeded_client, db_engine, attempts, replies, loss):
    with get_session(db_engine) as session:
        device = session.query(Device).first()
        device.device_type = "network"
        window = session.query(VisibilityWindow).first()
        window.ping_attempts = attempts
        window.ping_replies = replies
        window.ping_statistics_started_at = datetime.now(UTC) if attempts else None
    page = seeded_client.get("/devices/AA:BB:CC:DD:EE:FF").text
    assert "<th>Ping replies</th>" in page
    assert ">Ping loss" in page
    fragment = seeded_client.get("/api/v1/devices/AA:BB:CC:DD:EE:FF/windows-table").text
    for html in (page, fragment):
        if attempts:
            assert f"{replies}/{attempts}" in html
            assert f"{loss:.1f}%" in html
        else:
            assert "Not recorded" in html
    window_data = seeded_client.get("/api/v1/devices/AA:BB:CC:DD:EE:FF/windows").json()["windows"][0]
    assert window_data["ping_attempts"] == attempts
    assert window_data["ping_replies"] == replies
    assert window_data["ping_loss_percent"] == loss
    import csv
    import io

    exported = list(csv.DictReader(io.StringIO(seeded_client.get("/api/v1/export/windows.csv").text)))
    assert exported[0]["ping_attempts"] == str(attempts)


def test_radio_only_window_has_no_ping_loss_column(seeded_client):
    page = seeded_client.get("/devices/AA:BB:CC:DD:EE:FF").text
    assert "<th>Ping replies</th>" not in page
    assert "Not recorded" not in seeded_client.get("/api/v1/devices/AA:BB:CC:DD:EE:FF/windows-table").text


def test_radio_page_and_log_import(seeded_client, db_engine):
    page = seeded_client.get("/radio")
    assert page.status_code == 200
    assert "No monitor capture in this period" in page.text
    assert "Automatic router log collection is not connected" in page.text
    log = "Dec 11 12:00:00 kernel: Radar detected on channel 100 <script>alert(1)</script>"
    assert seeded_client.post("/api/v1/radio/events/import", data={"log_text": log}).status_code == 403
    headers = {"X-CSRFToken": seeded_client.cookies["csrftoken"]}
    for count in (1, 0):
        response = seeded_client.post(
            "/api/v1/radio/events/import", data={"log_text": log, "source": "ASUS"}, headers=headers
        )
        assert response.status_code == 200
        assert response.json()["imported"] == count
    html = seeded_client.get("/radio").text
    assert "Radar detected on channel 100" in html
    assert "&lt;script&gt;" in html
    assert "<script>alert(1)</script>" not in html
    assert (
        seeded_client.post("/api/v1/radio/events/import", data={"log_text": "a" * 200001}, headers=headers).status_code
        == 422
    )


@pytest.mark.parametrize(
    ("kind", "icon"),
    [
        ("network", "network"),
        ("ssdp", "network"),
        ("mdns", "network"),
        ("netbios", "network"),
        ("wifi", "wifi"),
        ("wifi_ap", "wifi-ap"),
        ("wifi_client", "wifi-client"),
        ("bluetooth", "bluetooth"),
        ("snmp", "snmp"),
        ("<zigbee>", "other"),
    ],
)
def test_type_is_an_icon_with_the_name_on_hover(client, db_engine, kind, icon):
    from html import escape

    with get_session(db_engine) as session:
        session.add(Device(mac_address="02:00:00:00:03:01", device_type=kind))
    html = client.get("/").text
    name = escape(kind)
    assert f'title="{name}" aria-label="{name}"><svg' in html
    assert f'<use href="#type-{icon}">' in html and f'<symbol id="type-{icon}"' in html
    assert "<zigbee>" not in html


def test_main_table_signal_has_no_false_precision(client, db_engine):
    now = datetime.now(UTC)
    with get_session(db_engine) as session:
        session.add(Device(mac_address="02:00:00:00:02:01", device_type="bluetooth"))
        session.add(
            VisibilityWindow(
                mac_address="02:00:00:00:02:01", first_seen=now, last_seen=now, signal_strength_dbm=-85.0, scan_count=1
            )
        )
    html = client.get("/api/v1/devices-table").text
    assert ">-85 dBm</span>" in html and 'title="-85.0 dBm"' in html


@pytest.mark.parametrize("order", ["asc", "desc"])
def test_ping_loss_sort_is_global_and_unknown_values_are_last(seeded_client, db_engine, order):
    import re

    addresses = [f"00:11:22:00:00:{i:02X}" for i in range(55)]
    with get_session(db_engine) as session:
        for i, mac in enumerate(addresses):
            session.add(Device(mac_address=mac, device_type="network", ping_attempts=100, ping_replies=i))
    expected = addresses if order == "desc" else list(reversed(addresses))
    for prefix in ("/?", "/api/v1/devices-table?"):
        first = seeded_client.get(f"{prefix}sort=ping_loss&order={order}&page=1").text
        second = seeded_client.get(f"{prefix}sort=ping_loss&order={order}&page=2").text
        assert re.findall(r"<code>([^<]+)</code>", first) == expected[:50]
        assert re.findall(r"<code>([^<]+)</code>", second) == [*expected[50:], "AA:BB:CC:DD:EE:FF"]
        assert f"sort=ping_loss&amp;order={order}" in first
    assert seeded_client.get("/?sort=invalid").status_code == 422


def test_categories_have_visible_labels_and_decorative_icons(seeded_client, db_engine):
    with get_session(db_engine) as session:
        session.query(Device).first().category = "mobile"
    html = seeded_client.get("/").text
    assert ">Category</a>" in html
    assert "Mobile Phone" in html
    assert '<span aria-hidden="true">📱</span>' in html
    assert 'class="ping-loss"' in html
    assert ">Ping loss" in html


def test_client_metadata_is_exposed_without_claiming_phone_identity(seeded_client, db_engine):
    import json

    with get_session(db_engine) as session:
        device = session.query(Device).first()
        device.device_type = "wifi_client"
        device.wifi_metadata = json.dumps(
            {
                "frame_types": ["Probe request"],
                "probed_ssids": ["Requested network"],
                "manufacturer": "Advertised maker",
                "bssids": ["00:11:22:33:44:55"],
            }
        )
        session.add(Device(mac_address="00:11:22:33:44:55", device_type="wifi_ap", ssid="Observed network"))
    html = seeded_client.get("/devices/AA:BB:CC:DD:EE:FF").text
    assert "Locally administered / possibly randomized" in html
    assert "Not reliable for this address" in html
    assert "Requested network" in html
    assert "Observed network" in html
    assert "Advertised maker" in html
    data = seeded_client.get("/api/v1/devices/AA:BB:CC:DD:EE:FF").json()
    assert data["mac_address_type"] == "locally_administered"
    assert data["wifi_metadata"]["frame_types"] == ["Probe request"]


def test_window_loss_has_its_own_sortable_column(seeded_client, db_engine):
    from datetime import timedelta

    with get_session(db_engine) as session:
        session.query(Device).first().device_type = "network"
        window = session.query(VisibilityWindow).first()
        window.ping_attempts = 10
        window.ping_replies = 9
        window.first_seen = datetime.now(UTC) - timedelta(days=2)
        window.last_seen = window.first_seen
        session.add(
            VisibilityWindow(
                mac_address=window.mac_address,
                first_seen=datetime.now(UTC),
                last_seen=datetime.now(UTC),
                ping_attempts=10,
                ping_replies=1,
            )
        )
    descending = seeded_client.get("/api/v1/devices/AA:BB:CC:DD:EE:FF/windows-table?sort=ping_loss&order=desc").text
    ascending = seeded_client.get("/api/v1/devices/AA:BB:CC:DD:EE:FF/windows-table?sort=ping_loss&order=asc").text
    assert descending.index("90.0%") < descending.index("10.0%")
    assert ascending.index("10.0%") < ascending.index("90.0%")


@pytest.mark.parametrize(
    ("column", "asc", "desc"),
    [
        ("mac", [0, 1, 2], [2, 1, 0]),
        ("type", [1, 2, 0], [0, 2, 1]),
        ("category", [1, 0, 2], [0, 1, 2]),
        ("name", [1, 0, 2], [0, 1, 2]),
        ("vendor", [1, 0, 2], [0, 1, 2]),
        ("signal", [2, 1, 0], [2, 0, 1]),
        ("last_seen", [0, 1, 2], [1, 0, 2]),
        ("first_seen", [1, 0, 2], [0, 1, 2]),
        ("scans", [0, 1, 2], [1, 0, 2]),
        ("ports", [1, 0, 2], [0, 1, 2]),
        ("port_scan", [1, 0, 2], [2, 0, 1]),
    ],
)
def test_main_table_column_sorting(client, db_engine, column, asc, desc):
    import re
    from datetime import timedelta

    now = datetime.now(UTC)
    addresses = [f"00:11:22:33:44:{i:02X}" for i in range(1, 4)]
    with get_session(db_engine) as session:
        session.add_all(
            [
                Device(
                    mac_address=addresses[0],
                    device_type="wifi_ap",
                    device_name="Zebra",
                    vendor="Z company",
                    category="router",
                    ping_attempts=10,
                    ping_replies=2,
                    open_ports="22/ssh,80/http",
                    ip_address="192.168.1.1",
                ),
                Device(
                    mac_address=addresses[1],
                    device_type="bluetooth",
                    device_name="alpha",
                    vendor="a company",
                    category="computer",
                    open_ports="",
                ),
                Device(
                    mac_address=addresses[2],
                    device_type="network",
                    category="unknown",
                    ping_rtt_ms=1.5,
                    ping_checked_at=now,
                    ip_address="192.168.1.3",
                    port_scan_requested_at=now,
                ),
            ]
        )
        session.add_all(
            [
                VisibilityWindow(
                    mac_address=addresses[0],
                    first_seen=now - timedelta(days=1),
                    last_seen=now - timedelta(minutes=30),
                    signal_strength_dbm=-40,
                    scan_count=20,
                ),
                VisibilityWindow(
                    mac_address=addresses[1],
                    first_seen=now - timedelta(days=2),
                    last_seen=now - timedelta(minutes=2),
                    signal_strength_dbm=-90,
                    scan_count=15,
                ),
            ]
        )
    for order, expected in (("asc", asc), ("desc", desc)):
        for prefix in ("/?", "/api/v1/devices-table?"):
            html = client.get(f"{prefix}sort={column}&order={order}").text
            assert re.findall(r"<code>([^<]+)</code>", html) == [addresses[i] for i in expected]
    page = client.get(f"/?sort={column}&order=asc").text
    assert f"sort={column}&amp;order=desc" in page
    assert 'aria-sort="ascending"' in page


@pytest.mark.parametrize(("order", "expected"), [("asc", [2, 1, 3, 5, 4, 0, 6, 7]), ("desc", [3, 1, 2, 4, 5, 0, 6, 7])])
def test_ip_column_sorts_numerically_with_missing_addresses_last(client, db_engine, order, expected):
    import re

    ips = [None, "192.168.1.10", "192.168.1.2", "192.168.1.100", "fe80::10%eth0", "fe80::2", "", "<not an address>"]
    with get_session(db_engine) as session:
        for i, ip in enumerate(ips):
            session.add(Device(mac_address=f"02:00:00:00:00:{i:02X}", device_type="network", ip_address=ip))
    for prefix in ("/?", "/api/v1/devices-table?"):
        html = client.get(f"{prefix}sort=ip&order={order}").text
        assert re.findall(r"<code>02:00:00:00:00:(\w\w)</code>", html) == [f"{i:02X}" for i in expected]
        cells = [
            re.sub(r"<[^>]+>", "", c).strip()
            for c in re.findall(r'<td class="device-ip"[^>]*>(.*?)</td>', html, re.DOTALL)
        ]
        assert cells == [(ips[i] or "-").replace("<", "&lt;").replace(">", "&gt;") for i in expected]


def test_ip_sort_is_global_across_pages(client, db_engine):
    import re

    with get_session(db_engine) as session:
        for i in range(60, 0, -1):
            session.add(Device(mac_address=f"02:00:00:00:01:{i:02X}", device_type="network", ip_address=f"192.0.2.{i}"))
    for page, expected in ((1, range(1, 51)), (2, range(51, 61)), (3, range(0))):
        html = client.get(f"/api/v1/devices-table?sort=ip&order=asc&page={page}").text
        assert re.findall(r"192\.0\.2\.(\d+)</span>", html) == [str(i) for i in expected]
        if html.strip():
            assert 'colspan="15"' in html


def test_all_main_table_headers_offer_sort_links(client):
    import re

    html = client.get("/").text
    headers = re.search(r"<thead>(.*?)</thead>", html, re.DOTALL)[1]
    assert len(re.findall(r'class="sort-link"', headers)) == 14


def test_manual_ble_inspection(client, db_engine, monkeypatch):
    from unittest.mock import AsyncMock

    from src import ble_inspection

    mac = "02:00:00:00:00:02"
    with get_session(db_engine) as session:
        session.add(Device(mac_address=mac, device_type="bluetooth", ble_metadata={"at": "2026-01-01T10:00:00+00:00"}))
    inspect = AsyncMock(return_value=[{"name": "Battery", "characteristics": []}])
    monkeypatch.setattr(ble_inspection, "inspect_device", inspect)
    page = client.get("/devices/" + mac)
    assert "Inspect BLE device" in page.text
    url = f"/api/v1/devices/{mac}/ble-inspection"
    assert client.post(url, data={"confirmed": "true"}).status_code == 403
    headers = {"X-CSRFToken": client.cookies["csrftoken"]}
    assert client.post(url, data={"confirmed": "false"}, headers=headers).status_code == 422
    inspect.assert_not_called()
    response = client.post(url, data={"confirmed": "true"}, headers=headers)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["services"][0]["name"] == "Battery"
    inspect.assert_awaited_once_with(mac)


def test_ble_inspection_rejects_non_ble(seeded_client):
    mac = "AA:BB:CC:DD:EE:FF"
    assert "Inspect BLE device" not in seeded_client.get("/devices/" + mac).text
    response = seeded_client.post(
        f"/api/v1/devices/{mac}/ble-inspection",
        data={"confirmed": "true"},
        headers={"X-CSRFToken": seeded_client.cookies["csrftoken"]},
    )
    assert response.status_code == 422


def test_device_policy_api(client, db_engine):
    mac = "02:00:00:00:00:09"
    with get_session(db_engine) as session:
        session.add(Device(mac_address=mac, device_type="bluetooth", ble_metadata={"address_type": "random"}))
    assert "Privacy report" in client.get("/devices/" + mac).text
    url = f"/api/v1/devices/{mac}/preferences"
    headers = {"X-CSRFToken": client.cookies["csrftoken"]}
    assert client.put(url, json={}).status_code == 403
    assert client.put(url, json={"scale": 0}, headers=headers).status_code == 422
    assert (
        client.put(url, json={"profile": "phone", "battery": True, "threshold": 10}, headers=headers).status_code == 200
    )
    assert 'value="phone" selected' in client.get("/devices/" + mac).text
    assert client.put(url, json={}, headers=headers).status_code == 200


def test_preview_api(client):
    from src.events.catalogue import SCANNER_FAILING

    client.get("/alerts")
    url = f"/api/v1/alerts/events/{SCANNER_FAILING}/preview"
    headers = {"X-CSRFToken": client.cookies["csrftoken"]}
    assert client.post(url, json={}).status_code == 403
    assert client.post(url, json={"options": {"failures": -1}}, headers=headers).status_code == 422
    assert client.post(url, json={}, headers=headers).json()["samples"] == 0


def test_vendor_sort_includes_visible_fallbacks_across_pages(client, db_engine):
    import re

    with get_session(db_engine) as session:
        for i in range(52):
            session.add(
                Device(
                    mac_address=f"02:00:00:00:00:{i:02X}",
                    device_type="bluetooth",
                    vendor="Bravo" if i < 49 else None,
                    ble_metadata={"companies": ["alpha (0x1234)"]} if i in (0, 50) else None,
                    os_guess="Zulu" if i in (50, 51) else None,
                )
            )
    for order, expected in (("asc", [50, *range(49), 51, 49]), ("desc", [51, *range(49), 50, 49])):
        for prefix in ("/?", "/api/v1/devices-table?"):
            html = "".join(client.get(f"{prefix}sort=vendor&order={order}&page={page}").text for page in (1, 2))
            assert re.findall(r"<code>([^<]+)</code>", html) == [f"02:00:00:00:00:{i:02X}" for i in expected]


def _bluetooth_device(db_engine, mac="02:00:00:00:00:03"):
    with get_session(db_engine) as session:
        session.add(Device(mac_address=mac, device_type="bluetooth", ble_metadata={"at": "2026-01-01T10:00:00+00:00"}))
    return mac


def _inspection_allowed(db_engine, mac):
    with get_session(db_engine) as session:
        return session.query(Device).filter_by(mac_address=mac).one().inspection_allowed


def test_ble_inspection_permission_is_remembered(client, db_engine, monkeypatch):
    from unittest.mock import AsyncMock

    from src import ble_inspection

    mac = _bluetooth_device(db_engine)
    inspect = AsyncMock(return_value=[])
    monkeypatch.setattr(ble_inspection, "inspect_device", inspect)
    client.get("/")  # the CSRF cookie
    headers = {"X-CSRFToken": client.cookies["csrftoken"]}
    url = f"/api/v1/devices/{mac}/ble-inspection"
    permission = f"/api/v1/devices/{mac}/inspection-permission"
    assert "checked" not in client.get("/devices/" + mac).text.split('id="ble-inspection"')[1].split("</form>")[0]

    assert client.post(url, headers=headers).status_code == 422  # nothing remembered yet
    assert client.post(url, data={"confirmed": "true"}, headers=headers).status_code == 200
    assert _inspection_allowed(db_engine, mac) is True  # confirming is remembered
    assert client.post(url, headers=headers).status_code == 200  # so it is not asked again
    assert " checked" in client.get("/devices/" + mac).text.split('id="ble-inspection"')[1].split("</form>")[0]

    assert client.put(permission, json={"allowed": False}, headers=headers).json() == {"allowed": False}
    assert client.post(url, headers=headers).status_code == 422
    assert client.put(permission, json={"allowed": None}, headers=headers).json() == {"allowed": None}
    assert _inspection_allowed(db_engine, mac) is None
    assert client.put(permission, json={"allowed": "yes"}, headers=headers).status_code == 422
    assert (
        client.put(
            "/api/v1/devices/02:00:00:00:99:99/inspection-permission", json={"allowed": True}, headers=headers
        ).status_code
        == 404
    )


def test_ble_inspection_allowed_by_default(client, db_engine, monkeypatch):
    from unittest.mock import AsyncMock

    from src import api, ble_inspection
    from src.config import AppConfig

    config = AppConfig()
    config.scan.ble_inspection_allowed_by_default = True
    monkeypatch.setattr(api, "_runtime_config", config)
    monkeypatch.setattr(ble_inspection, "inspect_device", AsyncMock(return_value=[]))
    client.get("/")  # the CSRF cookie
    headers = {"X-CSRFToken": client.cookies["csrftoken"]}
    fresh = _bluetooth_device(db_engine)
    declined = _bluetooth_device(db_engine, "02:00:00:00:00:04")

    assert (
        client.put(
            f"/api/v1/devices/{declined}/inspection-permission", json={"allowed": False}, headers=headers
        ).status_code
        == 200
    )
    assert client.post(f"/api/v1/devices/{fresh}/ble-inspection", headers=headers).status_code == 200  # the default
    assert (
        client.post(f"/api/v1/devices/{declined}/ble-inspection", headers=headers).status_code == 422
    )  # its own decision
    assert " checked" in client.get("/devices/" + fresh).text.split('id="ble-inspection"')[1].split("</form>")[0]


def test_dashboard_sorts_break_ties_before_paging(client, db_engine):
    import re

    with get_session(db_engine) as session:
        for index, (vendor, ip, name) in enumerate(
            [
                ("B", "192.0.2.1", "Delta"),
                ("A", "192.0.2.10", "Echo"),
                ("A", "192.0.2.2", "Bravo"),
                ("A", "192.0.2.2", "Zulu"),
                ("A", None, "Alpha"),
            ]
        ):
            session.add(
                Device(
                    mac_address=f"02:00:00:00:00:{index:02}",
                    device_type="network",
                    device_name=name,
                    ip_address=ip,
                    vendor=vendor,
                )
            )
    for prefix in ("/?", "/api/v1/devices-table?"):
        for keys, expected in [
            ("sort=vendor&order=asc&sort=ip&order=asc&sort=name&order=desc", "32140"),
            ("sort=ping_loss&order=desc&sort=vendor&order=asc&sort=name&order=asc", "42130"),
            ("sort=ip&order=desc&sort=name&order=desc", "13204"),
        ]:
            html = client.get(prefix + keys).text
            assert re.findall(r"<code>02:00:00:00:00:0(\d)</code>", html) == list(expected)
        assert client.get(prefix + "sort=name&sort=name").status_code == 422
        assert client.get(prefix + "sort=ip&sort=name&order=asc").status_code == 422


def test_capability_filter() -> None:
    from src import api

    rows = [api._capability_columns(traits) for traits in (["1 Mbps", "54 Mbps", "HT (802.11n)"], ["WPS"], [])]
    assert rows[0] == {"capabilities": ["HT (802.11n)"], "rates": "1 to 54 Mbps"}
    key = api._capability_key("HT (802.11n)")
    for mode, kept in (("include", [True, False, False]), ("exclude", [False, True, True]), ("ignore", [True] * 3)):
        filters = api._capability_filter(rows, {key: mode})
        assert [api._capability_matches(row["capabilities"], filters) for row in rows] == kept
    for mode, expected in (("include_only", [True, False, False]), ("exclude_only", [False, True, True])):
        filters = api._capability_filter(rows, {key: mode})
        assert [
            api._capability_matches(c, filters) for c in (rows[0]["capabilities"], ["HT (802.11n)", "WPS"], [])
        ] == expected
    assert api._capability_filter(rows, {})["choices"][key] == ("HT (802.11n)", 1)
