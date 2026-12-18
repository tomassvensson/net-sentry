"""Selecting devices in the table: hide until seen again, delete with history, scan together. Invented devices."""

import asyncio
from collections.abc import Generator
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from src.api import app, get_db, set_engine
from src.database import get_session
from src.history.pings import add_ping
from src.models import (
    Base,
    Device,
    DeviceAddress,
    EventState,
    Notification,
    PingSample,
    PresenceWatch,
    PriorityPeriod,
    TrafficCounter,
    TrafficHour,
    VisibilityWindow,
    WifiSample,
)

NOW = datetime.now(UTC).replace(tzinfo=None, microsecond=0)
TV, PHONE, BUDS, OLD_PHONE = "02:00:00:00:01:01", "02:00:00:00:01:02", "02:00:00:00:01:03", "02:00:00:00:01:04"


@pytest.fixture(autouse=True)
def reset_api_rate_limits():
    from src.api import limiter

    limiter.reset()


@pytest.fixture
def engine(tmp_path):
    # A file, not one shared in-memory connection: port scans write from several threads at once.
    made = create_engine(f"sqlite:///{tmp_path / 'bulk.db'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(made)
    with get_session(made) as session:
        session.add(Device(mac_address=TV, device_type="network", device_name="Bulk TV", ip_address="192.0.2.10"))
        session.add(Device(mac_address=PHONE, device_type="network", device_name="Bulk phone", ip_address="192.0.2.11"))
        session.add(Device(mac_address=BUDS, device_type="bluetooth", device_name="Bulk buds", ble_metadata={"x": 1}))
        # An earlier randomized address of the phone, merged into it.
        session.add(Device(mac_address=OLD_PHONE, device_type="network", merged_into=PHONE))
        for mac in (TV, PHONE, BUDS, OLD_PHONE):
            session.add(VisibilityWindow(mac_address=mac, first_seen=NOW - timedelta(hours=2), last_seen=NOW))
    yield made
    made.dispose()


@pytest.fixture
def client(engine) -> Generator[TestClient]:
    def _override_get_db() -> Generator[Session]:
        with get_session(engine) as session:
            yield session

    set_engine(engine)
    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app, base_url="http://localhost") as made:
        made.get("/")  # the CSRF cookie
        yield made
    app.dependency_overrides.clear()
    set_engine(None)


def bulk(client: TestClient, **body):
    return client.post("/api/v1/devices/bulk", json=body, headers={"X-CSRFToken": client.cookies["csrftoken"]})


def listed(client: TestClient, query: str = "show=all") -> set[str]:
    html = client.get("/api/v1/devices-table?" + query).text
    return {mac for mac in (TV, PHONE, BUDS) if f'data-select value="{mac}"' in html}


def test_hidden_until_the_device_appears_again(client, engine) -> None:
    assert bulk(client, action="hide", macs=[TV, "02:FF:FF:FF:FF:FF"]).json() == {"action": "hide", "count": 1}
    assert listed(client) == {PHONE, BUDS}
    page = client.get("/?show=all").text
    assert "Showing <b>2</b> of 3 devices" in page and ">1 hidden</a>" in page
    assert listed(client, "hidden=only") == {TV}
    assert 'class="hidden-badge"' in client.get("/api/v1/devices-table?hidden=include").text
    with get_session(engine) as session:  # still in range: the same visibility window goes on
        session.query(VisibilityWindow).filter_by(mac_address=TV).update({"last_seen": NOW + timedelta(minutes=5)})
    assert TV not in listed(client)
    with get_session(engine) as session:  # away, then back: a new window
        session.add(
            VisibilityWindow(
                mac_address=TV, first_seen=NOW + timedelta(hours=3), last_seen=NOW + timedelta(hours=3, minutes=1)
            )
        )
    assert TV in listed(client)


def test_show_again(client) -> None:
    bulk(client, action="hide", macs=[TV, PHONE])
    assert bulk(client, action="unhide", filter="hidden=only").json()["count"] == 2
    assert listed(client) == {TV, PHONE, BUDS}


def test_delete_removes_the_device_its_merged_records_and_history(client, engine) -> None:
    with get_session(engine) as session:
        for mac in (PHONE, OLD_PHONE, TV):
            session.add(
                DeviceAddress(mac_address=mac, address="192.0.2.99", source="arp", first_seen=NOW, last_seen=NOW)
            )
            session.add(WifiSample(mac_address=mac, router="box", at=NOW))
            add_ping(session, mac, NOW, 1, 1, 2.0)
            session.add(TrafficHour(router="box", subject=mac, hour=NOW, down_bytes=1, up_bytes=1))
            session.add(TrafficCounter(router="box", subject=mac, down_bytes=1, up_bytes=1, at=NOW))
            session.add(PriorityPeriod(router="box", mac_address=mac, kind="rule", start=NOW))
            session.add(
                Notification(mac_address=mac, batch_id="b", kind="arrive", title="t", message="m", created_at=NOW)
            )
            session.add(EventState(key="unknown_device", subject=mac, data="{}", updated_at=NOW))
        session.add(PresenceWatch(mac_address=PHONE))
    assert bulk(client, action="delete", macs=[PHONE]).json() == {"action": "delete", "count": 1}
    with get_session(engine) as session:
        for model, column in (
            (Device, Device.mac_address),
            (VisibilityWindow, VisibilityWindow.mac_address),
            (DeviceAddress, DeviceAddress.mac_address),
            (WifiSample, WifiSample.mac_address),
            (PingSample, PingSample.mac_address),
            (TrafficHour, TrafficHour.subject),
            (TrafficCounter, TrafficCounter.subject),
            (PriorityPeriod, PriorityPeriod.mac_address),
            (Notification, Notification.mac_address),
            (EventState, EventState.subject),
            (PresenceWatch, PresenceWatch.mac_address),
        ):
            left = {value for (value,) in session.query(column)}
            assert PHONE not in left and OLD_PHONE not in left, model.__tablename__
            if model is not PresenceWatch:
                assert TV in left, model.__tablename__  # other devices keep theirs
    assert listed(client) == {TV, BUDS}


def test_delete_everything_a_filter_matches(client) -> None:
    assert bulk(client, action="delete", filter="type=network").json()["count"] == 2
    assert listed(client) == {BUDS}


@pytest.mark.parametrize(
    ("body", "detail"),
    [
        ({"action": "hide"}, "No devices selected."),
        ({"action": "hide", "macs": [OLD_PHONE]}, "No devices selected."),  # merged records are not in the table
        ({"action": "delete", "filter": "q=nothing-like-this"}, "No devices selected."),
        ({"action": "ble_inspection", "macs": [BUDS]}, "Confirm that you own these devices"),
        ({"action": "ble_inspection", "macs": [TV], "confirmed": True}, "None of the selected devices has a BLE"),
        ({"action": "port_scan", "macs": [BUDS]}, "No devices with a usable IP address"),
    ],
)
def test_refusals(client, body, detail) -> None:
    response = bulk(client, **body)
    assert response.status_code == 422
    assert response.json()["detail"].startswith(detail)


def test_port_scans_of_the_selection(client, monkeypatch) -> None:
    from src.port_scanner import OpenPort
    from src.web_port_scan import WebPortScan

    monkeypatch.setattr("src.api._web_port_scan", WebPortScan())
    with patch("src.web_port_scan.scan_host_ports", return_value=[OpenPort(22, "ssh")]) as scanner:
        quick = bulk(client, action="port_scan", macs=[TV, PHONE, BUDS]).json()
        assert (quick["count"], quick["skipped"]) == (2, 1)  # the Bluetooth device has no IP address
        assert sorted(call.args[0] for call in scanner.call_args_list) == ["192.0.2.10", "192.0.2.11"]
        scanner.reset_mock()
        full = bulk(client, action="full_port_scan", macs=[TV, PHONE]).json()
    assert full["job"]["full"] and full["job"]["ports_total"] == 2 * 65535
    assert len(scanner.call_args_list) == 2  # one device after the other
    job = client.get("/api/v1/port-scan").json()
    assert (job["state"], job["completed"], job["ports_done"], job["open_found"]) == ("completed", 2, 2 * 65535, 2)
    full_one = client.post(
        "/api/v1/port-scan?mac_address=" + TV + "&mac_address=" + PHONE,
        headers={"X-CSRFToken": client.cookies["csrftoken"]},
    )
    assert full_one.json()["total"] == 2  # the plain endpoint takes several devices too


def test_bulk_identify_services_skips_devices_without_open_ports(client, monkeypatch, engine) -> None:
    from src.service_probe import ServiceInfo
    from src.web_port_scan import WebPortScan

    monkeypatch.setattr("src.api._web_port_scan", WebPortScan())
    with get_session(engine) as session:
        session.query(Device).filter_by(mac_address=TV).one().open_ports = "22/ssh"
    with patch("src.web_port_scan.probe_port", return_value=ServiceInfo(22, "ssh")):
        result = bulk(client, action="identify_services", macs=[TV, PHONE]).json()
    assert (result["count"], result["skipped"]) == (1, 1)
    assert client.get(f"/api/v1/devices/{TV}").json()["services"]["22"]["service"] == "ssh"


def test_bulk_udp_scans(client, monkeypatch) -> None:
    from src.udp_scanner import UdpPort
    from src.web_port_scan import WebPortScan

    monkeypatch.setattr("src.api._web_port_scan", WebPortScan())
    with patch("src.web_port_scan.scan_host_udp_ports", return_value=[UdpPort(161, "snmp")]) as scanner:
        quick = bulk(client, action="udp_scan", macs=[TV, PHONE, BUDS]).json()
        assert (quick["count"], quick["skipped"]) == (2, 1)
        assert scanner.call_args.args[1] != list(range(1, 65536))
        scanner.reset_mock()
        full = bulk(client, action="full_udp_scan", macs=[TV]).json()
    assert full["job"]["full"] and full["job"]["udp"]
    assert scanner.call_args.args[1] == list(range(1, 65536))
    assert [p["port"] for p in client.get(f"/api/v1/devices/{TV}").json()["open_udp_ports"]] == [161]


def test_bulk_port_scan_can_merge_into_the_known_ports(client, monkeypatch, engine) -> None:
    from src.port_scanner import OpenPort
    from src.web_port_scan import WebPortScan

    monkeypatch.setattr("src.api._web_port_scan", WebPortScan())
    with get_session(engine) as session:
        session.query(Device).filter_by(mac_address=TV).one().open_ports = "80/http"
    with patch("src.web_port_scan.scan_host_ports", return_value=[OpenPort(22, "ssh")]):
        bulk(client, action="port_scan", macs=[TV], ports="merge")
    assert [port["port"] for port in client.get(f"/api/v1/devices/{TV}").json()["open_ports"]] == [22, 80]


def test_bluetooth_inspection_of_the_selection(client, monkeypatch) -> None:
    from src import ble_inspection

    async def inspect(mac: str) -> list[dict]:
        if mac == BUDS:
            name = {"name": "Device name", "value": "Buds Pro", "uuid": "u", "properties": [], "status": "Read"}
            battery = {"name": "Battery", "value": "80%", "uuid": "u", "properties": [], "status": "Read"}
            hidden = {"name": "Custom", "value": None, "uuid": "u", "properties": [], "status": "Not requested"}
            return [{"name": "Generic", "uuid": "1800", "characteristics": [name, battery, hidden]}]
        raise ble_inspection.InspectionError("private adapter diagnostic")

    monkeypatch.setattr(ble_inspection, "inspect_device", inspect)
    monkeypatch.setattr(ble_inspection, "inspection_job", ble_inspection.InspectionJob())
    response = bulk(client, action="ble_inspection", macs=[BUDS, TV], confirmed=True).json()
    assert (response["count"], response["skipped"]) == (1, 1)
    for _ in range(50):
        job = client.get("/api/v1/ble-inspection").json()
        if job["state"] == "completed":
            break
        asyncio.run(asyncio.sleep(0.01))
    client.cookies.clear()
    assert client.get("/api/v1/ble-inspection").status_code == 404
    assert job["results"] == [
        {
            "mac_address": BUDS,
            "name": "Bulk buds",
            "readings": {"Device name": "Buds Pro", "Battery": "80%"},
            "services": 1,
            "error": None,
        }
    ]


def test_inspection_job_keeps_going_after_a_failure(monkeypatch) -> None:
    from src import ble_inspection

    async def inspect(mac: str) -> list[dict]:
        if mac == "A":
            raise ble_inspection.InspectionError("private adapter diagnostic")
        if mac == "B":
            raise RuntimeError("adapter exploded with private details")
        return []

    monkeypatch.setattr(ble_inspection, "inspect_device", inspect)
    job = ble_inspection.InspectionJob()

    async def run() -> None:
        job.start([("A", "a"), ("B", "b"), ("C", "c")])
        with pytest.raises(ble_inspection.InspectionBusyError):
            job.start([("D", "d")])
        while job.status()["state"] == "running":  # noqa: ASYNC110  # yield so the job tasks run; there is no event to wait on
            await asyncio.sleep(0)

    asyncio.run(run())
    assert [(r["mac_address"], r["error"]) for r in job.status()["results"]] == [
        ("A", "Bluetooth inspection failed."),
        ("B", "Bluetooth inspection failed."),
        ("C", None),
    ]


def test_merge_review_limits_comparison_to_selected_bluetooth(client, engine):
    other = "02:00:00:00:01:05"
    with get_session(engine) as session:
        session.add(Device(mac_address=other, device_type="bluetooth", device_name="Other", vendor="Another vendor"))
    assert bulk(client, action="merge_review", macs=[BUDS, TV]).status_code == 422
    response = bulk(client, action="merge_review", macs=[other, TV, BUDS, other])
    assert response.json()["macs"] == [other, BUDS]
    assert set(bulk(client, action="merge_review", filter="show=all").json()["macs"]) == {BUDS, other}
    page = client.get(f"/devices/{other}?compare={other},{BUDS}").text
    assert "Review Bluetooth merge" in page and "Bulk buds" in page
    assert "Keep this instead" in page
    assert client.get(f"/devices/{other}?compare={BUDS}").status_code == 422
    refused = client.post(
        f"/api/v1/devices/{BUDS}/merge", json={"sources": [TV]}, headers={"X-CSRFToken": client.cookies["csrftoken"]}
    )
    assert refused.status_code == 409 and "Bluetooth" in refused.text
    assert listed(client) == {TV, PHONE, BUDS}


def _allowed(engine, mac: str):
    with get_session(engine) as session:
        return session.query(Device).filter_by(mac_address=mac).one().inspection_allowed


def test_inspection_permission_in_bulk(client, engine) -> None:
    assert bulk(client, action="inspection_allow", macs=[BUDS]).status_code == 422  # needs the confirmation
    assert _allowed(engine, BUDS) is None
    refused = bulk(client, action="inspection_allow", macs=[TV], confirmed=True)
    assert refused.status_code == 422 and "Bluetooth" in refused.json()["detail"]

    allowed = bulk(client, action="inspection_allow", macs=[BUDS, TV], confirmed=True).json()
    assert (allowed["count"], allowed["skipped"]) == (1, 1)  # the network device is left as it is
    assert _allowed(engine, BUDS) is True and _allowed(engine, TV) is None
    assert 'data-allowed="1"' in client.get("/api/v1/devices-table?show=all").text

    asked = bulk(client, action="inspection_ask", macs=[BUDS]).json()  # no confirmation needed to ask again
    assert asked["count"] == 1 and _allowed(engine, BUDS) is False
    assert 'data-allowed="1"' not in client.get("/api/v1/devices-table?show=all").text


def test_bulk_inspection_uses_remembered_permission(client, engine, monkeypatch) -> None:
    from src import ble_inspection

    async def inspect(mac: str) -> list[dict]:
        return []

    monkeypatch.setattr(ble_inspection, "inspect_device", inspect)
    monkeypatch.setattr(ble_inspection, "inspection_job", ble_inspection.InspectionJob())
    assert bulk(client, action="ble_inspection", macs=[BUDS]).status_code == 422  # not allowed yet
    assert _allowed(engine, BUDS) is None

    assert bulk(client, action="inspection_allow", macs=[BUDS], confirmed=True).status_code == 200
    started = bulk(client, action="ble_inspection", macs=[BUDS]).json()  # no confirmation: remembered
    assert (started["count"], started["skipped"]) == (1, 0)


def test_confirmed_bulk_inspection_is_remembered(client, engine, monkeypatch) -> None:
    from src import ble_inspection

    async def inspect(mac: str) -> list[dict]:
        return []

    monkeypatch.setattr(ble_inspection, "inspect_device", inspect)
    monkeypatch.setattr(ble_inspection, "inspection_job", ble_inspection.InspectionJob())
    assert bulk(client, action="ble_inspection", macs=[BUDS], confirmed=True).status_code == 200
    assert _allowed(engine, BUDS) is True


def test_busy_inspection_does_not_expose_exception(client, monkeypatch) -> None:
    from src import ble_inspection

    def busy(*args):
        raise ble_inspection.InspectionBusyError("private diagnostic")

    monkeypatch.setattr(ble_inspection.inspection_job, "start", busy)
    result = bulk(client, action="ble_inspection", macs=[BUDS], confirmed=True)
    assert result.status_code == 409
    assert "private diagnostic" not in result.text
