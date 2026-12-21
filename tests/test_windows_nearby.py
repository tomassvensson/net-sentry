"""Nearby discovery must not treat cached endpoints or guessed MACs as sightings."""

import json
import subprocess
from datetime import timedelta
from unittest.mock import patch

import pytest
from sqlalchemy.orm import Session

from src.config import AppConfig
from src.main import _build_scanner_tasks, _dispatch_scanner_result, _ScanData
from src.models import Device, NearbyDevice, NearbyScan, VisibilityWindow
from src.windows_nearby import (
    NearbyCapture,
    parse_capture,
    scan_windows_nearby,
    store_nearby_capture,
    watcher_command,
    windows_host,
)


def payload(*devices, **extra):
    return json.dumps({"devices": list(devices), "protocols_started": 3, "errors": [], **extra})


def endpoint(**extra):
    return {"id": "opaque-Windows-id", "source": "WCN", "present": True, "name": "Alice's phone", **extra}


def test_presence_protocol_and_identity_are_required():
    capture = NearbyCapture()
    parse_capture(
        payload(
            endpoint(),
            endpoint(),
            endpoint(present=False),
            endpoint(present="true"),
            endpoint(source="UPnP"),
            endpoint(id=""),
            endpoint(id="a" * 4097),
            None,
        ),
        capture,
    )
    assert len(capture) == 1
    assert capture[0]["name"] == "Alice's phone"
    assert capture[0]["address"] is None
    assert len(capture[0]["identity"]) == 64


def test_metadata_is_bounded_and_device_ids_are_not_mac_addresses():
    capture = NearbyCapture()
    parse_capture(
        payload(endpoint(name=" x\n" + "y" * 300, model=42, address="192.168.1.1"), endpoint(source="Bluetooth")),
        capture,
    )
    assert len(capture[0]["name"]) == 255
    assert "\n" not in capture[0]["name"]
    assert capture[0]["model"] is None
    assert capture[0]["identity"] != capture[1]["identity"]


def test_sightings_preserve_history_and_do_not_create_lan_devices(in_memory_engine):
    capture = NearbyCapture()
    parse_capture(payload(endpoint(manufacturer="Example", model="Phone")), capture)
    first = capture.completed_at
    with Session(in_memory_engine) as session:
        store_nearby_capture(session, capture)
        session.commit()
        capture.completed_at += timedelta(minutes=2)
        capture[0]["name"] = None
        store_nearby_capture(session, capture)
        session.commit()
        device = session.query(NearbyDevice).one()
        assert device.first_seen == first.replace(tzinfo=None)
        assert device.last_seen == capture.completed_at.replace(tzinfo=None)
        assert device.scan_count == 2
        assert device.name == "Alice's phone"
        assert device.model == "Phone"
        assert session.query(Device).count() == 0
        assert session.query(VisibilityWindow).count() == 0
        assert session.query(NearbyScan).count() == 2


@pytest.mark.parametrize("output", ["broken", "[]", '{"devices":{}}', payload(protocols_started=True)])
def test_bad_windows_output_is_a_failed_capture(output):
    with (
        patch("src.windows_nearby.platform.system", return_value="Windows"),
        patch("src.windows_nearby.subprocess.run", return_value=subprocess.CompletedProcess([], 0, output)),
    ):
        capture = scan_windows_nearby()
    assert capture.error
    assert not capture


@pytest.mark.parametrize("failure", [subprocess.TimeoutExpired("powershell", 35), FileNotFoundError()])
def test_unavailable_discovery_is_not_a_successful_empty_scan(failure):
    with (
        patch("src.windows_nearby.platform.system", return_value="Windows"),
        patch("src.windows_nearby.subprocess.run", side_effect=failure),
    ):
        capture = scan_windows_nearby()
    assert capture.error
    assert capture.protocols_started == 0


def test_empty_success_and_partial_protocol_errors():
    capture = NearbyCapture()
    parse_capture(payload(), capture)
    assert not capture.error
    assert capture.protocols_started == 3
    parse_capture(payload(protocols_started=2, errors=["WCN: discovery unavailable"]), capture)
    assert capture.error == "WCN: discovery unavailable"


def test_scanner_is_opt_in_windows_only_and_empty_diagnostics_reach_storage():
    config = AppConfig()
    with (
        patch("src.windows_nearby.platform.system", return_value="Windows"),
        patch("src.main.scan_windows_nearby") as scan_nearby,
    ):
        assert "Nearby Windows" not in _build_scanner_tasks(config, [])
        config.scan.windows_nearby_enabled = True
        tasks = _build_scanner_tasks(config, [])
        assert "Bluetooth" not in tasks
        assert "BLE" in tasks
        tasks["Nearby Windows"]()
        scan_nearby.assert_called_once_with(bluetooth_enabled=False)
        config.scan.bluetooth_enabled = True
        tasks = _build_scanner_tasks(config, [])
        assert "Bluetooth" in tasks
        tasks["Nearby Windows"]()
        scan_nearby.assert_called_with(bluetooth_enabled=True)
        config.scan.continuous = True
        assert "Nearby Windows" not in _build_scanner_tasks(config, [])
    with (
        patch("src.windows_nearby.platform.system", return_value="Linux"),
        patch("src.windows_nearby.is_wsl", return_value=False),
    ):
        assert "Nearby Windows" not in _build_scanner_tasks(config, [])
    data = _ScanData()
    capture = NearbyCapture()
    _dispatch_scanner_result("Nearby Windows", capture, data)
    assert data.nearby_devices is capture


def test_watcher_report_distinguishes_unconfirmed_events_from_sightings():
    capture = NearbyCapture()
    report = json.loads(payload())
    report["events"] = {"WCN": 0, "Wi-Fi Direct": 0, "Bluetooth": 2}
    parse_capture(json.dumps(report), capture)
    assert not capture
    assert "Bluetooth: 2" in capture.error
    assert "No endpoint confirmed present" in capture.error


@pytest.mark.parametrize("bluetooth_enabled", [False, True])
def test_classic_bluetooth_switch_reaches_windows_helper(bluetooth_enabled):
    with (
        patch("src.windows_nearby.platform.system", return_value="Windows"),
        patch(
            "src.windows_nearby.subprocess.run",
            return_value=subprocess.CompletedProcess([], 0, payload()),
        ) as run,
    ):
        scan_windows_nearby(bluetooth_enabled=bluetooth_enabled)
    assert ("-ClassicBluetooth" in run.call_args.args[0]) is bluetooth_enabled


def test_report_includes_only_active_protocol_event_counts():
    capture = NearbyCapture()
    parse_capture(payload(protocols_started=2, events={"WCN": 0, "Wi-Fi Direct": 0}), capture)
    assert capture.error == "Windows events (WCN: 0, Wi-Fi Direct: 0). No endpoint confirmed present."


def test_wsl_runs_the_windows_helper_with_a_windows_path():
    with (
        patch("src.windows_nearby.platform.system", return_value="Linux"),
        patch("src.windows_nearby.is_wsl", return_value=True),
        patch("src.windows_nearby.shutil.which", return_value="/windows/powershell.exe"),
        patch(
            "src.windows_nearby.subprocess.run",
            return_value=subprocess.CompletedProcess([], 0, "W:\\helper.ps1\n"),
        ) as run,
    ):
        command = watcher_command(bluetooth_enabled=False)
    assert run.call_args.args[0][:2] == ["wslpath", "-w"]
    assert command[0] == "/windows/powershell.exe"
    assert command[-1] == "W:\\helper.ps1"


def test_linux_without_windows_cannot_run_the_helper():
    with (
        patch("src.windows_nearby.platform.system", return_value="Linux"),
        patch("src.windows_nearby.is_wsl", return_value=False),
    ):
        assert not windows_host()
        assert scan_windows_nearby().error == "Windows discovery requires Windows"


def test_paired_bluetooth_counts_only_while_connected():
    capture = NearbyCapture()
    parse_capture(
        payload(
            endpoint(id="away", source="Bluetooth", paired=True, connected=False),
            endpoint(id="worn", source="Bluetooth", paired=True, connected=True),
            endpoint(id="new", source="Bluetooth", paired=False, connected=False),
            endpoint(id="printer", source="Wi-Fi Direct", paired=True, connected=False),
        ),
        capture,
    )
    assert [row["source"] for row in capture] == ["Bluetooth", "Bluetooth", "Wi-Fi Direct"]
