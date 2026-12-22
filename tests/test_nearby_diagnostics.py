"""The discovery test reports what a normal scan leaves out, and says what it means."""

import json
import subprocess
from unittest.mock import patch

from fastapi.testclient import TestClient

from src.api import app
from src.nearby_diagnostics import NearbyTest, conclusions, nearby_test


def test_driver_capabilities_are_separate():
    report = {
        "host": "Windows",
        "adapters": [],
        "radios": [],
        "endpoints": [],
        "drivers": [
            "Interface name: USB",
            "P2P Device Discovery : Not Supported",
            "Interface name: Internal",
            "P2P Device Discovery : Supported",
            "P2P Background Discovery : Not Supported",
            "P2P Service Info Discovery : Unknown",
        ],
    }
    notes = conclusions(report, bluetooth=False)
    assert "USB reports Wi-Fi Direct peer discovery not supported." in notes
    assert "Internal reports Wi-Fi Direct peer discovery supported, background discovery not supported." in notes


def windows_output(**extra):
    return json.dumps(
        {
            "devices": [{"id": "x", "source": "Wi-Fi Direct", "present": None, "name": "Printer"}],
            "events": {"Wi-Fi Direct": 1},
            "errors": [],
            # PowerShell collapses one-entry lists.
            "adapters": {"name": "WLAN", "description": "Example", "status": "Disconnected"},
            "radios": [{"name": "Wi-Fi", "kind": "WiFi", "state": "Off"}],
            **extra,
        }
    )


def run(completed=None, failure=None):
    job = NearbyTest()
    assert job.reserve()
    assert not job.reserve()
    with (
        patch("src.nearby_diagnostics.windows_host", return_value=True),
        patch("src.nearby_diagnostics.watcher_command", return_value=["powershell.exe"]),
        patch("src.nearby_diagnostics.subprocess.run", return_value=completed, side_effect=failure),
    ):
        job.run(bluetooth=False, linux_interface="")
    return job.status()


def test_report_keeps_unconfirmed_endpoints_and_explains_them():
    status = run(subprocess.CompletedProcess([], 0, windows_output(), ""))
    assert status["state"] == "done"
    report = status["report"]
    assert report["endpoints"][0]["name"] == "Printer"
    assert report["endpoints"][0]["present"] is False
    assert report["adapters"][0]["name"] == "WLAN"
    text = " ".join(report["conclusions"])
    assert "confirmed none as present" in text
    assert "WiFi radio is off" in text
    assert "Classic Bluetooth was not part" in text


def test_own_networks_and_driver_lines_are_reported():
    output = windows_output(
        networks={"heard": 4, "direct": {"name": "DIRECT-ab-Printer", "address": "aa:bb", "signal": "-50 dBm"}},
        drivers="Wi-Fi Direct Device: Supported",
    )
    report = run(subprocess.CompletedProcess([], 0, output, ""))["report"]
    assert report["direct_networks"][0]["name"] == "DIRECT-ab-Printer"
    assert report["networks_heard"] == 4
    assert report["drivers"] == ["Wi-Fi Direct Device: Supported"]
    assert "own Wi-Fi network" in " ".join(report["conclusions"])


def test_failures_are_reported():
    for completed, failure, expected in (
        (subprocess.CompletedProcess([], 1, "", "Add-Type : blocked"), None, "blocked"),
        (subprocess.CompletedProcess([], 0, "noise", ""), None, "unexpected response"),
        (None, subprocess.TimeoutExpired("powershell", 1), "did not finish"),
    ):
        status = run(completed, failure)
        assert status["state"] == "failed"
        assert expected in status["error"]


def test_silence_suggests_the_wifi_direct_screen():
    report = {"host": "Windows", "adapters": [], "radios": [], "endpoints": []}
    text = " ".join(conclusions(report, bluetooth=True))
    assert "no Wi-Fi adapter" in text
    assert "Wi-Fi Direct screen" in text


def test_linux_without_an_interface_says_what_to_set():
    job = NearbyTest()
    job.reserve()
    with patch("src.nearby_diagnostics.windows_host", return_value=False):
        job.run(bluetooth=False, linux_interface="")
    assert "scan.linux_nearby_interface" in job.status()["report"]["errors"][0]


def test_api_starts_one_test_and_returns_its_status():
    client = TestClient(app)
    client.get("/health")
    headers = {"X-CSRFToken": client.cookies["csrftoken"]}
    with patch.object(nearby_test, "run") as job, patch.object(nearby_test, "_status", {"state": "idle"}):
        response = client.post("/api/v1/nearby/test?bluetooth=true", headers=headers)
        assert response.status_code == 202
        assert response.json()["state"] == "running"
        assert client.post("/api/v1/nearby/test", headers=headers).status_code == 409
        assert client.get("/api/v1/nearby/test").json()["state"] == "running"
    job.assert_called_once_with(bluetooth=True, linux_interface="")
