"""An on-demand test of nearby discovery, which reports what a normal scan leaves out.

Nothing is stored, paired or connected.
"""

import json
import platform
import subprocess
from datetime import UTC, datetime
from threading import Lock
from typing import Any

from src.linux_nearby import scan_linux_nearby
from src.windows_nearby import remembered_only, watcher_command, windows_host

SECONDS = 45
# The helper compiles its C# part before it starts listening.
_STARTUP_SECONDS = 60


def _rows(payload: dict[str, Any], key: str) -> list[dict[str, Any]]:
    rows = payload.get(key)
    # PowerShell writes a list with one entry as that entry.
    if isinstance(rows, dict):
        rows = [rows]
    return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []


def _text(value: object) -> str:
    return " ".join(value.split())[:255] if isinstance(value, str) else ""


def _windows_report(bluetooth: bool) -> dict[str, Any]:
    command = [*watcher_command(bluetooth_enabled=bluetooth), "-Diagnose", "-Seconds", str(SECONDS)]
    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=SECONDS + _STARTUP_SECONDS,
        check=False,
    )
    if result.returncode:
        detail = _text(result.stderr)
        raise OSError(f"The Windows helper failed: {detail}" if detail else "The Windows helper failed")
    payload = json.loads(result.stdout.lstrip("﻿"))
    if not isinstance(payload, dict):
        raise ValueError("Invalid report")
    networks = payload.get("networks")
    networks = networks if isinstance(networks, dict) else {}
    drivers = payload.get("drivers")
    drivers = [drivers] if isinstance(drivers, str) else drivers
    events = payload.get("events")
    errors = payload.get("errors")
    return {
        "host": "Windows" if platform.system() == "Windows" else "Windows, reached from WSL",
        "endpoints": [
            {
                **{key: _text(row.get(key)) for key in ("source", "name", "address", "manufacturer", "model")},
                "present": row.get("present") is True and not remembered_only(row),
                "remembered": remembered_only(row),
            }
            for row in _rows(payload, "devices")[:1000]
        ],
        "events": {_text(k): v for k, v in events.items() if type(v) is int} if isinstance(events, dict) else {},
        "errors": [_text(e) for e in errors if isinstance(e, str)][:10] if isinstance(errors, list) else [],
        "adapters": [
            {k: _text(r.get(k)) for k in ("name", "description", "status")} for r in _rows(payload, "adapters")
        ],
        "services": [{k: _text(r.get(k)) for k in ("name", "status")} for r in _rows(payload, "services")],
        "radios": [{k: _text(r.get(k)) for k in ("name", "kind", "state")} for r in _rows(payload, "radios")],
        "windows": _text(payload.get("windows")),
        "drivers": [_text(line) for line in drivers if isinstance(line, str)][:40] if isinstance(drivers, list) else [],
        "networks_heard": networks.get("heard") if type(networks.get("heard")) is int else None,
        "direct_networks": [
            {k: _text(r.get(k)) for k in ("name", "address", "signal")} for r in _rows(networks, "direct")[:50]
        ],
    }


def _linux_report(interface: str) -> dict[str, Any]:
    report: dict[str, Any] = {
        "host": "Linux (NetworkManager, Wi-Fi Direct only)",
        "endpoints": [],
        "events": {},
        "errors": [],
        "adapters": [],
        "services": [],
        "radios": [],
        "drivers": [],
        "networks_heard": None,
        "direct_networks": [],
    }
    if not interface:
        report["errors"].append("Set scan.linux_nearby_interface to a wifi-p2p interface listed by 'nmcli device'.")
        return report
    capture = scan_linux_nearby(interface)
    if capture.error:
        report["errors"].append(capture.error)
    report["endpoints"] = [
        {
            **{key: row.get(key) or "" for key in ("source", "name", "address", "manufacturer", "model")},
            "present": True,
        }
        for row in capture
    ]
    return report


def _driver_notes(report: dict[str, Any]) -> list[str]:
    descriptions = {a["name"]: a.get("description") for a in report["adapters"]}
    features = {
        "p2p device discovery": "peer discovery",
        "p2p background discovery": "background discovery",
        "p2p service name discovery": "service name discovery",
        "p2p service info discovery": "service info discovery",
    }
    notes: dict[str, list[str]] = {}
    interface = ""
    for line in report.get("drivers", []):
        key, _, value = line.partition(":")
        key, value = key.strip().casefold(), value.strip()
        if key in {"interface name", "schnittstellenname", "nom de l’interface", "nom de l'interface"}:
            interface = value
        elif interface and key in features and value.casefold() in {"supported", "not supported"}:
            notes.setdefault(interface, []).append(f"{features[key]} {value.lower()}")
    result = []
    for name, capabilities in notes.items():
        label = f"{name} ({descriptions[name]})" if descriptions.get(name) else name
        result.append(f"{label} reports Wi-Fi Direct " + ", ".join(capabilities) + ".")
    return result


def conclusions(report: dict[str, Any], *, bluetooth: bool) -> list[str]:
    """Say in words what the numbers mean and what to try next."""
    found: list[str] = []
    windows = report["host"].startswith("Windows")
    adapters, radios = report["adapters"], report["radios"]
    if windows:
        found.extend(_driver_notes(report))
        if any(s.get("name") == "WFDSConMgrSvc" and s.get("status") == "Stopped" for s in report.get("services", [])):
            found.append("WFDSConMgrSvc was stopped at sampling time. This alone does not explain an empty scan.")
    if windows and not adapters:
        found.append("Windows lists no Wi-Fi adapter, so Wi-Fi Direct and WCN cannot work.")
    if any(a["status"] in {"Disabled", "Not Present"} for a in adapters):
        found.append("A Wi-Fi adapter is disabled. Enable it in Windows.")
    found.extend(
        f"The {radio['kind']} radio is {radio['state'].lower()}. Switch it on in Windows."
        for radio in radios
        if radio["state"] != "On" and radio["kind"] in {"WiFi", "Bluetooth"}
    )
    present = [row for row in report["endpoints"] if row["present"]]
    wifi = [row for row in report["endpoints"] if row["source"] != "Bluetooth"]
    if windows and any(not row["present"] for row in wifi) and not any(row["present"] for row in wifi):
        found.append(
            "Windows listed Wi-Fi endpoints but confirmed none as present, so the normal scan drops them. "
            "If one of them is switched on next to you, please report it: the filter is then too strict."
        )
    if not wifi:
        found.append(
            "Nothing answered over Wi-Fi Direct or WCN. Open a phone's Wi-Fi Direct screen or start the "
            "Net Sentry Android discoverability test and retry while it is active. "
            "Ordinary Wi-Fi probe requests are separate from this test."
        )
    if present:
        found.append(f"{len(present)} endpoint(s) would be recorded by a normal scan.")
    if report.get("direct_networks"):
        found.append(
            "A device nearby runs its own Wi-Fi network (DIRECT-…, listed below). Printers often do this "
            "without answering discovery, and a normal scan does not record it on this page."
        )
    if report.get("networks_heard") == 0:
        found.append("The Wi-Fi scan heard no network at all, which points to the adapter or location access.")
    if any(row.get("remembered") for row in report["endpoints"]):
        found.append(
            "Paired Bluetooth devices which are not connected are not counted: Windows calls them present "
            "even when they are not here."
        )
    if windows and not bluetooth:
        found.append("Classic Bluetooth was not part of this test.")
    return found


class NearbyTest:
    """One test at a time, shared by all browser tabs."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._status: dict[str, Any] = {"state": "idle"}

    def status(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._status)

    def reserve(self) -> bool:
        with self._lock:
            if self._status["state"] == "running":
                return False
            self._status = {"state": "running", "seconds": SECONDS, "started_at": datetime.now(UTC).isoformat()}
            return True

    def run(self, *, bluetooth: bool, linux_interface: str) -> None:
        status: dict[str, Any] = {"state": "failed", "error": "The test stopped unexpectedly."}
        try:
            report = _windows_report(bluetooth) if windows_host() else _linux_report(linux_interface)
            report["conclusions"] = conclusions(report, bluetooth=bluetooth)
            status = {"state": "done", "report": report}
        except subprocess.TimeoutExpired:
            status["error"] = "The Windows helper did not finish in time."
        except OSError as error:
            status["error"] = str(error)
        except ValueError:
            status["error"] = "The Windows helper returned an unexpected response."
        finally:
            with self._lock:
                self._status = status


nearby_test = NearbyTest()
