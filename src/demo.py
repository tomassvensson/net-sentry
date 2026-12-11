"""Generate synthetic UI snapshots and replay collector results without hardware.

No input is read from the real database, configuration, OUI cache or radios.
Run ``python -m src.demo --output .cache/demo --serve`` for an isolated UI.
"""

import argparse
import hashlib
import json
import os
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import DateTime, Engine, create_engine
from sqlalchemy.orm import Session
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from src.models import Base, Device, NearbyDevice, NearbyScan, RadioCapture, RadioEvent, VisibilityWindow

FORMAT = "net-sentry-synthetic-v1"
FIXED_ANCHOR = datetime(2025, 1, 15, 12, tzinfo=UTC)
VENDORS = (
    "Apple (simulated)",
    "Samsung (simulated)",
    "Cisco (simulated)",
    "Synology (simulated)",
    "Espressif (simulated)",
    "Example Devices Ltd",
    None,
)
TYPES = ("network", "wifi_ap", "wifi_client", "bluetooth", "network", "network", "network")
CATEGORIES = ("computer", "access_point", "unknown", "wearable", "printer", "tv", "router")


def _stamp(value: datetime) -> str:
    return value.isoformat()


def generate_dataset(seed: int = 42, count: int = 96, anchor: datetime = FIXED_ANCHOR) -> dict[str, Any]:
    """Generate reproducible data entirely from constants and a private PRNG."""
    if not 7 <= count <= 512:
        raise ValueError("Choose between 7 and 512 devices")
    rng = random.Random(seed)
    anchor = anchor.astimezone(UTC)
    data: dict[str, Any] = {
        "format": FORMAT,
        "synthetic": True,
        "seed": seed,
        "anchor": _stamp(anchor),
        "devices": [],
        "visibility_windows": [],
        "nearby_devices": [],
        "nearby_scans": [],
        "radio_captures": [],
        "radio_events": [],
        "collector_cycles": [],
    }
    used = set()
    for i in range(count):
        mac = ""
        while not mac or mac in used:
            mac = "02:" + ":".join(f"{rng.randrange(256):02X}" for _ in range(5))
        used.add(mac)
        kind = TYPES[i % len(TYPES)]
        ip = f"{('192.0.2', '198.51.100', '203.0.113')[i // 254]}.{i % 254 + 1}" if kind == "network" else None
        name = f"Demo {CATEGORIES[i % 7].replace('_', ' ').title()} {i + 1:03}"
        if i == 7:
            name += " — long display name for a synthetic workstation in the imaginary northern annex"
        elif i == 13:
            name = 'Demo sensor <north> & "annex" — café'
        vendor = VENDORS[i % len(VENDORS)]
        recent = anchor - timedelta(seconds=rng.randrange(5, 120))
        if i % 9 == 0:
            recent -= timedelta(days=rng.randrange(30, 240))
        first = recent - timedelta(days=rng.randrange(1, 400))
        attempts = 0 if i % 6 == 0 or kind != "network" else rng.randrange(25, 3000)
        replies = attempts - rng.randrange(attempts + 1) if attempts else 0
        ports = (None, "", "80/http,443/https", "22/ssh", "8443/https-alt", "5001/5001,8006/8006")[i % 6]
        metadata = {
            "roles": ["client"],
            "frame_types": ["probe_request"],
            "requested_ssids": ["Demo Orchard"],
            "device_name": name,
            "manufacturer": vendor or "Example Devices",
            "model_name": "Demo Model 7",
        }
        data["devices"].append(
            {
                "mac_address": mac,
                "device_type": kind,
                "device_name": None if i % 11 == 0 else name,
                "vendor": vendor,
                "category": CATEGORIES[i % 7],
                "ip_address": ip,
                "hostname": f"demo-node-{i + 1:03}.example" if ip else None,
                "ssid": f"Demo Orchard {i + 1:03}" if kind == "wifi_ap" else None,
                "channel": rng.choice([1, 6, 11]) if kind.startswith("wifi") else None,
                "wifi_metadata": json.dumps(metadata) if kind == "wifi_client" else None,
                "open_ports": ports if ip else None,
                "port_scan_requested_at": _stamp(anchor - timedelta(minutes=5)) if ip and i % 9 == 0 else None,
                "ping_attempts": attempts,
                "ping_replies": replies,
                "ping_statistics_started_at": _stamp(first) if attempts else None,
                "ping_checked_at": _stamp(recent) if attempts else None,
                "ping_rtt_ms": round(rng.uniform(0.1, 120), 2) if replies and i % 10 else None,
                "ping_rtt_upper_bound": False,
                "is_whitelisted": i % 5 == 0,
                "notes": "Entirely synthetic development record.",
                "created_at": _stamp(first),
                "updated_at": _stamp(recent),
            }
        )
        for start, end in [(first, first + timedelta(minutes=3)), (recent - timedelta(minutes=20), recent)]:
            window_attempts = min(attempts // 2, rng.randrange(1, 25))
            window_replies = min(replies // 2, rng.randrange(window_attempts + 1))
            signal = rng.randrange(-95, -25) if kind != "network" and i % 8 else None
            data["visibility_windows"].append(
                {
                    "mac_address": mac,
                    "first_seen": _stamp(start),
                    "last_seen": _stamp(end),
                    "scan_count": rng.randrange(1, 2501),
                    "signal_strength_dbm": signal,
                    "min_signal_dbm": signal - 5 if signal else None,
                    "max_signal_dbm": signal + 5 if signal else None,
                    "ping_attempts": window_attempts,
                    "ping_replies": window_replies,
                    "ping_statistics_started_at": _stamp(start) if window_attempts else None,
                }
            )
    for i in range(7):
        source = ("WCN", "Wi-Fi Direct", "Bluetooth")[i % 3]
        data["nearby_devices"].append(
            {
                "identity": hashlib.sha256(f"synthetic-{seed}-{i}".encode()).hexdigest(),
                "source": source,
                "name": f"Demo Nearby Device {i + 1}" if i % 3 else None,
                "address": None,
                "manufacturer": VENDORS[i],
                "model": "Demo Model",
                "first_seen": _stamp(anchor - timedelta(days=2)),
                "last_seen": _stamp(anchor - timedelta(minutes=i)),
                "scan_count": rng.randrange(1, 99),
            }
        )
    data["nearby_scans"].append(
        {
            "started_at": _stamp(anchor - timedelta(seconds=12)),
            "completed_at": _stamp(anchor),
            "protocols_started": 3,
            "device_count": 7,
            "error": None,
        }
    )
    for i in range(3):
        data["radio_captures"].append(
            {
                "interface": "Demo monitor adapter",
                "started_at": _stamp(anchor - timedelta(minutes=i + 1)),
                "completed_at": _stamp(anchor - timedelta(minutes=i + 1) + timedelta(seconds=30)),
                "status": "complete",
                "frames": 500,
                "data_management_frames": 400,
                "retry_frames": 20 * i,
                "flags_reported_frames": 500,
                "bad_fcs_frames": i,
                "signal_samples": 400,
                "noise_samples": 0,
                "signal_avg_dbm": -60 - i,
                "noise_avg_dbm": None,
                "snr_avg_db": None,
                "frequencies_mhz": "2412",
            }
        )
    data["radio_events"].append(
        {
            "event_hash": hashlib.sha256(b"synthetic-radar-example").hexdigest(),
            "source": "Demo router (synthetic)",
            "imported_at": _stamp(anchor),
            "reported_time": _stamp(anchor),
            "channel": 100,
            "message": "SYNTHETIC EXAMPLE: DFS-RADAR-DETECTED channel=100",
        }
    )
    for offset in (-600, -540, 0):
        data["collector_cycles"].append(
            {
                "observed_at": _stamp(anchor + timedelta(seconds=offset)),
                "devices": [
                    dict(d, collector=("arp", "wifi", "monitor", "bluetooth", "mdns", "ssdp", "snmp")[index])
                    for index, d in enumerate(data["devices"][:7])
                    if not (offset == -540 and d["device_type"] == "bluetooth")
                ],
            }
        )
    network, ap, _, bt = data["devices"][:4]
    data["raw_samples"] = {
        "netsh": (
            "SSID 1 : Demo Orchard\n    Network type : Infrastructure\n    Authentication : WPA2-Personal\n"
            f"    Encryption : CCMP\n    BSSID 1 : {ap['mac_address']}\n         Signal : 72%\n"
            "         Radio type : 802.11n\n         Channel : 6\n"
        ),
        "arp": (
            "Interface: 192.0.2.254 --- 0x4\n  Internet Address      Physical Address      Type\n"
            f"  {network['ip_address']}         {network['mac_address'].replace(':', '-')}     dynamic\n"
        ),
        "bluetooth": json.dumps(
            [{"Name": bt["device_name"], "MAC": bt["mac_address"], "Status": "OK", "Class": "Bluetooth"}]
        ),
        "ssdp": (
            "HTTP/1.1 200 OK\r\nSERVER: DemoOS/1.0 UPnP/1.1 DemoMedia/2.0\r\n"
            "LOCATION: http://192.0.2.6:80/device.xml\r\nUSN: uuid:demo-device-006\r\nST: upnp:rootdevice\r\n\r\n"
        ),
    }
    return data


def collector_scan_data(dataset: dict[str, Any], cycle: int = 0) -> Any:
    """Replay typed collector results through the application's normal storage pipeline.

    No scan function is called. Developers can edit copies of the generated
    JSON or use raw_samples with parser functions in their own tests.
    """
    from src.bluetooth_scanner import BluetoothDevice
    from src.main import _ScanData
    from src.mdns_scanner import MdnsDevice
    from src.monitor_scanner import MonitorModeDevice
    from src.network_discovery import NetworkDevice
    from src.scanner_plugin import ScanResult
    from src.ssdp_scanner import SsdpDevice
    from src.wifi_scanner import WifiNetwork

    data = _ScanData()
    sample = dataset["collector_cycles"][cycle]
    when = datetime.fromisoformat(sample["observed_at"])
    for row in sample["devices"]:
        mac, name = row["mac_address"], row["device_name"]
        vendor = row["vendor"] or "Synthetic unknown vendor"
        kind = row["device_type"]
        if kind == "wifi_ap":
            data.wifi_networks.append(
                WifiNetwork(
                    ssid=row["ssid"],
                    bssid=mac,
                    network_type="Infrastructure",
                    authentication="WPA2-Personal",
                    encryption="CCMP",
                    signal_percent=72,
                    signal_dbm=-64,
                    radio_type="802.11n",
                    channel=6,
                    vendor=vendor,
                    scan_time=when,
                )
            )
        elif kind == "wifi_client":
            data.monitor_devices.append(
                MonitorModeDevice(
                    mac_address=mac,
                    signal_dbm=-71,
                    channel=6,
                    scan_time=when,
                    metadata=json.loads(row["wifi_metadata"]),
                )
            )
        elif kind == "bluetooth":
            data.bt_devices.append(
                BluetoothDevice(mac_address=mac, device_name=name, vendor=vendor, signal_dbm=-48, scan_time=when)
            )
        elif row["collector"] == "mdns":
            data.mdns_devices.append(
                MdnsDevice(
                    hostname=row["hostname"],
                    ip_address=row["ip_address"],
                    mac_address=mac,
                    vendor=vendor,
                    service_type="_ipp._tcp.local.",
                    service_name=name or "Demo printer",
                    port=631,
                    txt_records={"ty": "Demo Printer"},
                    scan_time=when,
                )
            )
        elif row["collector"] == "ssdp":
            data.ssdp_devices.append(
                SsdpDevice(
                    mac_address=mac,
                    ip_address=row["ip_address"],
                    vendor=vendor,
                    server="DemoOS/1.0 UPnP/1.1",
                    scan_time=when,
                )
            )
        elif row["collector"] == "snmp":
            data.plugin_results.append(
                ScanResult(
                    mac_address=mac,
                    device_type="network",
                    source="synthetic_snmp",
                    vendor=vendor,
                    device_name=name,
                    ip_address=row["ip_address"],
                    extra={"sysDescr": "Demo managed switch"},
                    scan_time=when,
                )
            )
        else:
            data.arp_devices.append(
                NetworkDevice(
                    mac_address=mac,
                    ip_address=row["ip_address"],
                    hostname=row["hostname"],
                    vendor=vendor,
                    scan_time=when,
                    ping_attempts=1,
                    ping_replies=1,
                    ping_rtt_ms=1.5,
                    ping_checked_at=when,
                )
            )
    return data


def create_demo_database(dataset: dict[str, Any], path: Path, replay: bool = False) -> Engine:
    """Create a new database; refuse to overwrite any existing file."""
    if dataset.get("format") != FORMAT or dataset.get("synthetic") is not True:
        raise ValueError("Expected a generated synthetic dataset")
    path = path.resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch(exist_ok=False)
    engine = create_engine("sqlite:///" + path.as_posix())
    Base.metadata.create_all(engine)
    if replay:
        from src.alert import AlertManager
        from src.config import AppConfig
        from src.main import _store_scan_results
        from src.whitelist import WhitelistManager

        config = AppConfig()
        config.alert.enabled = False
        config.port_scan.enabled = False
        with Session(engine) as session:
            for cycle in range(len(dataset["collector_cycles"])):
                _store_scan_results(
                    session,
                    collector_scan_data(dataset, cycle),
                    WhitelistManager(config),
                    AlertManager(config.alert),
                    300,
                    config,
                )
                session.commit()
    else:
        models = {
            "devices": Device,
            "visibility_windows": VisibilityWindow,
            "nearby_devices": NearbyDevice,
            "nearby_scans": NearbyScan,
            "radio_captures": RadioCapture,
            "radio_events": RadioEvent,
        }
        with Session(engine) as session:
            for table, model in models.items():
                dates = {column.name for column in model.__table__.columns if isinstance(column.type, DateTime)}
                for row in dataset[table]:
                    session.add(
                        model(
                            **{
                                key: datetime.fromisoformat(value) if key in dates and value else value
                                for key, value in row.items()
                            }
                        )
                    )
            session.commit()
    return engine


class DemoSafetyMiddleware(BaseHTTPMiddleware):
    """Keep the sample UI read-only, including explicit port-scan actions."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        request.scope["synthetic_demo"] = True
        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            return JSONResponse(
                {"detail": "Synthetic demo is read-only; live scans and device changes are disabled"},
                status_code=409,
            )
        response = await call_next(request)
        response.headers["X-Net-Sentry-Demo"] = "synthetic"
        return response


def serve_demo(directory: Path, port: int = 8001) -> None:
    """Serve the real UI against isolated files and block live port-scan requests."""
    import uvicorn

    from src.api import app

    directory = directory.resolve()
    os.chdir(directory)
    os.environ["DATABASE_URL"] = "sqlite:///" + (directory / "demo.db").as_posix()
    os.environ["NET_SENTRY_CONFIG"] = str(directory / "config.yaml")
    uvicorn.run(DemoSafetyMiddleware(app), host="127.0.0.1", port=port)


def main() -> None:
    """Write portable synthetic JSON and a database, optionally serving the demo UI."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path(".cache/demo"))
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--devices", type=int, default=96)
    parser.add_argument("--anchor", help="ISO timestamp; defaults to now for useful relative ages")
    parser.add_argument("--serve", action="store_true")
    parser.add_argument("--replay", action="store_true", help="Build DB from collector cycles instead of UI snapshot")
    parser.add_argument("--port", type=int, default=8001)
    args = parser.parse_args()
    directory = args.output.resolve()
    if directory.exists():
        parser.error("Output directory already exists; choose a fresh directory to protect existing files")
    anchor = datetime.fromisoformat(args.anchor) if args.anchor else datetime.now(UTC).replace(microsecond=0)
    if anchor.tzinfo is None:
        parser.error("--anchor must include a time zone, for example 2025-01-15T12:00:00+00:00")
    dataset = generate_dataset(args.seed, args.devices, anchor)
    directory.mkdir(parents=True)
    (directory / "dataset.json").write_text(json.dumps(dataset, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    engine = create_demo_database(dataset, directory / "demo.db", replay=args.replay)
    engine.dispose()
    # Never load the user's actual config, integrations, retention settings or secrets.
    (directory / "config.yaml").write_text(
        "database:\n  url: sqlite:///demo.db\n  retention_days: 0\nalert:\n  enabled: false\n"
        "api:\n  auth_enabled: false\nport_scan:\n  enabled: false\n",
        encoding="utf-8",
    )
    print(f"Synthetic data: {directory / 'dataset.json'}")
    print(f"Synthetic database: {directory / 'demo.db'}")
    if args.serve:
        print(f"Synthetic demo UI: http://localhost:{args.port}/ (no hardware scans)")
        serve_demo(directory, args.port)


if __name__ == "__main__":
    main()
