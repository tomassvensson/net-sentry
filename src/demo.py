"""Generate synthetic UI snapshots and replay collector results without hardware.

No input is read from the real database, configuration, OUI cache or radios.
Run ``python -m src.demo --output .cache/demo --serve`` for an isolated UI.
"""

import argparse
import hashlib
import json
import os
import random
import re
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import DateTime, Engine, create_engine
from sqlalchemy.orm import Session
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from src.identity import Evidence, combine, merge
from src.models import (
    Base,
    CollectorRun,
    Device,
    DeviceAddress,
    NearbyDevice,
    NearbyScan,
    RadioCapture,
    RadioEvent,
    VisibilityWindow,
)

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
# Identification evidence for a few network devices (index -> evidence), as the collector would gather it.
# Names and models are invented; vendors are marked simulated like the others.
DEMO_IDENTITIES: dict[int, tuple[Evidence, ...]] = {
    11: (
        Evidence("router", name="Demo Mira's iPhone", detail="Demo router: Wi-Fi, online"),
        Evidence(
            "mdns",
            name="Demo Mira’s iPhone",
            os="iOS",
            model="iPhone (iPhone15,2)",
            vendor="Apple (simulated)",
            category="mobile",
            detail="Miras-iPhone.local; services: Apple Continuity",
        ),
        Evidence("ports", os="iOS/iPadOS", category="mobile", detail="open 62078 (iPhone/iPad sync)"),
        Evidence("ttl", os="Linux/Android/Apple (TTL 64 family)", detail="ping reply TTL 64"),
    ),
    12: (
        Evidence(
            "dhcp",
            name="Demo Pixel-8",
            os="Android 14",
            category="mobile",
            detail="host name 'Demo Pixel-8'; DHCP vendor class 'android-dhcp-14' (Android)",
        ),
        Evidence("dns", name="demo-pixel-8", detail="demo-pixel-8.example"),
        Evidence("ttl", os="Linux/Android/Apple (TTL 64 family)", detail="ping reply TTL 64"),
    ),
    20: (
        Evidence("wsd", name="Demo DESKTOP-K7Q2LM", os="Windows", category="computer", detail="WS-Discovery: computer"),
        Evidence("netbios", name="Demo DESKTOP-K7Q2LM"),
        Evidence("llmnr", name="Demo DESKTOP-K7Q2LM"),
        Evidence("ttl", os="Windows (TTL 128 family)", detail="ping reply TTL 128"),
    ),
    21: (
        Evidence(
            "wsd",
            name="Demo office printer",
            vendor="Brother (simulated)",
            model="HL-L2350DW",
            category="printer",
            detail="WS-Discovery: printer, scanner",
        ),
        Evidence("ports", category="printer", detail="open 9100 (raw printing (JetDirect)), 631 (IPP printing)"),
    ),
}
TYPES = ("network", "wifi_ap", "wifi_client", "bluetooth", "network", "network", "network")
CATEGORIES = ("computer", "access_point", "unknown", "wearable", "printer", "tv", "router")
TRUST_CYCLE = (
    "known",
    "known",
    "not_set",
    "guest",
    "known",
    "not_set",
    "unknown",
    "known",
    "not_set",
    "known",
    "suspicious",
    "business",
    "office",
    "cluster_1",
    "cluster_2",
    "family",
    "server",
    "smart_home",
    "media",
    "network",
    "mobile",
    "neighbour",
    "retired",
    "blocked",
)
CALENDAR_WEEKS = 10
SCAN_INTERVAL_SECONDS = 300
# (days before anchor, hours long): synthetic collector outages for the calendar view.
COLLECTOR_OUTAGES = ((52, 30), (31, 3), (23, 7), (9, 60), (3, 4))


def _stamp(value: datetime) -> str:
    return value.isoformat()


_DEMO_SERVICES: dict[str, dict[str, object]] = {
    "22": {"service": "ssh", "product": "OpenSSH_9.2p1 Debian-2", "banner": "SSH-2.0-OpenSSH_9.2p1 Debian-2"},
    "80": {"service": "http", "product": "nginx/1.22.1", "banner": "HTTP/1.1 200 OK · “Demo control panel”"},
    "443": {
        "service": "https",
        "product": "nginx/1.22.1",
        "banner": "HTTP/1.1 200 OK · “Demo control panel”",
        "tls": {
            "version": "TLSv1.3",
            "subject": "demo.example",
            "self_signed": True,
            "expires": "2031-01-15T12:00:00+00:00",
        },
    },
}


_DEMO_UDP_SERVICES: dict[str, dict[str, object]] = {
    "53": {"service": "dns", "banner": "answers queries, offers recursion"},
    "123": {"service": "ntp", "product": "NTPv4, stratum 2"},
    "161": {
        "service": "snmp",
        "product": "Demo switch 24 ports, firmware 1.2",
        "banner": "SNMP answers to the community “public”",
    },
    "1900": {"service": "ssdp", "product": "Linux UPnP/1.0 DemoUPnP/2.0", "banner": "upnp:rootdevice"},
    "5353": {"service": "mdns", "banner": "offers _airplay, _raop, _http"},
}


def _demo_udp_services(ports: str) -> dict[str, dict[str, Any]]:
    """What answered on the UDP ports of a demo device, made up; silent ports (a trailing ?) answer nothing."""
    found = {}
    for token in filter(None, ports.split(",")):
        number = token.split("/")[0]
        found["udp/" + number] = {"port": int(number)} | (
            {"by_port": token.split("/")[-1].rstrip("?")} if token.endswith("?") else _DEMO_UDP_SERVICES.get(number, {})
        )
    return found


def _demo_services(ports: str) -> dict[str, dict[str, Any]]:
    """What answered on the open ports of a demo device, made up."""
    found = {}
    for token in filter(None, ports.split(",")):
        number = token.split("/")[0]
        found[number] = {"port": int(number)} | (_DEMO_SERVICES.get(number) or {"by_port": token.split("/")[-1]})
    return found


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
        "collector_runs": [],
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
        udp_ports = (None, "", "5353/mdns,1900/ssdp", "53/dns,123/ntp,161/snmp,5353/mdns?")[i % 4]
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
                # Quick scans for every scanned device; full scans for some, older or newer than the quick scan.
                "quick_port_scan_at": _stamp(anchor - timedelta(minutes=2 + i * 37 % 2900))
                if ip and ports is not None
                else None,
                "service_info": (_demo_services(ports or "") | _demo_udp_services(udp_ports or ""))
                if ip and (ports or udp_ports)
                else None,
                "services_probed_at": _stamp(anchor - timedelta(minutes=45 + i * 7 % 600))
                if ip and (ports or udp_ports)
                else None,
                "open_udp_ports": udp_ports if ip else None,
                "quick_udp_scan_at": _stamp(anchor - timedelta(minutes=30 + i * 11 % 900))
                if ip and i % 4 in (2, 3)
                else None,
                "full_udp_scan_at": None,
                "full_port_scan_at": _stamp(anchor - timedelta(minutes=1 if i % 8 == 1 else 1440 * (1 + i % 9)))
                if ip and ports is not None and i % 4 == 1
                else None,
                "ping_attempts": attempts,
                "ping_replies": replies,
                "ping_statistics_started_at": _stamp(first) if attempts else None,
                "ping_checked_at": _stamp(recent) if attempts else None,
                "ping_rtt_ms": round(rng.uniform(0.1, 120), 2) if replies and i % 10 else None,
                "ping_rtt_upper_bound": False,
                "is_whitelisted": i % 5 == 0,
                "trust_status": TRUST_CYCLE[i % len(TRUST_CYCLE)],
                "notes": "Entirely synthetic development record.",
                "created_at": _stamp(first),
                "updated_at": _stamp(recent),
            }
        )
        if i in DEMO_IDENTITIES and kind == "network":
            sources = merge({}, list(DEMO_IDENTITIES[i]), recent)
            found = combine(sources)
            data["devices"][-1].update(
                {
                    "identity": json.dumps(sources, sort_keys=True, ensure_ascii=False),
                    "device_name": found.name,
                    "os_guess": found.os,
                    "model": found.model,
                    "vendor": found.vendor,  # private MAC: no manufacturer from the address
                    "category": found.category or CATEGORIES[i % 7],
                    "ping_ttl": 128 if found.os and found.os.startswith("Windows") else 64,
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
    _add_calendar_history(data, seed, anchor)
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


def _add_calendar_history(data: dict[str, Any], seed: int, anchor: datetime) -> None:
    """Add collector uptime with outages and weekly presence patterns for a few devices.

    Uses its own PRNG so the rest of the dataset does not change with this history.
    """
    rng = random.Random(f"calendar-{seed}")
    begin = (anchor - timedelta(weeks=CALENDAR_WEEKS)).replace(minute=0, second=0, microsecond=0)
    end = anchor - timedelta(hours=1)
    outages = sorted(
        (anchor - timedelta(days=days), anchor - timedelta(days=days) + timedelta(hours=hours))
        for days, hours in COLLECTOR_OUTAGES
    )
    runs: list[tuple[datetime, datetime]] = []
    cursor = begin
    for off_start, off_end in outages:
        runs.append((cursor, off_start))
        cursor = off_end
    runs.append((cursor, anchor))
    for start, stop in runs:
        data["collector_runs"].append(
            {
                "started_at": _stamp(start),
                "last_heartbeat_at": _stamp(stop),
                "interval_seconds": SCAN_INTERVAL_SECONDS,
            }
        )

    def clip(start: datetime, stop: datetime) -> list[tuple[datetime, datetime]]:
        pieces = []
        for run_start, run_stop in runs:
            s, e = max(start, run_start), min(stop, run_stop, end)
            if e > s:
                pieces.append((s, e))
        return pieces

    def at(day: datetime, hour: float, jitter_minutes: int = 0) -> datetime:
        return day + timedelta(hours=hour, minutes=rng.randint(-jitter_minutes, jitter_minutes))

    # Devices 0-5: computer, access point, phone-like client, wearable, printer, TV.
    patterns: dict[int, list[tuple[datetime, datetime]]] = {i: [] for i in range(6)}
    day = begin.replace(hour=0)
    while day < end:
        weekend = day.weekday() >= 5
        if not weekend and rng.random() > 0.08:  # computer: office hours, occasional day off
            patterns[0].append((at(day, 8.5, 30), at(day, 12, 10)))
            patterns[0].append((at(day, 13, 10), at(day, 17.5, 45)))
        if weekend:  # phone and wearable: around the home all day at weekends, out some afternoons
            patterns[2].append((at(day, 8.5, 60), at(day, 13, 30)))
            if rng.random() > 0.4:
                patterns[2].append((at(day, 16, 60), at(day, 23.5, 20)))
        else:
            patterns[2].append((at(day, 6.5, 20), at(day, 7.75, 10)))
            patterns[2].append((at(day, 17.5, 40), at(day, 23.25, 20)))
        patterns[3].extend(pair for pair in patterns[2][-2:] if pair[0].date() == day.date())
        if rng.random() > 0.5:  # printer: short bursts
            burst = at(day, rng.choice((9, 11, 14, 16)), 30)
            patterns[4].append((burst, burst + timedelta(minutes=rng.randint(5, 25))))
        if rng.random() > (0.2 if weekend else 0.45):  # TV: evenings
            patterns[5].append((at(day, 19, 45), at(day, 22.5, 50)))
        day += timedelta(days=1)
    patterns[1] = [(begin, end)]  # the access point is always on

    for index, spans in patterns.items():
        device = data["devices"][index]
        for start, stop in spans:
            for s, e in clip(start, stop):
                scans = max(1, int((e - s).total_seconds() // SCAN_INTERVAL_SECONDS))
                signal = None if device["device_type"] == "network" else rng.randrange(-80, -40)
                data["visibility_windows"].append(
                    {
                        "mac_address": device["mac_address"],
                        "first_seen": _stamp(s),
                        "last_seen": _stamp(e),
                        "scan_count": scans,
                        "signal_strength_dbm": signal,
                        "min_signal_dbm": signal - 5 if signal else None,
                        "max_signal_dbm": signal + 5 if signal else None,
                        "ping_attempts": 0,
                        "ping_replies": 0,
                        "ping_statistics_started_at": None,
                    }
                )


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
            "collector_runs": CollectorRun,
        }
        with Session(engine) as session:
            for table, model in models.items():
                dates = {column.name for column in model.__table__.columns if isinstance(column.type, DateTime)}
                for row in dataset.get(table, []):
                    session.add(
                        model(
                            **{
                                key: datetime.fromisoformat(value) if key in dates and value else value
                                for key, value in row.items()
                            }
                        )
                    )
            session.commit()
            from src.demo_history import extend_history

            _seed_demo_addresses(session, dataset)
            extend_history(session, dataset, datetime.fromisoformat(dataset["anchor"]))
            session.commit()
    return engine


def _seed_demo_addresses(session: Session, dataset: dict[str, Any]) -> None:
    """Give half of the devices that have IPv4 some IPv6 addresses (2001:db8::/32 is for documentation)."""
    from src.device_addresses import record_addresses

    if session.query(DeviceAddress.id).filter(DeviceAddress.address.contains(":")).first() is not None:
        return
    found: list[tuple[str, str | None, str]] = []
    for index, row in enumerate(dataset.get("devices", [])):
        if not row["ip_address"]:
            continue
        mac = row["mac_address"]
        found.append((mac, row["ip_address"], "arp"))
        if index % 4 < 2:
            found.append((mac, f"fe80::{index + 1:x}", "ndp"))
            if index % 3:
                found.append((mac, f"2001:db8::{index + 1:x}", "ndp"))
    record_addresses(session, found, datetime.now(UTC))


# Changes that only touch the throwaway demo database stay enabled so the UI can be tried out.
_ALLOWED_DEMO_CHANGES = (
    ("PATCH", re.compile(r"/api/v1/devices/[^/]+/status")),
    ("POST", re.compile(r"/api/v1/filters")),
    ("POST", re.compile(r"/api/v1/devices/bulk")),  # scans are refused inside
    ("POST", re.compile(r"/api/v1/groups(/\d+/test)?")),
    ("PUT", re.compile(r"/api/v1/groups/\d+")),
    ("DELETE", re.compile(r"/api/v1/groups/\d+")),
    ("POST", re.compile(r"/api/v1/devices/[^/]+/merge")),
    ("PATCH", re.compile(r"/api/v1/filters/\d+")),
    ("DELETE", re.compile(r"/api/v1/filters/\d+")),
    ("PUT", re.compile(r"/api/v1/devices/[^/]+/watch")),
    ("DELETE", re.compile(r"/api/v1/devices/[^/]+/watch")),
    ("POST", re.compile(r"/api/v1/notifications/read")),
    ("POST", re.compile(r"/api/v1/devices/[^/]+/watch/test")),
    ("PUT", re.compile(r"/api/v1/nearby/notifications")),
    ("DELETE", re.compile(r"/api/v1/nearby/notifications")),
    ("POST", re.compile(r"/api/v1/nearby/notifications/test")),
    ("PUT", re.compile(r"/api/v1/alerts/(settings|events/[a-z_]+)")),
    ("POST", re.compile(r"/api/v1/alerts/events/[a-z_]+/test")),
    ("DELETE", re.compile(r"/api/v1/alerts/events/[a-z_]+/memory")),
    ("PUT", re.compile(r"/api/v1/nearby/devices/[0-9a-f]{64}/notifications")),
    ("POST", re.compile(r"/api/v1/nearby/devices/[0-9a-f]{64}/notifications/test")),
)
# Devices whose presence the live simulation toggles: (device index, minutes present, minutes away, offset).
# Index 2 is "Demo Unknown 003" and index 5 is "Demo Tv 006" (names shown in the UI; keep the README in step).
SIMULATED_DEVICES = ((2, 6, 6, 0), (5, 4, 8, 3))
SIMULATION_STEP_SECONDS = 20
# "Demo Nearby Device 2" on the Nearby devices page (index, minutes present, minutes away): long enough
# away for the default five minutes.
SIMULATED_NEARBY = (1, 3, 6)


def _is_allowed_demo_change(request: Request) -> bool:
    """Allowed in the demo: device status and hiding or deleting, saved filters, notification settings."""
    return any(
        request.method == method and pattern.fullmatch(request.url.path) for method, pattern in _ALLOWED_DEMO_CHANGES
    )


def simulate_step(engine: Engine, dataset: dict[str, Any], started: datetime, now: datetime) -> None:
    """Keep the demo collector "running" and toggle a few devices so notifications can be seen."""
    from src.demo_history import extend_history
    from src.presence_calendar import as_naive_utc, record_collector_heartbeat

    naive_now = as_naive_utc(now)
    minutes = (now - started).total_seconds() / 60
    with Session(engine) as session:
        record_collector_heartbeat(session, SCAN_INTERVAL_SECONDS, now)
        for index, present_for, away_for, offset in SIMULATED_DEVICES:
            if (minutes + offset) % (present_for + away_for) >= present_for:
                continue
            mac = dataset["devices"][index]["mac_address"]
            latest = (
                session.query(VisibilityWindow)
                .filter_by(mac_address=mac)
                .order_by(VisibilityWindow.last_seen.desc())
                .first()
            )
            if latest is not None and latest.last_seen >= naive_now - timedelta(seconds=SCAN_INTERVAL_SECONDS):
                latest.last_seen = naive_now
                latest.scan_count += 1
            else:
                session.add(VisibilityWindow(mac_address=mac, first_seen=naive_now, last_seen=naive_now, scan_count=1))
        _seed_demo_addresses(session, dataset)
        extend_history(session, dataset, now)
        capture = _simulate_nearby(session, dataset, minutes, now)
        session.commit()
    _simulate_alerts(engine, capture, now)


def _simulate_nearby(session: Session, dataset: dict[str, Any], minutes: float, now: datetime) -> Any:
    """One synthetic discovery round, stored like a real one so that nearby notifications can be tried."""
    from src.windows_nearby import NearbyCapture, store_nearby_capture

    toggled, present_for, away_for = SIMULATED_NEARBY
    capture = NearbyCapture()
    capture.started_at = capture.completed_at = now
    capture.protocols_started = 3
    for index, row in enumerate(dataset.get("nearby_devices", [])):
        if index == toggled and minutes % (present_for + away_for) >= present_for:
            continue
        capture.append({key: row[key] for key in ("identity", "source", "name", "address", "manufacturer", "model")})
    store_nearby_capture(session, capture)
    return capture


def _simulate_alerts(engine: Engine, capture: Any, now: datetime) -> None:
    """Evaluate alerts on the simulated cycle: only nearby and suspicious-device alerts have data here."""
    from src.config import AppConfig
    from src.events.engine import evaluate_events
    from src.events.facts import CycleFacts

    facts = CycleFacts(started=now, finished=now, config=AppConfig(), nearby=capture)
    facts.dns_servers = None
    facts.dhcp_servers = None
    facts.gateways = []  # never read this computer's routing table
    evaluate_events(engine, facts)


def _run_simulation(directory: Path, stop: threading.Event) -> None:
    dataset = json.loads((directory / "dataset.json").read_text(encoding="utf-8"))
    engine = create_engine("sqlite:///" + (directory / "demo.db").as_posix())
    started = datetime.now(UTC)
    try:
        while not stop.is_set():
            try:
                simulate_step(engine, dataset, started, datetime.now(UTC))
            except Exception as exc:  # keep the demo UI alive even if a step fails
                print(f"Demo simulation step failed: {exc}")
            stop.wait(SIMULATION_STEP_SECONDS)
    finally:
        engine.dispose()


class DemoSafetyMiddleware(BaseHTTPMiddleware):
    """Keep the sample UI read-only except device status, and block explicit port-scan actions."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        request.scope["synthetic_demo"] = True
        if request.method not in {"GET", "HEAD", "OPTIONS"} and not _is_allowed_demo_change(request):
            return JSONResponse(
                {"detail": "Synthetic demo is read-only; live scans and device changes are disabled"},
                status_code=409,
            )
        response = await call_next(request)
        response.headers["X-Net-Sentry-Demo"] = "synthetic"
        return response


def serve_demo(directory: Path, port: int = 8001, simulate: bool = False) -> None:
    """Serve the real UI against isolated files and block live port-scan requests."""
    import uvicorn

    from src.api import app

    directory = directory.resolve()
    os.chdir(directory)
    os.environ["DATABASE_URL"] = "sqlite:///" + (directory / "demo.db").as_posix()
    os.environ["NET_SENTRY_CONFIG"] = str(directory / "config.yaml")
    stop = threading.Event()
    if simulate:
        threading.Thread(target=_run_simulation, args=(directory, stop), daemon=True, name="demo-simulation").start()
    try:
        uvicorn.run(DemoSafetyMiddleware(app), host="127.0.0.1", port=port)
    finally:
        stop.set()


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
    parser.add_argument(
        "--no-simulation",
        action="store_true",
        help="With --serve: do not simulate a running collector and devices coming and going",
    )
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
        serve_demo(directory, args.port, simulate=not args.no_simulation and not args.replay)


if __name__ == "__main__":
    main()
