"""Clearly synthetic history for the demo: line, Wi-Fi, ping, traffic and prioritization."""

import math
import random
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, insert
from sqlalchemy.orm import Session

from src.history import pings
from src.history.record import TOTAL, spread_over_hours
from src.models import (
    AccessPointSample,
    Device,
    LineSample,
    PingSample,
    PriorityPeriod,
    RouterLatencySample,
    ScanSample,
    TrafficHour,
    VisibilityWindow,
    WifiSample,
)
from src.presence_calendar import as_naive_utc, as_utc

DEMO_ROUTER = "Demo router (simulated)"
_HISTORY = timedelta(days=30)
_LINE_STEP = timedelta(minutes=5)
_WIFI_STEP = timedelta(minutes=15)
_EPOCH = datetime(2025, 1, 1)  # noqa: DTZ001  # stored times are naive UTC
_NODES = ("Demo hub", "Demo studio", "Demo loft")
_DEMO_WIFI: tuple[dict[str, object], ...] = (
    {"standards": "a/n/ac/ax/be", "security": "WPA3", "width_mhz": 160, "streams": 2, "features": "MLO,11k,11v"},
    {"standards": "a/n/ac/ax", "security": "WPA2/WPA3", "width_mhz": 80, "streams": 2, "features": "11k,11v"},
    {"standards": "g/n", "security": "WPA2", "width_mhz": 20, "streams": 1, "features": None},
)
_WIFI_HISTORY = timedelta(days=7)


def _random(*parts: object) -> random.Random:
    return random.Random("|".join(map(str, parts)))  # nosec B311 # noqa: S311 - made-up demo values


def _activity(at: datetime) -> float:
    """0.1 at night to 1 in the evening."""
    return 0.55 + 0.45 * math.sin((at.hour + at.minute / 60 - 14) / 24 * 2 * math.pi)


def _outage(at: datetime) -> bool:
    return at.toordinal() % 6 == 2 and at.hour == 3 and 10 <= at.minute < 35


def extend_history(session: Session, dataset: dict[str, Any], now: datetime) -> None:
    """Fill the history up to ``now``: a month on the first call, then what is missing."""
    at = as_naive_utc(as_utc(now)).replace(microsecond=0)
    macs = [row["mac_address"] for row in dataset.get("devices", []) if row.get("ip_address")][:10]
    access_points = [row["mac_address"] for row in dataset.get("devices", []) if row.get("device_type") == "wifi_ap"][
        :3
    ]
    last = session.query(func.max(LineSample.at)).filter(LineSample.router == DEMO_ROUTER).scalar()
    if not macs or (last is not None and at - last < timedelta(seconds=60)):
        return
    first = last is None
    start = max(last, at - _HISTORY) if last is not None else at - _HISTORY
    moments = []
    moment = start + _LINE_STEP
    while moment < at:
        moments.append(moment)
        moment += _LINE_STEP
    moments.append(at)
    epoch = _EPOCH
    for moment in moments:
        line = _line(moment, int((moment - epoch).total_seconds()))
        if at - moment <= timedelta(days=1):
            _mesh(line, moment, macs[6:])
        if moment == at:
            line.wifi_sample_count = min(len(macs), 6)
        session.add(line)
    _wifi(session, macs[:6], start, at)
    _radios(session, access_points, at)
    for device in session.query(Device).filter(Device.mac_address.in_(macs[:4])):
        device.probe_signal_dbm = _random("probe", device.mac_address, at).randint(-88, -39)
        device.probe_signal_at = at
    _pings(session, macs, start, at)
    _router_latency(session, macs[:6], start, at)
    _scans(session, start, at)
    _traffic(session, macs, start, at)
    if first:
        _periods(session, macs, at)
        _rotating_bluetooth(session, at)


def _mesh(line: LineSample, at: datetime, wired: list[str]) -> None:
    ports = {}
    clients: dict[str, str | None] = {}
    for index, node in enumerate(_NODES):
        speeds = (1000, 1000, 100 if index == 0 else 0)
        if index == 1 and at.hour % 4 == 1:
            speeds = (1000, 100, 0)
        for number, speed in enumerate(speeds):
            port = f"LAN {number}" if number else "WAN 0"
            link: dict[str, Any] = {
                "node": node,
                "port": port,
                "up": bool(speed),
                "speed_mbps": speed,
                "max_mbps": 1000 if number else 2500,
            }
            client = index if number == 1 else 3
            if number and speed and client < len(wired):
                link["client_macs"] = [wired[client]]
                clients[wired[client]] = node
            ports[f"{node}/{port}"] = link
    line.ethernet_ports = ports
    line.wired_clients = clients


def _line(at: datetime, seconds: int) -> LineSample:
    chance = _random("line", at)
    busy = _activity(at)
    down = int(busy * chance.uniform(0.3e6, 9.3e6))
    up = int(busy * chance.uniform(0.1e6, 1.7e6))
    realtime, high, low = int(up * 0.18), int(up * chance.uniform(0, 0.08)), int(up * chance.uniform(0.02, 0.2))
    drop = 2500 if at.toordinal() % 9 == 4 else 0
    resyncs = ((at - timedelta(hours=3, minutes=35)).toordinal() - 2) // 6  # each outage ends in a resync
    line = LineSample(
        router=DEMO_ROUTER,
        at=at,
        online=not _outage(at),
        dsl_up=not _outage(at),
        firmware="DemoOS 1.0",
        wan_type="DHCP",
        cpu_percent=round(8 + busy * chance.uniform(10, 65), 1),
        memory_percent=round(42 + busy * chance.uniform(4, 17), 1),
        mesh_online=len(_NODES),
        mesh_total=len(_NODES),
        uptime=seconds,
    )
    if not line.online:
        return line
    line.rate_down_kbit = 100_000 - drop
    line.rate_up_kbit = 40_000
    line.rate_max_down_kbit = int(112_000 + chance.uniform(-1500, 1500))
    line.rate_max_up_kbit = int(43_500 + chance.uniform(-600, 600))
    line.margin_down_db = round(9 - 2.5 * busy + chance.uniform(-0.4, 0.4), 1)
    line.margin_up_db = round(8 - busy + chance.uniform(-0.3, 0.3), 1)
    line.attenuation_down_db = 14.0
    line.attenuation_up_db = 11.0
    line.crc_errors = seconds // 1700
    line.crc_exchange = seconds // 4100
    line.fec_errors = seconds // 13
    line.fec_exchange = seconds // 21
    line.errored_seconds = seconds // 5200
    line.severe_seconds = seconds // 61000
    line.retrains = resyncs
    line.connection_uptime = seconds % (6 * 86400)
    line.used_down_bps = down
    line.used_up_bps = up
    line.prio_realtime_bps = realtime
    line.prio_high_bps = high
    line.prio_default_bps = up - realtime - high - low
    line.prio_low_bps = low
    return line


def _wifi(session: Session, macs: list[str], start: datetime, at: datetime) -> None:
    newest = session.query(func.max(WifiSample.at)).filter(WifiSample.router == DEMO_ROUTER).scalar()
    seen = max(newest or start, at - _WIFI_HISTORY)
    while seen < at:
        seen = min(seen + _WIFI_STEP, at)
        for index, mac in enumerate(macs):
            chance = _random("wifi", mac, seen)
            # Two devices move around the home: another access point in the evening, and now and then.
            roam = (seen.hour >= 18) + (chance.random() < 0.03) if index in (1, 4) else 0
            signal = int(-44 - 6 * index + chance.uniform(-4, 4))
            speed = max(24_000, int((1_100_000 - 170_000 * index) * chance.uniform(0.75, 1)))
            sample = WifiSample(
                mac_address=mac,
                router=DEMO_ROUTER,
                at=seen,
                signal_dbm=signal,
                strength_percent=max(5, min(100, 2 * (signal + 100))),
                band=("6 GHz", "5 GHz", "2.4 GHz")[(index + roam) % 3],
                speed_down_kbit=speed,
                speed_up_kbit=int(speed * 0.6),
                via=_NODES[(index + roam) % len(_NODES)],
                ssid="DemoNet",
                connected_seconds=900 + index * 913 + int((seen - _EPOCH).total_seconds()) % 86400,
                **_DEMO_WIFI[index % len(_DEMO_WIFI)],
            )
            session.add(sample)


_RADIOS = (
    # band, channel, width, standards, security, features, streams
    ("2.4", 6, 20, "b/g/n/ax", "WPA2/WPA3", "11k,11v", 2),
    ("5", 100, 80, "a/n/ac/ax/be", "WPA3", "MLO,11k,11v", 2),
)


def _radios(session: Session, macs: list[str], at: datetime) -> None:
    """A day of what the demo access points' radios report: the first is the router's own, the others are scanned."""
    newest = session.query(func.max(AccessPointSample.at)).filter(AccessPointSample.mac_address.in_(macs)).scalar()
    seen = max(newest or at - _WIFI_HISTORY, at - _WIFI_HISTORY)
    while seen < at:
        seen = min(seen + _WIFI_STEP, at)
        for index, mac in enumerate(macs):
            for band, channel, width, standards, security, features, streams in _RADIOS:
                chance = _random("radio", mac, band, seen)
                moved = band == "2.4" and seen.hour >= 12  # the box found a quieter channel at noon
                session.add(
                    AccessPointSample(
                        mac_address=mac,
                        source="router" if index == 0 else "scan",
                        at=seen,
                        band=band,
                        channel=(11 if moved else channel) + index,
                        width_mhz=width,
                        standards=standards,
                        security=security,
                        features=features,
                        streams=streams,
                        signal_dbm=int(-50 - 9 * index - (12 if band == "2.4" else 0) + chance.uniform(-3, 3)),
                        noise_dbm=int(-96 + chance.uniform(-2, 6)),
                        utilization_percent=round(
                            min(95, 6 + 45 * _activity(seen) * (1.2 - 0.2 * index) + chance.uniform(0, 8))
                        ),
                        stations=max(0, round(2 + 5 * _activity(seen) + chance.uniform(-1, 1))),
                    )
                )


def _ping(chance: random.Random, index: int, at: datetime) -> float | None:
    """Wired devices answer in about a millisecond, Wi-Fi ones slower; busy evenings add delay and some loss."""
    busy = _activity(at)
    wifi = index < 6
    if chance.random() < (0.002 + 0.06 * busy**4 * (index + 1) / 6 if wifi else 0.001) or (_outage(at) and index == 2):
        return None
    base = 3 + 2.5 * index if wifi else 0.4
    return round(base * chance.uniform(0.7, 1.3) + (chance.expovariate(1 / (25 * busy)) if wifi else 0), 2)


def _router_latency(session: Session, macs: list[str], start: datetime, at: datetime) -> None:
    """The router's own measurement every 5 minutes for the last week, about 1000 times the ping time in ms."""
    newest = session.query(func.max(RouterLatencySample.at)).filter(RouterLatencySample.router == DEMO_ROUTER).scalar()
    moment = max(newest + timedelta(minutes=5) if newest else start, at - _WIFI_HISTORY)
    rows = []
    while moment <= at:
        for index, mac in enumerate(macs):
            rtt = _ping(_random("router-latency", mac, moment), index, moment)
            if rtt is not None:
                rows.append({"mac_address": mac, "at": moment, "router": DEMO_ROUTER, "raw": int(rtt * 1000)})
        moment += timedelta(minutes=5)
    if rows:
        session.execute(insert(RouterLatencySample), rows)


def _ping_row(mac: str, index: int, at: datetime, seconds: int) -> dict[str, Any]:
    """One ping a minute through the interval, as the collector would; an hour is drawn from 12 of them, times 5."""
    chance = _random("ping", mac, at, seconds)
    every = 5 if seconds > pings.FINE else 1
    times = [_ping(chance, index, at + timedelta(minutes=minute)) for minute in range(0, seconds // 60, every)]
    replied = [rtt for rtt in times if rtt is not None]
    return {
        "mac_address": mac,
        "seconds": seconds,
        "at": at,
        "attempts": len(times) * every,
        "replies": len(replied) * every,
        "rtt_count": len(replied) * every,
        "rtt_sum_ms": sum(replied) * every,
        "rtt_max_ms": max(replied, default=None),
    }


def _pings(session: Session, macs: list[str], start: datetime, at: datetime) -> None:
    """Hourly rows for the part older than a week and 5-minute rows after it, as after merging."""
    newest = session.query(func.max(PingSample.at)).filter(PingSample.mac_address.in_(macs)).scalar()
    begin = max(pings.interval_start(start, pings.FINE), newest + timedelta(seconds=pings.FINE) if newest else start)
    week = pings.interval_start(at - pings.FINE_FOR, pings.COARSE)
    hour = pings.interval_start(begin, pings.COARSE)
    moment = (hour if hour == begin else hour + timedelta(hours=1)) if begin < week else begin
    rows = []
    while moment < week:
        rows += [_ping_row(mac, index, moment, pings.COARSE) for index, mac in enumerate(macs)]
        moment += timedelta(hours=1)
    moment = max(moment, pings.interval_start(begin, pings.FINE))
    while moment + timedelta(seconds=pings.FINE) <= at:
        rows += [_ping_row(mac, index, moment, pings.FINE) for index, mac in enumerate(macs)]
        moment += timedelta(seconds=pings.FINE)
    if rows:
        session.execute(insert(PingSample), rows)
    pings.compact(session, at)


# Two pairs of earbuds that change their random address every 15 minutes: one close by, one in the next room.
ROTATING_NAME = "Demo Buds"
ROTATING_STEPS = 8
ROTATING_METADATA = {
    "address_type": "random",
    "companies": ["Apple, Inc. (0x004C)"],
    "kinds": ["Apple: AirPods or Beats pairing (0x07)", "Apple: Nearby info (0x10)"],
    "tx_power": 4,
}


def rotating_macs(pair: int) -> list[str]:
    """The synthetic addresses of one pair of earbuds, oldest first."""
    return [f"02:B1:E0:{pair:02X}:00:{step:02X}" for step in range(ROTATING_STEPS)]


def _rotating_bluetooth(session: Session, at: datetime) -> None:
    for pair, signal in ((0, -58.0), (1, -81.0)):
        for step, mac in enumerate(rotating_macs(pair)):
            ends = at - timedelta(minutes=16 * (ROTATING_STEPS - 1 - step) + 2 * pair)
            chance = _random("rotating", mac)
            reading = round(signal + chance.uniform(-3, 3), 1)
            session.add(
                Device(
                    mac_address=mac,
                    device_type="bluetooth",
                    device_name=ROTATING_NAME,
                    ble_metadata={**ROTATING_METADATA, "at": ends.isoformat()},
                    created_at=ends - timedelta(minutes=15),
                    updated_at=ends,
                )
            )
            session.add(
                VisibilityWindow(
                    mac_address=mac,
                    first_seen=ends - timedelta(minutes=15),
                    last_seen=ends,
                    signal_strength_dbm=reading,
                    min_signal_dbm=reading - 4,
                    max_signal_dbm=reading + 3,
                    scan_count=15,
                )
            )


def _scans(session: Session, start: datetime, at: datetime) -> None:
    """A scan every 5 minutes for the last week: slower when busy, Bluetooth failing now and then."""
    newest = session.query(func.max(ScanSample.at)).scalar()
    moment = max(newest + timedelta(minutes=5) if newest else start, at - _WIFI_HISTORY)
    rows = []
    while moment <= at:
        chance = _random("scan", moment)
        busy = _activity(moment)
        failures = {}
        if moment.toordinal() % 3 == 1 and 13 <= moment.hour < 15:
            failures["Bluetooth"] = "Bluetooth adapter not available (simulated)"
        if _outage(moment):
            failures[f"Router {DEMO_ROUTER}"] = "Router not reachable (simulated)"
        if chance.random() < 0.01:
            failures["SSDP"] = "No discovery protocol started (simulated)"
        rows.append(
            {
                "at": moment,
                "duration_seconds": round(6 + 5 * busy + chance.expovariate(1 / 1.5) + (8 if failures else 0), 2),
                "wifi": int(14 + 6 * busy + chance.randint(-2, 2)),
                "bluetooth": 0 if "Bluetooth" in failures else int(6 + 14 * busy + chance.randint(-3, 3)),
                "network": int(25 + 8 * busy + chance.randint(-2, 2)),
                "failures": failures or None,
            }
        )
        moment += timedelta(minutes=5)
    if rows:
        session.execute(insert(ScanSample), rows)


def _traffic(session: Session, macs: list[str], start: datetime, at: datetime) -> None:
    totals: dict[tuple[str, datetime], list[int]] = {}
    for hour, seconds in spread_over_hours(int((at - start).total_seconds()), start, at).items():
        for index, mac in enumerate(macs):
            busy = _activity(hour) * _random("traffic", mac, hour).uniform(0.1, 1.5) * seconds / 3600
            down, up = int(busy * 1.2e9 / (index + 1) ** 1.4), int(busy * 1.6e8 / (index + 1))
            for subject in (mac, TOTAL):
                entry = totals.setdefault((subject, hour), [0, 0])
                entry[0] += down
                entry[1] += up
    since = start.replace(minute=0, second=0)
    existing = session.query(TrafficHour).filter(TrafficHour.router == DEMO_ROUTER, TrafficHour.hour >= since)
    rows = {(row.subject, row.hour): row for row in existing}
    for (subject, hour), (down, up) in totals.items():
        if row := rows.get((subject, hour)):
            row.down_bytes += down
            row.up_bytes += up
        else:
            session.add(TrafficHour(router=DEMO_ROUTER, subject=subject, hour=hour, down_bytes=down, up_bytes=up))


def _periods(session: Session, macs: list[str], at: datetime) -> None:
    def add(mac: str, kind: str, start: datetime, end: datetime | None) -> None:
        session.add(PriorityPeriod(router=DEMO_ROUTER, mac_address=mac, kind=kind, start=start, end=end))

    add(macs[0], "rule", at - _HISTORY, None)
    for index, mac in enumerate(macs[1:4]):
        for day in range(30):
            chance = _random("priority", mac, (at - timedelta(days=day)).date())
            if chance.random() < 0.3:
                continue
            begins = at - timedelta(days=day, hours=2 + 5 * index + chance.random())
            add(mac, "active", begins, begins + timedelta(minutes=20 + 90 * chance.random()))
    if len(macs) > 4:
        add(macs[4], "active", at - timedelta(minutes=25), None)
