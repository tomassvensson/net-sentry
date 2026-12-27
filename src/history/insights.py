"""Statistics across devices for the statistics page: presence, connection quality, Wi-Fi, traffic, scans.

Everything is computed from history already stored: visibility windows, router Wi-Fi samples, ping rows,
hourly traffic and scan cycles. Weekly heatmaps and per-day counts use the browser's time zone.
"""

import math
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime, timedelta, tzinfo
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy.orm import Session

from src.history.pings import FINE, interval_start
from src.history.queries import step_seconds
from src.history.record import TOTAL
from src.models import (
    AccessPointSample,
    Device,
    EventState,
    PingSample,
    ScanSample,
    TrafficCounter,
    TrafficHour,
    VisibilityWindow,
    WifiSample,
)
from src.oui_lookup import mac_label
from src.presence_calendar import as_naive_utc, as_utc, collector_coverage, collector_intervals
from src.routers.stations import wifi_generation

# Device types grouped as the charts show them.
KINDS = {"lan": "Network (LAN)", "wifi": "Wi-Fi clients", "ap": "Wi-Fi networks", "bluetooth": "Bluetooth"}
_HEAT_MIN = timedelta(days=7)
_SPAN_GAP = timedelta(minutes=15)  # router Wi-Fi samples are 5 minutes apart: a longer silence ends a span
_MAX_ROAMING_ROWS = 40
_MIN_ATTEMPTS = 10  # fewer pings tell nothing about a connection
_LISTED = 20
_TOP_TALKERS = 5


def kind_of(device_type: str | None) -> str:
    """The chart group of a device type."""
    if device_type == "wifi_ap":
        return "ap"
    if device_type in ("wifi", "wifi_client"):
        return "wifi"
    if device_type == "bluetooth":
        return "bluetooth"
    return "lan"


def zone(name: str | None) -> tzinfo:
    """The browser's time zone; UTC when unknown."""
    try:
        return ZoneInfo(name) if name else UTC
    except (ZoneInfoNotFoundError, ValueError):
        return UTC


class _Grid:
    """Equal buckets from ``start`` to ``end``, as the charts get them."""

    def __init__(self, start: datetime, end: datetime, step: int) -> None:
        self.step = step
        self.first = int(start.replace(tzinfo=UTC).timestamp()) // step * step
        last = int(end.replace(tzinfo=UTC).timestamp())
        self.seconds = list(range(self.first, last + 1, step))
        self.start, self.end = start, end

    @property
    def times(self) -> list[str]:
        return [datetime.fromtimestamp(second, UTC).isoformat() for second in self.seconds]

    def index(self, at: datetime) -> int:
        return (int(at.replace(tzinfo=UTC).timestamp()) - self.first) // self.step

    def span(self, since: datetime, until: datetime) -> range:
        """Buckets touched by ``[since, until]``, clipped to the grid."""
        low = max(0, self.index(max(since, self.start)))
        high = min(len(self.seconds) - 1, self.index(min(until, self.end)))
        return range(low, high + 1)


def _window(hours: int, now: datetime) -> tuple[datetime, datetime]:
    end = as_naive_utc(as_utc(now))
    return end - timedelta(hours=hours), end


def _watched(session: Session, grid: _Grid, now: datetime) -> list[bool]:
    """Whether the collector ran during each bucket."""
    covered = [False] * len(grid.seconds)
    for since, until in collector_coverage(collector_intervals(session, grid.start), now):
        for index in grid.span(as_naive_utc(since), as_naive_utc(until)):
            covered[index] = True
    return covered


def _seen_sets(session: Session, grid: _Grid) -> dict[str, list[set[str]]]:
    """The devices seen in each bucket, by kind; records merged into another device are left out."""
    seen: dict[str, list[set[str]]] = {kind: [set() for _ in grid.seconds] for kind in KINDS}
    windows = (
        session.query(
            VisibilityWindow.mac_address, VisibilityWindow.first_seen, VisibilityWindow.last_seen, Device.device_type
        )
        .join(Device, Device.mac_address == VisibilityWindow.mac_address)
        .filter(
            Device.merged_into.is_(None),
            VisibilityWindow.last_seen >= grid.start,
            VisibilityWindow.first_seen <= grid.end,
        )
    )
    for mac, since, until, device_type in windows:
        buckets = seen[kind_of(device_type)]
        for index in grid.span(since, until):
            buckets[index].add(mac)
    return seen


def presence(session: Session, hours: int, now: datetime, tz: tzinfo) -> dict[str, Any]:
    """Devices seen over time by kind, Bluetooth devices per day, and the weekly heatmap of devices seen."""
    start, end = _window(hours, now)
    grid = _Grid(start, end, step_seconds(timedelta(hours=hours), 900))
    seen = _seen_sets(session, grid)
    watched = _watched(session, grid, now)
    series = {
        kind: [len(found) if watched[i] or found else None for i, found in enumerate(buckets)]
        for kind, buckets in seen.items()
    }

    # Different Bluetooth devices per local day.
    days: dict[str, set[str]] = defaultdict(set)
    first_day = start.replace(tzinfo=UTC).astimezone(tz).date()
    for index, found in enumerate(seen["bluetooth"]):
        day = datetime.fromtimestamp(grid.seconds[index], UTC).astimezone(tz).date()
        if day >= first_day:
            days[day.isoformat()].update(found)
    ble_days = sorted(days)

    heat_start = min(start, end - _HEAT_MIN)
    hourly = _Grid(heat_start, end, 3600)
    heat_seen = _seen_sets(session, hourly)
    heat_watched = _watched(session, hourly, now)
    heat = {
        kind: _fold(hourly, [len(found) for found in buckets], heat_watched, tz) for kind, buckets in heat_seen.items()
    }
    every = [len(set().union(*(heat_seen[kind][i] for kind in KINDS))) for i in range(len(hourly.seconds))]
    heat["all"] = _fold(hourly, every, heat_watched, tz)
    return {
        "step_seconds": grid.step,
        "times": grid.times,
        "kinds": KINDS,
        "series": series,
        "offline": [not on for on in watched],
        "bluetooth_days": {"days": ble_days, "devices": [len(days[day]) for day in ble_days]},
        "heatmap": {"days": (end - heat_start).days, "values": heat},
    }


def signal_density(
    session: Session, hours: int, now: datetime, smoothing_db: int = 3, per_db: int = 5
) -> dict[str, Any]:
    """How many devices were heard at each signal strength, as a kernel density estimate.

    A device counts once, at its average signal in the period (weighted by scans), and adds a Gaussian curve
    there with standard deviation ``smoothing_db``, so devices with nearly the same signal add up to one peak.
    Heights are devices per ``per_db`` dB. Without smoothing this is a plain histogram with bins that wide.
    Records merged into another device are left out, as are devices without a signal reading.
    """
    start, end = _window(hours, now)
    windows = (
        session.query(
            VisibilityWindow.mac_address,
            VisibilityWindow.signal_strength_dbm,
            VisibilityWindow.scan_count,
            Device.device_type,
        )
        .join(Device, Device.mac_address == VisibilityWindow.mac_address)
        .filter(
            Device.merged_into.is_(None),
            VisibilityWindow.signal_strength_dbm < 0,
            VisibilityWindow.last_seen >= start,
            VisibilityWindow.first_seen <= end,
        )
    )
    totals: dict[tuple[str, str], list[float]] = defaultdict(lambda: [0.0, 0])
    for mac, signal, scans, device_type in windows.yield_per(5000):
        if signal is None:  # filtered above; for the type checker
            continue
        entry = totals[kind_of(device_type), mac]
        entry[0] += signal * max(scans, 1)
        entry[1] += max(scans, 1)
    devices: dict[str, list[float]] = defaultdict(list)
    for (kind, _), (total, weight) in totals.items():
        devices[kind].append(total / weight)
    every = [signal for found in devices.values() for signal in found]
    levels: list[int] = []
    if every and smoothing_db:
        reach = 3 * smoothing_db
        levels = list(range(math.floor(min(every) - reach), math.ceil(max(every) + reach) + 1))
    elif every:
        levels = list(range(math.floor(min(every) / per_db) * per_db, (math.floor(max(every) / per_db) + 1) * per_db))

    def curve(signals: list[float]) -> list[float]:
        if not smoothing_db:
            counted = Counter(math.floor(s / per_db) for s in signals)
            return [counted[level // per_db] for level in levels]
        scale = per_db / (smoothing_db * math.sqrt(2 * math.pi))
        return [
            round(scale * sum(math.exp(-(((level - s) / smoothing_db) ** 2) / 2) for s in signals), 3)
            for level in levels
        ]

    groups = [("all", "All", every), *((kind, KINDS[kind], devices[kind]) for kind in KINDS if devices.get(kind))]
    return {
        "signals": levels,
        "series": [
            {"kind": kind, "name": name, "devices": len(found), "values": curve(found)}
            for kind, name, found in groups
            if found
        ],
        "smoothing_db": smoothing_db,
        "per_db": per_db,
    }


def _fold(grid: _Grid, values: Sequence[float], use: Iterable[bool], tz: tzinfo) -> list[list[float | None]]:
    """Average of hourly values per local weekday (Monday first) and hour, over the hours to use."""
    sums = [[0.0] * 24 for _ in range(7)]
    counts = [[0] * 24 for _ in range(7)]
    for second, value, keep in zip(grid.seconds, values, use, strict=True):
        if not keep:
            continue
        local = datetime.fromtimestamp(second, UTC).astimezone(tz)
        sums[local.weekday()][local.hour] += value
        counts[local.weekday()][local.hour] += 1
    return [
        [round(s / n, 1) if n else None for s, n in zip(day, num, strict=True)]
        for day, num in zip(sums, counts, strict=True)
    ]


def _names(session: Session, macs: Iterable[str], hints: dict[str, str] | None = None) -> dict[str, str]:
    wanted = list(set(macs))
    found: dict[str, str] = {}
    for start in range(0, len(wanted), 500):
        rows = session.query(
            Device.mac_address, Device.device_name, Device.hostname, Device.ssid, Device.label, Device.vendor
        )
        for mac, name, host, ssid, label, vendor in rows.filter(Device.mac_address.in_(wanted[start : start + 500])):
            found[mac] = mac_label(mac, label or name or host or ssid or (hints or {}).get(mac), vendor) or mac
    for mac in set(wanted) - found.keys():
        found[mac] = mac_label(mac, (hints or {}).get(mac)) or mac
    return found


def _signal_vs_speed(
    session: Session, hours: int, now: datetime, mac: str | None
) -> tuple[set[str], list[dict[str, Any]]]:
    """Devices with both readings, and the points of router-reported signal against link rate towards the device.

    All devices: one point per device and 2 dB of signal, with the average rate. One device: one point per
    signal value and 10 Mbit/s of rate, so that months of readings stay a chart a browser can draw.
    """
    start, end = _window(hours, now)
    readings = session.query(WifiSample.mac_address, WifiSample.signal_dbm, WifiSample.speed_down_kbit).filter(
        WifiSample.at >= start,
        WifiSample.at <= end,
        WifiSample.signal_dbm.is_not(None),
        WifiSample.speed_down_kbit > 0,
    )
    with_data = {device for (device,) in readings.with_entities(WifiSample.mac_address).distinct()}
    if mac:
        readings = readings.filter(WifiSample.mac_address == mac)
    bins: dict[tuple[str, int, int], list[int]] = defaultdict(lambda: [0, 0])
    for device, signal, speed in readings.yield_per(5000):
        if signal is None or speed is None:  # filtered above; for the type checker
            continue
        key = (device, signal, round(speed / 10_000)) if mac else (device, signal // 2 * 2 + 1, 0)
        entry = bins[key]
        entry[0] += speed
        entry[1] += 1
    points = [
        {"mac_address": device, "signal": signal, "speed_kbit": round(total / count), "count": count}
        for (device, signal, _), (total, count) in sorted(bins.items())
    ]
    return with_data, points


def signal_vs_ping(session: Session, hours: int, now: datetime, mac: str | None) -> dict[str, Any]:
    """Router-reported Wi-Fi signal against ping time and loss in the same 5 minutes, and against link rate.

    All devices: one point per device and 2 dB of signal. One device: one point per 5 minutes. Ping rows are
    merged into hours after a week, so at most the last week counts for pings; link rates cover the whole period.
    """
    speed_devices, speeds = _signal_vs_speed(session, hours, now, mac)
    start, end = _window(min(hours, 168), now)
    signals: dict[tuple[str, datetime], list[int]] = defaultdict(list)
    samples = session.query(WifiSample.mac_address, WifiSample.at, WifiSample.signal_dbm).filter(
        WifiSample.at >= start, WifiSample.at <= end, WifiSample.signal_dbm.is_not(None)
    )
    for device, at, reading in samples:
        if reading is not None:
            signals[device, interval_start(at, FINE)].append(reading)
    pings = session.query(
        PingSample.mac_address,
        PingSample.at,
        PingSample.attempts,
        PingSample.replies,
        PingSample.rtt_count,
        PingSample.rtt_sum_ms,
    ).filter(PingSample.seconds == FINE, PingSample.at >= start, PingSample.at <= end)
    pairs: list[tuple[str, float, int, int, int, float]] = []
    for device, at, attempts, replies, timed, total in pings:
        if (found := signals.get((device, at))) and attempts:
            pairs.append((device, sum(found) / len(found), attempts, replies, timed, total))
    # The list of devices to choose from stays complete while one of them is chosen.
    with_data = speed_devices | {device for device, *_ in pairs}
    if mac:
        pairs = [pair for pair in pairs if pair[0] == mac]
    names = _names(session, with_data)
    points: list[dict[str, Any]]
    if mac:
        points = [
            {
                "signal": round(signal, 1),
                "rtt": round(total / timed, 2) if timed else None,
                "loss": _loss(attempts, replies),
                "count": 1,
            }
            for _, signal, attempts, replies, timed, total in pairs
        ]
    else:
        bins: dict[tuple[str, int], list[Any]] = defaultdict(lambda: [0, 0, 0, 0.0, 0])
        for device, signal, attempts, replies, timed, total in pairs:
            entry = bins[device, int(signal // 2 * 2)]
            entry[0] += attempts
            entry[1] += replies
            entry[2] += timed
            entry[3] += total
            entry[4] += 1
        points = [
            {
                "signal": level + 1,
                "rtt": round(total / timed, 2) if timed else None,
                "loss": _loss(attempts, replies),
                "count": count,
                "name": names.get(device, device),
            }
            for (device, level), (attempts, replies, timed, total, count) in sorted(bins.items())
        ]
    return {
        "devices": sorted(
            ({"mac_address": m, "name": names.get(m, m)} for m in with_data), key=lambda d: d["name"].lower()
        ),
        "points": points,
        "speeds": [{**point, "name": names[point["mac_address"]]} for point in speeds],
        "hours": int((end - start).total_seconds() // 3600),
    }


def _loss(attempts: int, replies: int) -> float | None:
    return round(100 * max(0, attempts - replies) / attempts, 1) if attempts else None


def connections(session: Session, hours: int, now: datetime) -> dict[str, Any]:
    """Devices with the most packet loss and the slowest replies in the period."""
    start, end = _window(hours, now)
    totals: dict[str, list[float]] = defaultdict(lambda: [0, 0, 0, 0.0, 0.0])
    rows = session.query(
        PingSample.mac_address,
        PingSample.attempts,
        PingSample.replies,
        PingSample.rtt_count,
        PingSample.rtt_sum_ms,
        PingSample.rtt_max_ms,
    ).filter(PingSample.at >= start, PingSample.at <= end)
    for mac, attempts, replies, timed, total, highest in rows:
        entry = totals[mac]
        entry[0] += attempts
        entry[1] += replies
        entry[2] += timed
        entry[3] += total
        entry[4] = max(entry[4], highest or 0.0)
    devices = {
        row.mac_address: row
        for row in session.query(Device.mac_address, Device.merged_into, Device.device_type).filter(
            Device.mac_address.in_(list(totals)[:5000])
        )
    }
    names = _names(session, totals)
    listed: list[dict[str, Any]] = [
        {
            "mac_address": mac,
            "name": names.get(mac, mac),
            "attempts": int(attempts),
            "loss_percent": _loss(int(attempts), int(replies)),
            "rtt_ms": round(total / timed, 2) if timed else None,
            "rtt_max_ms": round(highest, 2) if timed else None,
        }
        for mac, (attempts, replies, timed, total, highest) in totals.items()
        if attempts >= _MIN_ATTEMPTS and mac in devices and devices[mac].merged_into is None
    ]
    lossy = sorted((d for d in listed if d["loss_percent"]), key=lambda d: (-d["loss_percent"], d["name"].lower()))
    slow = sorted((d for d in listed if d["rtt_ms"] is not None), key=lambda d: (-d["rtt_ms"], d["name"].lower()))
    return {"loss": lossy[:_LISTED], "slow": slow[:_LISTED], "measured": len(listed), "min_attempts": _MIN_ATTEMPTS}


def roaming(session: Session, hours: int, now: datetime) -> dict[str, Any]:
    """Which access point and band each Wi-Fi device used over time, and clients per access point and band."""
    start, end = _window(hours, now)
    grid = _Grid(start, end, step_seconds(timedelta(hours=hours), 900))
    import json

    aliases = {}
    for subject, raw in session.query(EventState.subject, EventState.data).filter(EventState.subject.like("mesh|%")):
        label, _, mac = subject.removeprefix("mesh|").rpartition("|")
        if name := json.loads(raw).get("name"):
            aliases[label, mac.upper()] = name
    rows = (
        session.query(WifiSample.mac_address, WifiSample.at, WifiSample.via, WifiSample.band, WifiSample.router)
        .filter(WifiSample.at >= start, WifiSample.at <= end)
        .order_by(WifiSample.mac_address, WifiSample.at)
    )
    per_node: dict[str, list[set[str]]] = defaultdict(lambda: [set() for _ in grid.seconds])
    per_band: dict[str, list[set[str]]] = defaultdict(lambda: [set() for _ in grid.seconds])
    spans: dict[str, list[list[Any]]] = defaultdict(list)
    switches: dict[str, int] = defaultdict(int)
    unknown = "Unknown access point"
    for mac, at, via, band, router in rows:
        node, radio = aliases.get((router, (via or "").upper()), via or unknown), _band(band)
        index = grid.index(at)
        if 0 <= index < len(grid.seconds):
            per_node[node][index].add(mac)
            per_band[radio][index].add(mac)
        own = spans[mac]
        if own and own[-1][2] == node and own[-1][3] == radio and at - own[-1][1] <= _SPAN_GAP:
            own[-1][1] = at
            continue
        if own and own[-1][2] != node and unknown not in (own[-1][2], node) and at - own[-1][1] <= _SPAN_GAP:
            switches[mac] += 1
        own.append([at, at + timedelta(minutes=5), node, radio])
    names = _names(session, spans)
    busiest = sorted(spans, key=lambda m: (-switches[m], -len(spans[m]), str(names.get(m, m)).lower()))
    nodes = sorted(per_node)
    bands = sorted(per_band, key=lambda name: (name == "Other", name))
    return {
        "start": as_utc(start).isoformat(),
        "end": as_utc(end).isoformat(),
        "nodes": nodes,
        "bands": bands,
        "devices": [
            {
                "mac_address": mac,
                "name": names.get(mac, mac),
                "switches": switches[mac],
                "spans": [
                    [as_utc(a).isoformat(), as_utc(max(b, a + timedelta(minutes=5))).isoformat(), node, radio]
                    for a, b, node, radio in spans[mac]
                ],
            }
            for mac in busiest[:_MAX_ROAMING_ROWS]
        ],
        "times": grid.times,
        "per_node": {node: [len(found) for found in per_node[node]] for node in nodes},
        "per_band": {band: [len(found) for found in per_band[band]] for band in bands},
    }


def _band(band: str | None) -> str:
    """The radio band; a Wi-Fi 7 device on several links counts with its first band."""
    text = (band or "").lower()
    for name in ("2.4", "5", "6"):
        if text.startswith(name):
            return f"{name} GHz"
    return "Other"


def traffic(session: Session, hours: int, now: datetime, tz: tzinfo) -> dict[str, Any]:
    """Internet traffic of the busiest devices per hour, and the weekly heatmap of all traffic."""
    start, end = _window(hours, now)
    since = start.replace(minute=0, second=0, microsecond=0)
    heat_since = min(since, end.replace(minute=0, second=0, microsecond=0) - _HEAT_MIN)
    grid = _Grid(heat_since, end, 3600)
    per_device: dict[str, list[int]] = defaultdict(lambda: [0] * len(grid.seconds))
    total = [0] * len(grid.seconds)
    has_total = [False] * len(grid.seconds)
    for subject, hour, down, up in session.query(
        TrafficHour.subject, TrafficHour.hour, TrafficHour.down_bytes, TrafficHour.up_bytes
    ).filter(TrafficHour.hour >= heat_since, TrafficHour.hour <= end):
        index = grid.index(hour)
        if not 0 <= index < len(grid.seconds):
            continue
        if subject == TOTAL:  # the router's own count, all routers added up
            total[index] += down + up
            has_total[index] = True
        else:
            per_device[subject][index] += down + up
    for index in range(len(grid.seconds)):
        if not has_total[index]:
            total[index] = sum(values[index] for values in per_device.values())
    first = max(0, grid.index(since))
    in_range = {mac: sum(values[first:]) for mac, values in per_device.items()}
    top = [mac for mac, amount in sorted(in_range.items(), key=lambda item: -item[1]) if amount][:_TOP_TALKERS]
    hints = {
        row.subject: row.name
        for row in session.query(TrafficCounter.subject, TrafficCounter.name).filter(TrafficCounter.subject.in_(top))
        if row.name
    }
    names = _names(session, top, hints)
    rest = [max(0, total[i] - sum(per_device[mac][i] for mac in top)) for i in range(first, len(grid.seconds))]
    measured = [bool(value) or has_total[i] for i, value in enumerate(total)]
    return {
        "hourly": {
            "times": grid.times[first:],
            "devices": [
                {"mac_address": mac, "name": names.get(mac, mac), "bytes": per_device[mac][first:]} for mac in top
            ],
            "other": rest,
        },
        "heatmap": {"days": (end - heat_since).days, "values": _fold(grid, total, measured, tz)},
    }


_NEARBY_FOR = timedelta(hours=1)
_BANDS = ("2.4", "5", "6")


def radios(session: Session, hours: int, now: datetime) -> dict[str, Any]:
    """How busy each band is over time, and what the networks around use: channels, widths and Wi-Fi generations.

    ``busy`` is the average channel utilization of the router's own radios per band; ``nearby`` counts the networks
    the scanner heard in the last hour per band and channel, and ``mine`` marks the channels the router uses.
    """
    start, end = _window(hours, now)
    grid = _Grid(start, end, step_seconds(timedelta(hours=hours), 900))
    busy: dict[str, list[list[int]]] = {band: [[] for _ in grid.seconds] for band in _BANDS}
    rows = session.query(AccessPointSample).filter(AccessPointSample.at >= start, AccessPointSample.at <= end)
    for row in rows.order_by(AccessPointSample.at):
        index = grid.index(row.at)
        if (
            row.source != "scan"
            and row.band in busy
            and row.utilization_percent is not None
            and 0 <= index < len(grid.seconds)
        ):
            busy[row.band][index].append(row.utilization_percent)
    newest: dict[str, AccessPointSample] = {}
    for row in (
        session.query(AccessPointSample)
        .filter(AccessPointSample.at >= end - _NEARBY_FOR, AccessPointSample.at <= end)
        .order_by(AccessPointSample.at)
    ):
        newest[f"{row.source == 'scan'}{row.mac_address}{row.band}"] = row
    per_channel: dict[tuple[str, int], int] = defaultdict(int)
    mine: set[tuple[str, int]] = set()
    widths: dict[str, int] = defaultdict(int)
    generations: dict[str, int] = defaultdict(int)
    for row in newest.values():
        if row.band and row.channel:
            if row.source == "scan":
                per_channel[(row.band, row.channel)] += 1
                widths[f"{row.width_mhz} MHz" if row.width_mhz else "unknown"] += 1
                generation = wifi_generation(row.standards)
                generations[f"Wi-Fi {generation}" if generation else "older or unknown"] += 1
            else:
                mine.add((row.band, row.channel))
    channels = sorted({channel for _, channel in per_channel} | {channel for _, channel in mine})
    return {
        "times": grid.times,
        "offline": [False] * len(grid.seconds),
        "busy": {
            band: [round(sum(v) / len(v)) if v else None for v in values]
            for band, values in busy.items()
            if any(values)
        },
        "nearby": {
            "bands": [band for band in _BANDS if any(b == band for b, _ in [*per_channel, *mine])],
            "channels": channels,
            "counts": {f"{band}:{channel}": count for (band, channel), count in per_channel.items()},
            "mine": [f"{band}:{channel}" for band, channel in sorted(mine)],
            "total": sum(per_channel.values()),
            "widths": dict(sorted(widths.items())),
            "generations": dict(sorted(generations.items())),
        },
    }


def scanner(session: Session, hours: int, now: datetime) -> dict[str, Any]:
    """Scan duration, results and failed scanners over time, and how much of the period the collector ran."""
    start, end = _window(hours, now)
    grid = _Grid(start, end, step_seconds(timedelta(hours=hours), 900))
    durations: list[list[float]] = [[] for _ in grid.seconds]
    found: dict[str, list[list[int]]] = {key: [[] for _ in grid.seconds] for key in ("wifi", "bluetooth", "network")}
    failures: dict[str, list[int]] = defaultdict(lambda: [0] * len(grid.seconds))
    reasons: dict[str, tuple[datetime, str, int]] = {}
    scans = failed_cycles = 0
    rows = session.query(ScanSample).filter(ScanSample.at >= start, ScanSample.at <= end).order_by(ScanSample.at)
    for row in rows:
        index = grid.index(row.at)
        if not 0 <= index < len(grid.seconds):
            continue
        scans += 1
        failed_cycles += int(bool(row.failures))
        durations[index].append(row.duration_seconds)
        for key in found:
            found[key][index].append(getattr(row, key))
        for name, reason in (row.failures or {}).items():
            failures[name][index] += 1
            reasons[name] = (row.at, reason, reasons.get(name, (row.at, "", 0))[2] + 1)
    watched = _watched(session, grid, now)
    covered = sum(watched)
    return {
        "times": grid.times,
        "offline": [not on for on in watched],
        "scans": scans,
        "failed_cycles": failed_cycles,
        "coverage_percent": round(100 * covered / len(watched), 1) if watched else None,
        "duration": {
            "mean": [round(sum(d) / len(d), 1) if d else None for d in durations],
            "max": [round(max(d), 1) if d else None for d in durations],
        },
        "found": {key: [round(sum(v) / len(v), 1) if v else None for v in values] for key, values in found.items()},
        "failures": dict(sorted(failures.items())),
        "failed_scanners": [
            {"scanner": name, "count": count, "last": as_utc(at).isoformat(), "reason": reason}
            for name, (at, reason, count) in sorted(reasons.items(), key=lambda item: -item[1][2])
        ],
    }
