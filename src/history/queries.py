"""Router history prepared for the charts."""

import itertools
from collections import defaultdict
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from src import firmware
from src.events.store import table_name
from src.history.record import TOTAL
from src.models import (
    AccessPointSample,
    Device,
    LineSample,
    PingSample,
    PriorityPeriod,
    RouterLatencySample,
    TrafficCounter,
    TrafficHour,
    WifiSample,
)
from src.oui_lookup import mac_label
from src.presence_calendar import as_naive_utc, as_utc
from src.routers.stations import wifi_generation

RANGES = (6, 24, 168, 720, 2160)  # hours
CURRENT_FOR = timedelta(minutes=15)
_STEPS = (300, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400)
_MAX_POINTS = 360
# A longer silence between two samples means nobody was watching, so it is neither online nor offline.
_NOT_WATCHING_AFTER = timedelta(minutes=10)
_MAX_LISTED = 100

_LOWEST = ("rate_down_kbit", "rate_up_kbit", "margin_down_db", "margin_up_db")  # shows the dips
_AVERAGE = (
    "rate_max_down_kbit",
    "rate_max_up_kbit",
    "attenuation_down_db",
    "attenuation_up_db",
    "used_down_bps",
    "used_up_bps",
    "cpu_percent",
    "memory_percent",
)
_COUNTED = ("crc_errors", "crc_exchange", "fec_errors", "fec_exchange", "errored_seconds", "severe_seconds")


def step_seconds(span: timedelta, minimum: int = 300) -> int:
    """The bucket width that keeps a chart at no more than about 360 points."""
    wanted = max(minimum, span.total_seconds() / _MAX_POINTS)
    return next((step for step in _STEPS if step >= wanted), _STEPS[-1])


def _iso(value: datetime) -> str:
    return as_utc(value).isoformat()


def _buckets(start: datetime, end: datetime, step: int) -> tuple[int, list[str]]:
    first = int(start.replace(tzinfo=UTC).timestamp()) // step * step
    last = int(end.replace(tzinfo=UTC).timestamp())
    return first, [datetime.fromtimestamp(second, UTC).isoformat() for second in range(first, last + 1, step)]


def _position(at: datetime, first: int, step: int) -> int:
    return (int(at.replace(tzinfo=UTC).timestamp()) - first) // step


def routers(session: Session) -> list[str]:
    """Routers with history, the most recently seen first."""
    latest = func.max(LineSample.at)
    query = session.query(LineSample.router, latest).group_by(LineSample.router)
    return [name for name, _ in query.order_by(latest.desc())]


def line_history(session: Session, router: str, hours: int, now: datetime) -> dict[str, Any]:
    """Chart series, the current values, and what happened on the line."""
    end = as_naive_utc(as_utc(now))
    start = end - timedelta(hours=hours)
    names = (
        "at",
        "online",
        "dsl_up",
        "retrains",
        "uptime",
        "connection_uptime",
        "firmware",
        "wan_type",
        "mesh_online",
        "mesh_total",
        *_LOWEST,
        *_AVERAGE,
        *_COUNTED,
    )
    rows = (
        session.query(*(getattr(LineSample, name) for name in names))
        .filter(LineSample.router == router, LineSample.at >= start, LineSample.at <= end)
        .order_by(LineSample.at)
        .all()
    )
    step = step_seconds(timedelta(hours=hours))
    first, times = _buckets(start, end, step)
    values: dict[str, list[list[float]]] = {name: [[] for _ in times] for name in (*_LOWEST, *_AVERAGE, *_COUNTED)}
    offline = [False] * len(times)
    last_count: dict[str, int] = {}
    for row in rows:
        index = _position(row.at, first, step)
        if not 0 <= index < len(times):
            continue
        offline[index] = offline[index] or row.online is False
        for name in (*_LOWEST, *_AVERAGE):
            if (value := getattr(row, name)) is not None:
                values[name][index].append(value)
        for name in _COUNTED:
            if (count := getattr(row, name)) is not None:
                if name in last_count:
                    values[name][index].append(max(0, count - last_count[name]))  # lower = restarted
                last_count[name] = count
    series: dict[str, list[float | None]] = {}
    for name in _LOWEST:
        series[name] = [min(found) if found else None for found in values[name]]
    for name in _AVERAGE:
        series[name] = [round(sum(found) / len(found), 1) if found else None for found in values[name]]
    for name in _COUNTED:
        series[name] = [sum(found) if found else None for found in values[name]]

    watched = [row for row in rows if row.online is not None]
    online = sum(row.online for row in watched)
    current = None
    if rows:
        current = {name: getattr(rows[-1], name) for name in names if name != "at"}
        current["firmware"] = firmware.history(session, router, end).get(router, {}).get("version")
        current["at"] = _iso(rows[-1].at)
        current["stale"] = end - rows[-1].at > CURRENT_FOR
    return {
        "router": router,
        "readings": {
            "start": _iso(start),
            "end": _iso(end),
            "gapMs": int(_NOT_WATCHING_AFTER.total_seconds() * 1000),
            "times": [_iso(row.at) for row in rows],
            "shade": [row.online is False for row in rows],
            "series": {
                name: [getattr(row, name) for row in rows]
                for name in ("cpu_percent", "memory_percent", "used_down_bps", "used_up_bps")
            },
        },
        "step_seconds": step,
        "times": times,
        "series": series,
        "offline": offline,
        "current": current,
        "availability_percent": 100 * online / len(watched) if watched else None,
        "totals": {name: sum(map(sum, values[name])) if name in last_count else None for name in _COUNTED},
        "events": line_events(rows, end),
        "ethernet": _ethernet_history(session, router, start, end),
        "wifi_clients": _router_wifi(session, router, end),
    }


def _ethernet_history(session: Session, router: str, start: datetime, end: datetime) -> dict[str, Any]:
    query = session.query(LineSample.at, LineSample.ethernet_ports).filter(
        LineSample.router == router, LineSample.ethernet_ports.is_not(None), LineSample.at <= end
    )
    latest = query.filter(LineSample.at < start).order_by(LineSample.at.desc(), LineSample.id.desc()).first()
    previous = latest.ethernet_ports.copy() if latest and latest.ethernet_ports else {}
    seen = dict.fromkeys(previous, latest.at) if latest else {}
    changed: dict[str, str] = {}
    changes = []
    for row in query.filter(LineSample.at >= start).order_by(LineSample.at, LineSample.id):
        for label, link in (row.ethernet_ports or {}).items():
            earlier = previous.get(label)
            if earlier is not None and (earlier["up"], earlier["speed_mbps"]) != (link["up"], link["speed_mbps"]):
                changed[label] = _iso(row.at)
                changes.append(
                    {
                        "at": changed[label],
                        "port": link.get("port", label),
                        "node": link.get("node"),
                        "before": earlier,
                        "after": link,
                    }
                )
            previous[label] = link
            seen[label] = row.at
    wired_row = (
        session.query(LineSample.wired_clients)
        .filter(
            LineSample.router == router,
            LineSample.wired_clients.is_not(None),
            LineSample.at >= end - CURRENT_FOR,
            LineSample.at <= end,
        )
        .order_by(LineSample.at.desc(), LineSample.id.desc())
        .first()
    )
    wired = (wired_row.wired_clients if wired_row else None) or {}
    macs = set(wired)
    for label, link in previous.items():
        if end - seen[label] <= CURRENT_FOR:
            macs.update(link.get("client_macs", ()))
    named = (
        {
            device.mac_address: mac_label(device.mac_address, device.label or table_name(device), device.vendor)
            for device in session.query(Device).filter(Device.mac_address.in_(macs))
        }
        if macs
        else {}
    )
    ports = [
        {
            "port": label,
            **link,
            "at": _iso(seen[label]),
            "changed_at": changed.get(label),
            "stale": end - seen[label] > CURRENT_FOR,
            "clients": [
                {"mac_address": mac, "name": named.get(mac) or mac_label(mac), "known": mac in named}
                for mac in link.get("client_macs", ())
            ]
            if end - seen[label] <= CURRENT_FOR and "client_macs" in link
            else None,
        }
        for label, link in sorted(previous.items())
    ]
    return {
        "ports": ports,
        "changes": changes[-100:][::-1],
        "wired_clients": [
            {"mac_address": mac, "name": named.get(mac) or mac_label(mac), "known": mac in named, "node": node}
            for mac, node in sorted(wired.items(), key=lambda item: (item[1] or "", named.get(item[0]) or item[0]))
        ],
    }


def _client_name(mac: str, device: Device | None, hint: str | None = None) -> str | None:
    name = (device.label or table_name(device)) if device else None
    return mac_label(mac, name or hint, device.vendor if device else None)


def _router_wifi(session: Session, router: str, end: datetime) -> list[dict[str, Any]]:
    latest = (
        session.query(func.max(LineSample.at))
        .filter(
            LineSample.router == router,
            LineSample.wifi_sample_count.is_not(None),
            LineSample.at >= end - CURRENT_FOR,
            LineSample.at <= end,
        )
        .scalar()
    )
    if latest is None:
        return []
    samples = session.query(WifiSample).filter_by(router=router, at=latest).all()
    probe = current_probe_signal(session, [s.mac_address for s in samples], end)
    devices = {
        row.mac_address: row
        for row in session.query(Device).filter(Device.mac_address.in_([s.mac_address for s in samples]))
    }
    results = [
        {
            "mac_address": sample.mac_address,
            "name": _client_name(sample.mac_address, devices.get(sample.mac_address)),
            "known": sample.mac_address in devices,
            "probe": probe.get(sample.mac_address),
            **wifi_reading(sample),
        }
        for sample in samples
    ]
    return sorted(results, key=lambda row: ((row["name"] or "").casefold(), row["mac_address"]))


def line_events(rows: Sequence[Any], end: datetime) -> list[dict[str, Any]]:
    """Outages, reconnects, resyncs and router restarts, newest first."""
    found: list[dict[str, Any]] = []
    outage: dict[str, Any] | None = None
    previous: Any = None
    last: dict[str, int] = {}
    for row in rows:
        unwatched = previous is not None and row.at - previous.at > _NOT_WATCHING_AFTER
        if outage is not None and unwatched:
            outage.update(end=previous.at, end_unknown=True)
            outage = None
        if row.online is False and outage is None:
            outage = {"kind": "outage", "start": row.at, "end": None, "end_unknown": False}
            found.append(outage)
        elif row.online and outage is not None:
            outage["end"] = row.at
            outage = None
            last.pop("connection_uptime", None)  # coming back is not another reconnect
        for name, kind in (("connection_uptime", "reconnect"), ("retrains", "resync"), ("uptime", "restart")):
            value = getattr(row, name)
            if value is None or (name == "connection_uptime" and row.online is not True):
                continue
            if name in last:
                changed = value > last[name] if name == "retrains" else value + 5 < last[name]
                if changed:
                    when = row.at if name == "retrains" else row.at - timedelta(seconds=value)
                    found.append({"kind": kind, "start": when, "end": None, "end_unknown": False})
            last[name] = value
        previous = row
    if outage is not None and previous is not None and end - previous.at > _NOT_WATCHING_AFTER:
        outage.update(end=previous.at, end_unknown=True)
    newest = sorted(found, key=lambda item: item["start"], reverse=True)[:_MAX_LISTED]
    for item in newest:
        item.update(start=_iso(item["start"]), end=_iso(item["end"]) if item["end"] else None)
    return newest


def traffic_history(session: Session, router: str, hours: int, now: datetime) -> dict[str, Any]:
    """Traffic per device and in total, and the cross-check between the router's three ways of counting."""
    end = as_naive_utc(as_utc(now))
    start = (end - timedelta(hours=hours)).replace(minute=0, second=0, microsecond=0)
    grouped = (
        session.query(TrafficHour.subject, func.sum(TrafficHour.down_bytes), func.sum(TrafficHour.up_bytes))
        .filter(TrafficHour.router == router, TrafficHour.hour >= start, TrafficHour.hour <= end)
        .group_by(TrafficHour.subject)
        .all()
    )
    totals = {subject: (int(down or 0), int(up or 0)) for subject, down, up in grouped}
    macs = [subject for subject in totals if subject != TOTAL]
    devices = {row.mac_address: row for row in session.query(Device).filter(Device.mac_address.in_(macs))}
    names = {row.subject: row.name for row in session.query(TrafficCounter).filter_by(router=router)}
    listed: list[dict[str, Any]] = []
    for mac in macs:
        down, up = totals[mac]
        if down or up:
            device = devices.get(mac)
            name = _client_name(mac, device, names.get(mac))
            entry = {"mac_address": mac, "name": name, "known": device is not None}
            listed.append({**entry, "down_bytes": down, "up_bytes": up})
    listed.sort(key=lambda item: (-item["down_bytes"] - item["up_bytes"], item["mac_address"]))

    # Prefer the router's total, else the sum of the devices.
    chart = session.query(TrafficHour.hour, func.sum(TrafficHour.down_bytes), func.sum(TrafficHour.up_bytes)).filter(
        TrafficHour.router == router, TrafficHour.hour >= start, TrafficHour.hour <= end
    )
    has_total = any(totals.get(TOTAL, (0, 0)))
    chart = chart.filter(TrafficHour.subject == TOTAL if has_total else TrafficHour.subject != TOTAL)
    per_hour = {hour: (int(down), int(up)) for hour, down, up in chart.group_by(TrafficHour.hour)}
    return {
        "router": router,
        "hourly": _hourly(per_hour, start, end),
        "devices": listed,
        "check": {
            "router_counters": _pair(totals.get(TOTAL) if has_total else None),
            "devices_sum": _pair((sum(d["down_bytes"] for d in listed), sum(d["up_bytes"] for d in listed))),
            "measured": _pair(_measured_bytes(session, router, start, end)),
        },
    }


def _pair(value: tuple[int, int] | None) -> dict[str, int] | None:
    return {"down_bytes": value[0], "up_bytes": value[1]} if value is not None else None


def _measured_bytes(session: Session, router: str, start: datetime, end: datetime) -> tuple[int, int] | None:
    """The measured throughput integrated over the time it was sampled."""
    rows = (
        session.query(LineSample.at, LineSample.used_down_bps, LineSample.used_up_bps)
        .filter(LineSample.router == router, LineSample.at >= start, LineSample.at <= end)
        .order_by(LineSample.at)
        .all()
    )
    down = up = 0.0
    covered = False
    for before, row in itertools.pairwise(rows):
        seconds = (row.at - before.at).total_seconds()
        if row.used_down_bps is None or row.used_up_bps is None or seconds > _NOT_WATCHING_AFTER.total_seconds():
            continue
        covered = True
        down += row.used_down_bps / 8 * seconds
        up += row.used_up_bps / 8 * seconds
    return (int(down), int(up)) if covered else None


def _hourly(values: dict[datetime, tuple[int, int]], start: datetime, end: datetime) -> dict[str, list[Any]]:
    count = int((end - start) / timedelta(hours=1)) + 1
    hours = [start + timedelta(hours=index) for index in range(count)]
    return {
        "times": [_iso(hour) for hour in hours],
        "down_bytes": [values[hour][0] if hour in values else None for hour in hours],
        "up_bytes": [values[hour][1] if hour in values else None for hour in hours],
    }


def device_history(session: Session, mac: str, hours: int, now: datetime) -> dict[str, Any]:
    """One device's signal, speed, ping and traffic."""
    end = as_naive_utc(as_utc(now))
    start = end - timedelta(hours=hours)
    step = step_seconds(timedelta(hours=hours), 900)  # sampled every five minutes
    first, times = _buckets(start, end, step)
    fields = ("signal_dbm", "strength_percent", "speed_down_kbit", "speed_up_kbit")
    found: dict[str, list[list[int]]] = {name: [[] for _ in times] for name in fields}
    samples = (
        session.query(WifiSample)
        .filter(WifiSample.mac_address == mac, WifiSample.at >= start, WifiSample.at <= end)
        .order_by(WifiSample.at)
        .all()
    )
    for sample in samples:
        index = _position(sample.at, first, step)
        if 0 <= index < len(times):
            for name in fields:
                if (value := getattr(sample, name)) is not None:
                    found[name][index].append(value)
    series: dict[str, list[float | None]] = {}
    for name in fields:
        series[name] = [round(sum(v) / len(v), 1) if v else None for v in found[name]]

    since = start.replace(minute=0, second=0, microsecond=0)
    per_hour: dict[datetime, tuple[int, int]] = defaultdict(lambda: (0, 0))
    traffic = session.query(TrafficHour).filter(
        TrafficHour.subject == mac, TrafficHour.hour >= since, TrafficHour.hour <= end
    )
    for row in traffic:  # one row per router
        down, up = per_hour[row.hour]
        per_hour[row.hour] = (down + row.down_bytes, up + row.up_bytes)
    return {
        "mac_address": mac,
        "step_seconds": step,
        "times": times,
        "series": series,
        "radios": radio_history(session, mac, start, end, first, step, len(times)),
        "current": wifi_reading(samples[-1]) if samples and end - samples[-1].at <= CURRENT_FOR else None,
        "probe": current_probe_signal(session, [mac], end).get(mac),
        "ping": (ping := _ping_history(session, mac, start, end, first, step, len(times))),
        "router_latency": _router_latency(session, mac, start, end, first, step, len(times), ping["series"]["rtt_ms"]),
        "traffic": {
            "hourly": _hourly(per_hour, since, end),
            "down_bytes": sum(down for down, _ in per_hour.values()) if per_hour else None,
            "up_bytes": sum(up for _, up in per_hour.values()) if per_hour else None,
        },
    }


def _ping_history(
    session: Session, mac: str, start: datetime, end: datetime, first: int, step: int, count: int
) -> dict[str, Any]:
    """Average and highest ping time and the share of lost pings in each interval, and over the period."""
    attempts, replies, counts = [0] * count, [0] * count, [0] * count
    sums: list[float] = [0.0] * count
    highest: list[float | None] = [None] * count
    rows = session.query(
        PingSample.at,
        PingSample.seconds,
        PingSample.attempts,
        PingSample.replies,
        PingSample.rtt_count,
        PingSample.rtt_sum_ms,
        PingSample.rtt_max_ms,
    ).filter(PingSample.mac_address == mac, PingSample.at >= start - timedelta(hours=1), PingSample.at <= end)
    for at, seconds, tried, answered, replies_timed, total, peak in rows:
        if at + timedelta(seconds=seconds) <= start:
            continue
        # A row longer than the chart's intervals (an hour, on a 6-hour chart) counts where its middle is.
        index = _position(at + timedelta(seconds=seconds // 2 if seconds > step else 0), first, step)
        if 0 <= index < count:
            attempts[index] += tried
            replies[index] += answered
            counts[index] += replies_timed
            sums[index] += total
            current = highest[index]
            if peak is not None and (current is None or peak > current):
                highest[index] = peak
    timed, peaks = sum(counts), [peak for peak in highest if peak is not None]
    tried, answered = sum(attempts), sum(replies)
    return {
        "series": {
            "rtt_ms": [round(s / n, 2) if n else None for s, n in zip(sums, counts, strict=True)],
            "rtt_max_ms": [round(peak, 2) if peak is not None else None for peak in highest],
            "loss_percent": [_loss(a, r) for a, r in zip(attempts, replies, strict=True)],
        },
        "attempts": tried,
        "replies": answered,
        "rtt_ms": round(sum(sums) / timed, 2) if timed else None,
        "rtt_max_ms": round(max(peaks), 2) if peaks else None,
        "loss_percent": _loss(tried, answered),
    }


def _router_latency(
    session: Session,
    mac: str,
    start: datetime,
    end: datetime,
    first: int,
    step: int,
    count: int,
    rtt_ms: list[float | None],
) -> dict[str, Any]:
    """The router's own latency measurements (raw, unit not documented), and how they compare with our ping.

    ``ratio_to_ping`` is the median of router value / ping time over the intervals with both: about 1 suggests
    milliseconds, about 1000 microseconds.
    """
    values: list[list[int]] = [[] for _ in range(count)]
    latest = None
    rows = (
        session.query(RouterLatencySample.at, RouterLatencySample.raw)
        .filter(RouterLatencySample.mac_address == mac, RouterLatencySample.at >= start, RouterLatencySample.at <= end)
        .order_by(RouterLatencySample.at)
    )
    for at, raw in rows:
        index = _position(at, first, step)
        if 0 <= index < count:
            values[index].append(raw)
        latest = (at, raw)
    average = [round(sum(v) / len(v), 1) if v else None for v in values]
    ratios = sorted(a / r for a, r in zip(average, rtt_ms, strict=True) if a is not None and r)
    return {
        "series": {"raw": average, "raw_max": [max(v) if v else None for v in values]},
        "current": {"at": _iso(latest[0]), "raw": latest[1]} if latest else None,
        "ratio_to_ping": round(ratios[len(ratios) // 2], 2) if ratios else None,
        "compared": len(ratios),
    }


def _loss(attempts: int, replies: int) -> float | None:
    return round(100 * max(0, attempts - replies) / attempts, 1) if attempts else None


def wifi_reading(sample: WifiSample) -> dict[str, Any]:
    """One reading as JSON."""
    return {
        "at": _iso(sample.at),
        "signal_dbm": sample.signal_dbm,
        "strength_percent": sample.strength_percent,
        "band": sample.band,
        "speed_down_kbit": sample.speed_down_kbit,
        "speed_up_kbit": sample.speed_up_kbit,
        "via": sample.via,
        "ssid": sample.ssid,
        "connected_seconds": sample.connected_seconds,
        "standards": sample.standards,
        "generation": wifi_generation(sample.standards),
        "security": sample.security,
        "width_mhz": sample.width_mhz,
        "streams": sample.streams,
        "features": sample.features,
    }


def current_wifi(session: Session, macs: list[str] | None, now: datetime) -> dict[str, WifiSample]:
    """The newest reading of each device, if recent enough to still be true."""
    end = as_naive_utc(as_utc(now))
    rows = session.query(WifiSample).filter(WifiSample.at >= end - CURRENT_FOR, WifiSample.at <= end)
    if macs is not None:
        rows = rows.filter(WifiSample.mac_address.in_(macs))
    rows = rows.order_by(WifiSample.at, WifiSample.id)
    return {row.mac_address: row for row in rows}


def current_probe_signal(session: Session, macs: list[str], now: datetime) -> dict[str, dict[str, Any]]:
    """Fresh monitor-adapter RSSI by device, including known aliases."""
    if not macs:
        return {}
    end = as_naive_utc(as_utc(now))
    readings = (
        session.query(Device.mac_address, Device.merged_into, Device.probe_signal_dbm, Device.probe_signal_at)
        .filter(
            Device.mac_address.in_(macs) | Device.merged_into.in_(macs),
            Device.probe_signal_at >= end - CURRENT_FOR,
            Device.probe_signal_at <= end,
            Device.probe_signal_dbm.is_not(None),
        )
        .order_by(Device.probe_signal_at, Device.id)
    )
    return {
        row.merged_into or row.mac_address: {"signal_dbm": row.probe_signal_dbm, "at": _iso(row.probe_signal_at)}
        for row in readings
    }


_RADIO_AVERAGED = ("utilization_percent", "noise_dbm", "stations", "signal_dbm")
_RADIO_LAST = ("channel", "width_mhz")
_BAND_ORDER = {"2.4": 0, "5": 1, "6": 2}


def radio_reading(row: AccessPointSample) -> dict[str, Any]:
    """One stored radio reading as JSON."""
    return {
        "at": _iso(row.at),
        "source": row.source,
        "band": row.band,
        "channel": row.channel,
        "width_mhz": row.width_mhz,
        "standards": row.standards,
        "generation": wifi_generation(row.standards),
        "security": row.security,
        "features": row.features,
        "streams": row.streams,
        "signal_dbm": row.signal_dbm,
        "noise_dbm": row.noise_dbm,
        "utilization_percent": row.utilization_percent,
        "stations": row.stations,
    }


def radio_history(
    session: Session, mac: str, start: datetime, end: datetime, first: int, step: int, count: int
) -> list[dict[str, Any]]:
    """What an access point supports and how busy it is, per band: the newest reading and series on the time grid.

    Utilization, noise, clients and signal are averaged per step; channel and width keep the last value of the step,
    so a change of channel shows as a step.
    """
    rows = (
        session.query(AccessPointSample)
        .filter(AccessPointSample.mac_address == mac, AccessPointSample.at >= start, AccessPointSample.at <= end)
        .order_by(AccessPointSample.at, AccessPointSample.id)
        .all()
    )
    by_band: dict[str | None, list[AccessPointSample]] = defaultdict(list)
    for row in rows:
        by_band[row.band].append(row)
    result = []
    for band, found in sorted(by_band.items(), key=lambda item: _BAND_ORDER.get(item[0] or "", 9)):
        averaged: dict[str, list[list[int]]] = {name: [[] for _ in range(count)] for name in _RADIO_AVERAGED}
        last: dict[str, list[float | int | None]] = {name: [None] * count for name in _RADIO_LAST}
        for row in found:
            if not 0 <= (index := _position(row.at, first, step)) < count:
                continue
            for name in _RADIO_AVERAGED:
                if (value := getattr(row, name)) is not None:
                    averaged[name][index].append(value)
            for name in _RADIO_LAST:
                last[name][index] = getattr(row, name)
        series: dict[str, list[float | int | None]] = {
            name: [round(sum(v) / len(v), 1) if v else None for v in averaged[name]] for name in _RADIO_AVERAGED
        }
        series.update(last)
        newest = found[-1]
        result.append(
            {
                "band": band,
                "current": radio_reading(newest) if end - newest.at <= CURRENT_FOR else None,
                "last": radio_reading(newest),
                "series": series,
            }
        )
    return result


def has_device_history(session: Session, mac: str) -> bool:
    """Whether the device page has anything to chart."""
    if session.query(AccessPointSample.id).filter_by(mac_address=mac).first():
        return True
    if session.query(WifiSample.id).filter_by(mac_address=mac).first():
        return True
    if session.query(PingSample.at).filter_by(mac_address=mac).first():
        return True
    if session.query(RouterLatencySample.at).filter_by(mac_address=mac).first():
        return True
    return session.query(TrafficHour.subject).filter_by(subject=mac).first() is not None


_CLASSES = ("prio_realtime_bps", "prio_high_bps", "prio_default_bps", "prio_low_bps")


def priority_history(session: Session, router: str, hours: int, now: datetime) -> dict[str, Any]:
    """Upload per priority class, and which devices were prioritized when."""
    end = as_naive_utc(as_utc(now))
    start = end - timedelta(hours=hours)
    step = step_seconds(timedelta(hours=hours))
    first, times = _buckets(start, end, step)
    rows = (
        session.query(LineSample.at, *(getattr(LineSample, name) for name in _CLASSES))
        .filter(LineSample.router == router, LineSample.at >= start, LineSample.at <= end)
        .order_by(LineSample.at)
        .all()
    )
    found: dict[str, list[list[int]]] = {name: [[] for _ in times] for name in _CLASSES}
    for row in rows:
        index = _position(row.at, first, step)
        if 0 <= index < len(times):
            for name in _CLASSES:
                if (value := getattr(row, name)) is not None:
                    found[name][index].append(value)
    totals = {name: sum(map(sum, found[name])) for name in _CLASSES}
    everything = sum(totals.values())

    periods = (
        session.query(PriorityPeriod)
        .filter(
            PriorityPeriod.router == router,
            PriorityPeriod.start < end,
            (PriorityPeriod.end.is_(None)) | (PriorityPeriod.end > start),
        )
        .order_by(PriorityPeriod.start)
        .all()
    )
    macs = sorted({period.mac_address for period in periods})
    devices = {row.mac_address: row for row in session.query(Device).filter(Device.mac_address.in_(macs))}
    lanes: dict[tuple[str, str], dict[str, Any]] = {}
    for period in periods:
        begins, ends = max(period.start, start), min(period.end or end, end)
        key = (period.mac_address, period.kind)
        if key not in lanes:
            device = devices.get(period.mac_address)
            lanes[key] = {
                "mac_address": period.mac_address,
                "name": _client_name(period.mac_address, device, period.name),
                "known": device is not None,
                "kind": period.kind,
                "now": False,
                "spans": [],
            }
        lane = lanes[key]
        lane["now"] = lane["now"] or period.end is None
        if lane["spans"] and begins <= lane["spans"][-1][1]:
            lane["spans"][-1][1] = max(lane["spans"][-1][1], ends)  # overlapping periods count once
        else:
            lane["spans"].append([begins, ends])
    for lane in lanes.values():
        lane["seconds"] = int(sum((until - since).total_seconds() for since, until in lane["spans"]))
        lane["spans"] = [[_iso(since), _iso(until)] for since, until in lane["spans"]]
    return {
        "router": router,
        "step_seconds": step,
        "times": times,
        "series": {name: [round(sum(v) / len(v), 1) if v else None for v in found[name]] for name in _CLASSES},
        "share_percent": {name: 100 * totals[name] / everything if everything else None for name in _CLASSES},
        "devices": sorted(lanes.values(), key=lambda lane: (-lane["seconds"], lane["mac_address"], lane["kind"])),
    }
