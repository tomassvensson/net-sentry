"""Store router history."""

import logging
from collections import defaultdict
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from time import monotonic

from sqlalchemy import Engine
from sqlalchemy.orm import Session

from src.ap_samples import store_readings
from src.config import BluetoothMergeConfig, RouterHistoryConfig
from src.database import get_session
from src.history import pings
from src.models import (
    AccessPointSample,
    Device,
    LineSample,
    PriorityPeriod,
    RouterLatencySample,
    TrafficCounter,
    TrafficHour,
    WifiSample,
)
from src.presence_calendar import as_naive_utc, as_utc
from src.routers.priority import DevicePriority
from src.routers.status import RouterState

logger = logging.getLogger(__name__)

TOTAL = "*"
# No home connection is faster than 25 Gbit/s; a larger step is a broken counter, not traffic.
_MAX_BYTES_PER_SECOND = 25e9 / 8
_MAX_COUNTER_GAP = timedelta(days=35)
_PURGE_EVERY_SECONDS = 3600
_HOUR = timedelta(hours=1)


def spread_over_hours(amount: int, start: datetime, end: datetime) -> dict[datetime, int]:
    """Divide ``amount`` over the hours of ``[start, end)`` by time; the parts add up exactly."""
    total = (end - start).total_seconds()
    if total <= 0:
        return {}
    result: dict[datetime, int] = {}
    given = 0
    hour = start.replace(minute=0, second=0, microsecond=0)
    while hour < end:
        until = min(hour + _HOUR, end)
        share = amount if until == end else round(amount * (until - start).total_seconds() / total)
        result[hour] = share - given
        given = share
        hour += _HOUR
    return result


def counter_step(before: int, now: int, seconds: float) -> int:
    """Bytes between two readings; nothing for a reset or an impossible jump."""
    step = now - before
    return step if 0 <= step <= seconds * _MAX_BYTES_PER_SECOND else 0


def store_state(session: Session, state: RouterState, now: datetime) -> None:
    """Store one router's answers of one poll."""
    at = as_naive_utc(as_utc(now))
    router = state.router[:128]
    if not state.reachable:
        session.add(LineSample(router=router, at=at, online=False))
        return
    if state.error:
        return  # login refused: we know nothing
    line_values = (
        state.connection,
        state.dsl_status,
        state.cpu_percent,
        state.memory_percent,
        state.ethernet_ports,
        state.stations,
    )
    if any(value is not None for value in line_values):
        session.add(_line_sample(state, router, at))
    readings: dict[str, tuple[int, int, str | None]] = {}
    if state.bytes_received is not None and state.bytes_sent is not None:
        readings[TOTAL] = (state.bytes_received, state.bytes_sent, None)

    stations, usage, radios = state.stations or [], state.usage or [], state.radios or []
    canonical = _canonical_macs(
        session, [*(s.macs for s in stations), *(u.macs for u in usage), *(r.macs for r in radios)]
    )
    stored: set[str] = set()
    for station in stations:
        mac = canonical[station.macs]
        if mac in stored:
            continue
        stored.add(mac)
        traits = station.traits
        session.add(
            WifiSample(
                mac_address=mac,
                router=router,
                at=at,
                signal_dbm=station.signal_dbm,
                strength_percent=station.strength_percent,
                band=(station.band or "")[:32] or None,
                speed_down_kbit=station.speed_down_kbit,
                speed_up_kbit=station.speed_up_kbit,
                via=station.via,
                ssid=station.ssid,
                connected_seconds=station.connected_seconds,
                standards=traits.standards if traits else None,
                security=traits.security if traits else None,
                width_mhz=traits.width_mhz if traits else None,
                streams=traits.streams if traits else None,
                features=traits.features if traits else None,
            )
        )
    store_readings(
        session, [replace(radio.reading, mac_address=canonical[radio.macs]) for radio in radios], "router", at
    )
    for item in usage:
        readings.setdefault(canonical[item.macs], (item.down_bytes, item.up_bytes, item.name))
    if readings:
        _store_counters(session, router, readings, at)
    if state.latency_by_mac:
        _store_latency(session, router, state.latency_by_mac)
    if state.priorities is not None:
        _store_priorities(session, router, state.priorities, at.replace(microsecond=0))


def _store_latency(session: Session, router: str, readings: dict[str, tuple[int, int]]) -> None:
    """Keep each new latency measurement once, at the router's own time: it repeats the last one until it measures."""
    canonical = _canonical_macs(session, [(mac,) for mac in readings])
    added: set[tuple[str, datetime, str]] = set()
    for mac, (stamp, raw) in readings.items():
        at = datetime.fromtimestamp(stamp / 1000, UTC).replace(tzinfo=None)
        key = (canonical[(mac,)], at, router)
        if key in added or session.get(RouterLatencySample, key) is not None:
            continue
        added.add(key)
        session.add(RouterLatencySample(mac_address=key[0], at=at, router=router, raw=raw))


def _store_priorities(session: Session, router: str, devices: list[DevicePriority], at: datetime) -> None:
    """Open, close and backfill periods. The router has the last 24 hours, so gaps in our watching fill up."""
    macs = _canonical_macs(session, [(device.mac,) for device in devices])
    stored = session.query(PriorityPeriod).filter(
        PriorityPeriod.router == router,
        (PriorityPeriod.end.is_(None)) | (PriorityPeriod.end >= at - timedelta(days=2)),
    )
    rows = {(row.mac_address, row.kind, row.start): row for row in stored}
    keep_open: set[tuple[str, str, datetime]] = set()
    unknown: set[tuple[str, str]] = set()

    def put(mac: str, kind: str, start: datetime, end: datetime | None, name: str | None) -> None:
        key = (mac, kind, start)
        row = rows.get(key) or session.get(PriorityPeriod, (router, mac, kind, start))
        if row is None:
            row = PriorityPeriod(router=router, mac_address=mac, kind=kind, start=start)
            session.add(row)
        row.end, row.name = end, name or row.name
        rows[key] = row
        if end is None:
            keep_open.add(key)

    for device in devices:
        mac = macs[(device.mac,)]
        for start, end in device.periods:
            if at - timedelta(days=2) <= end <= at + timedelta(days=1):
                put(mac, "active", start, end, device.name)
        if device.since is not None:
            put(mac, "active", device.since, None, device.name)
        elif not device.active_reported:
            unknown.add((mac, "active"))
        if device.rule:
            opened = [key[2] for key, row in rows.items() if key[:2] == (mac, "rule") and row.end is None]
            put(mac, "rule", min(opened) if opened else at, None, device.name)
        elif device.rule is None:
            unknown.add((mac, "rule"))
    for key, row in rows.items():
        if row.end is None and key not in keep_open and key[:2] not in unknown:
            row.end = max(at, row.start)


def _line_sample(state: RouterState, router: str, at: datetime) -> LineSample:
    return LineSample(
        router=router,
        at=at,
        online=state.connection == "Connected" if state.connection is not None else None,
        dsl_up=state.dsl_status == "Up" if state.dsl_status is not None else None,
        rate_down_kbit=state.rate_down_kbit,
        rate_up_kbit=state.rate_up_kbit,
        rate_max_down_kbit=state.rate_max_down_kbit,
        rate_max_up_kbit=state.rate_max_up_kbit,
        margin_down_db=state.margin_down_db,
        margin_up_db=state.margin_up_db,
        attenuation_down_db=state.attenuation_down_db,
        attenuation_up_db=state.attenuation_up_db,
        crc_errors=state.crc_errors,
        crc_exchange=state.crc_exchange,
        fec_errors=state.fec_errors,
        errored_seconds=state.errored_seconds,
        severe_seconds=state.severe_seconds,
        fec_exchange=state.fec_exchange,
        retrains=state.retrains,
        uptime=state.uptime,
        connection_uptime=state.connection_uptime,
        used_down_bps=state.used_down_bps,
        used_up_bps=state.used_up_bps,
        prio_realtime_bps=state.prio_realtime_bps,
        prio_high_bps=state.prio_high_bps,
        prio_default_bps=state.prio_default_bps,
        prio_low_bps=state.prio_low_bps,
        firmware=state.firmware[:120] if state.firmware else None,
        wan_type=state.wan_type,
        cpu_percent=state.cpu_percent,
        memory_percent=state.memory_percent,
        mesh_online=sum(node.connected for node in state.mesh) if state.mesh is not None else None,
        mesh_total=len(state.mesh) if state.mesh is not None else None,
        ethernet_ports=state.ethernet_ports,
        wired_clients=state.wired_clients,
        wifi_sample_count=len(state.stations) if state.stations is not None else None,
    )


def _canonical_macs(session: Session, groups: list[tuple[str, ...]]) -> dict[tuple[str, ...], str]:
    """The device table's MAC for each group of addresses of one device."""
    every = sorted({mac for macs in groups for mac in macs})
    known: dict[str, str | None] = {}
    if every:
        query = session.query(Device.mac_address, Device.merged_into).filter(Device.mac_address.in_(every))
        known = {row[0]: row[1] for row in query}
    result = {}
    for macs in groups:
        mac = next((candidate for candidate in macs if candidate in known), macs[0])
        result[macs] = known.get(mac) or mac
    return result


def _store_counters(
    session: Session, router: str, readings: dict[str, tuple[int, int, str | None]], at: datetime
) -> None:
    previous = {row.subject: row for row in session.query(TrafficCounter).filter_by(router=router)}
    added: dict[tuple[str, datetime], list[int]] = defaultdict(lambda: [0, 0])
    for subject, (down, up, name) in readings.items():
        row = previous.get(subject)
        if row is None:  # the first reading is only the starting point
            counter = TrafficCounter(router=router, subject=subject, name=name, down_bytes=down, up_bytes=up, at=at)
            session.add(counter)
            continue
        if at <= row.at:
            continue
        if at - row.at <= _MAX_COUNTER_GAP:
            seconds = (at - row.at).total_seconds()
            for index, (before, now) in enumerate(((row.down_bytes, down), (row.up_bytes, up))):
                if step := counter_step(before, now, seconds):
                    for hour, share in spread_over_hours(step, row.at, at).items():
                        added[subject, hour][index] += share
        row.down_bytes, row.up_bytes, row.at, row.name = down, up, at, name or row.name
    if not added:
        return
    rows = session.query(TrafficHour).filter(
        TrafficHour.router == router,
        TrafficHour.hour >= min(hour for _, hour in added),
        TrafficHour.hour <= max(hour for _, hour in added),
    )
    hours = {(row.subject, row.hour): row for row in rows}
    for (subject, hour), (down, up) in added.items():
        if row_hour := hours.get((subject, hour)):
            row_hour.down_bytes += down
            row_hour.up_bytes += up
        else:
            session.add(TrafficHour(router=router, subject=subject, hour=hour, down_bytes=down, up_bytes=up))


def purge(session: Session, settings: RouterHistoryConfig, now: datetime) -> None:
    """Delete what is older than configured; 0 days = keep forever."""
    at = as_naive_utc(as_utc(now))
    for days, model, column in (
        (settings.line_days, LineSample, LineSample.at),
        (settings.wifi_days, WifiSample, WifiSample.at),
        (settings.wifi_days, RouterLatencySample, RouterLatencySample.at),
        (settings.wifi_days, AccessPointSample, AccessPointSample.at),
        (settings.traffic_days, TrafficHour, TrafficHour.hour),
        (settings.traffic_days, PriorityPeriod, PriorityPeriod.end),  # open periods have no end and stay
    ):
        if days:
            session.query(model).filter(column < at - timedelta(days=days)).delete(synchronize_session=False)


class HistoryRecorder:
    """Stores each poll, and purges old history once an hour."""

    def __init__(self, clock: Callable[[], float] = monotonic) -> None:
        self._clock = clock
        self._purged_at: float | None = None
        self._pings_purged_at: float | None = None
        self._bluetooth_at: float | None = None

    def maintain_pings(self, engine: Engine, days: int, now: datetime) -> None:
        """Once an hour, whether or not a router is configured: merge week-old rows into hours, purge; never raises."""
        if self._pings_purged_at is not None and self._clock() - self._pings_purged_at < _PURGE_EVERY_SECONDS:
            return
        self._pings_purged_at = self._clock()
        try:
            with get_session(engine) as session:
                pings.purge(session, days, now)
                pings.compact(session, now)
                pings.purge_scans(session, now)
        except Exception:
            logger.exception("Could not merge or purge old ping history.")

    def maintain_bluetooth(self, engine: Engine, settings: BluetoothMergeConfig, now: datetime) -> None:
        """Once an hour: merge chains among stored Bluetooth records, delete old addresses; never raises."""
        if not settings.enabled:
            return
        if self._bluetooth_at is not None and self._clock() - self._bluetooth_at < _PURGE_EVERY_SECONDS:
            return
        self._bluetooth_at = self._clock()
        from src.ble_lookalikes import consolidate, purge_aliases

        try:
            with get_session(engine) as session:
                merged = consolidate(session, timedelta(seconds=settings.handover_seconds), settings.signal_db, now)
                deleted = purge_aliases(session, settings.alias_days, now)
            if merged or deleted:
                logger.info(
                    "Bluetooth: merged %d records with changing addresses, deleted %d old addresses.", merged, deleted
                )
        except Exception:
            logger.exception("Could not merge Bluetooth records.")

    def record(self, engine: Engine, settings: RouterHistoryConfig, states: list[RouterState], now: datetime) -> None:
        """Never raises: history must not stop a scan. Each router has its own transaction."""
        if not settings.enabled:
            return
        for state in states:
            try:
                with get_session(engine) as session:
                    store_state(session, state, now)
            except Exception:
                logger.exception("Could not store the history of %s.", state.router)
        if self._purged_at is not None and self._clock() - self._purged_at < _PURGE_EVERY_SECONDS:
            return
        self._purged_at = self._clock()
        try:
            with get_session(engine) as session:
                purge(session, settings, now)
        except Exception:
            logger.exception("Could not purge old router history.")


recorder = HistoryRecorder()
