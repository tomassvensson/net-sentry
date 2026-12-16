"""Clearly synthetic router history for the demo: line, Wi-Fi, traffic and prioritization."""

import math
import random
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from src.history.record import TOTAL, spread_over_hours
from src.models import LineSample, PriorityPeriod, TrafficHour, WifiSample
from src.presence_calendar import as_naive_utc, as_utc

DEMO_ROUTER = "Demo router (simulated)"
_HISTORY = timedelta(days=30)
_LINE_STEP = timedelta(minutes=5)
_WIFI_STEP = timedelta(minutes=15)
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
    epoch = datetime(2025, 1, 1)
    session.add_all(_line(moment, int((moment - epoch).total_seconds())) for moment in moments)
    _wifi(session, macs[:6], start, at)
    _traffic(session, macs, start, at)
    if first:
        _periods(session, macs, at)


def _line(at: datetime, seconds: int) -> LineSample:
    if _outage(at):
        return LineSample(router=DEMO_ROUTER, at=at, online=False, dsl_up=False, uptime=seconds)
    chance = _random("line", at)
    busy = _activity(at)
    down = int(busy * chance.uniform(0.3e6, 9.3e6))
    up = int(busy * chance.uniform(0.1e6, 1.7e6))
    realtime, high, low = int(up * 0.18), int(up * chance.uniform(0, 0.08)), int(up * chance.uniform(0.02, 0.2))
    drop = 2500 if at.toordinal() % 9 == 4 else 0
    resyncs = ((at - timedelta(hours=3, minutes=35)).toordinal() - 2) // 6  # each outage ends in a resync
    return LineSample(
        router=DEMO_ROUTER,
        at=at,
        online=True,
        dsl_up=True,
        rate_down_kbit=100_000 - drop,
        rate_up_kbit=40_000,
        rate_max_down_kbit=int(112_000 + chance.uniform(-1500, 1500)),
        rate_max_up_kbit=int(43_500 + chance.uniform(-600, 600)),
        margin_down_db=round(9 - 2.5 * busy + chance.uniform(-0.4, 0.4), 1),
        margin_up_db=round(8 - busy + chance.uniform(-0.3, 0.3), 1),
        attenuation_down_db=14.0,
        attenuation_up_db=11.0,
        crc_errors=seconds // 1700,
        crc_exchange=seconds // 4100,
        fec_errors=seconds // 13,
        errored_seconds=seconds // 5200,
        retrains=resyncs,
        uptime=seconds,
        connection_uptime=seconds % (6 * 86400),
        used_down_bps=down,
        used_up_bps=up,
        prio_realtime_bps=realtime,
        prio_high_bps=high,
        prio_default_bps=up - realtime - high - low,
        prio_low_bps=low,
    )


def _wifi(session: Session, macs: list[str], start: datetime, at: datetime) -> None:
    newest = session.query(func.max(WifiSample.at)).filter(WifiSample.router == DEMO_ROUTER).scalar()
    moment = max(newest or start, at - _WIFI_HISTORY)
    while (moment := moment + _WIFI_STEP) <= at + _WIFI_STEP / 3:  # so "now" always has a reading
        seen = min(moment, at)
        for index, mac in enumerate(macs):
            chance = _random("wifi", mac, seen)
            signal = int(-44 - 6 * index + chance.uniform(-4, 4))
            speed = max(24_000, int((1_100_000 - 170_000 * index) * chance.uniform(0.75, 1)))
            sample = WifiSample(
                mac_address=mac,
                router=DEMO_ROUTER,
                at=seen,
                signal_dbm=signal,
                strength_percent=max(5, min(100, 2 * (signal + 100))),
                band=("6 GHz", "5 GHz", "2.4 GHz")[index % 3],
                speed_down_kbit=speed,
                speed_up_kbit=int(speed * 0.6),
                via="Demo Repeater (simulated)" if index == 4 else None,
            )
            session.add(sample)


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
