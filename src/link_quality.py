"""Joint TCP/ICMP history. Missing observations never enter a loss denominator."""

from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from math import ceil
from typing import Any

from sqlalchemy.orm import Session

from src.models import ConnectivityPeriod, LinkQuality

Reading = dict[str, float | None]
Hour = dict[str, Any]
DAY = timedelta(days=1)


class Stats:
    def __init__(self) -> None:
        self.tcp = 0
        self.failed = 0
        self.sent = 0
        self.hist: Counter[float] = Counter()
        self.delta = 0.0
        self.pairs = 0

    def add(self, data: Hour) -> None:
        self.tcp += data["tcp"]
        self.failed += data["failed"]
        self.sent += data["sent"]
        self.hist.update({float(k): v for k, v in data["hist"].items()})
        self.delta += data["delta"]
        self.pairs += data["pairs"]

    def sample(self, name: str, data: Hour) -> None:
        self.tcp += int(name in data["tcp"])
        self.failed += int(name in data["tcp"] and data["tcp"][name] is None)
        if name in data["ping"]:
            self.sent += 1
            rtt = data["ping"][name]
            if rtt is not None:
                self.hist[rtt] += 1
        if name in data["delta"]:
            self.delta += data["delta"][name]
            self.pairs += 1

    def values(self) -> Hour:
        received = sum(self.hist.values())
        rank = ceil(received * 0.95)
        percentile = None
        for ms, n in sorted(self.hist.items()):
            rank -= n
            if rank <= 0:
                percentile = ms
                break
        return {
            "checks": self.tcp,
            "failed": self.failed,
            "attempts": self.sent,
            "replies": received,
            "failure": round(100 * self.failed / self.tcp, 4) if self.tcp else None,
            "loss": round(100 * (self.sent - received) / self.sent, 4) if self.sent else None,
            "minimum": min(self.hist, default=None),
            "maximum": max(self.hist, default=None),
            "average": round(sum(ms * n for ms, n in self.hist.items()) / received, 2) if received else None,
            "p95": percentile,
            "jitter": round(self.delta / self.pairs, 2) if self.pairs else None,
        }


def compact(session: Session, now: datetime) -> None:
    cutoff = (now - 7 * DAY).replace(minute=0, second=0, microsecond=0)
    session.query(LinkQuality).filter(LinkQuality.at < now - 90 * DAY).delete(synchronize_session=False)
    raw = session.query(LinkQuality).filter(LinkQuality.hourly.is_(False), LinkQuality.at < cutoff)
    first = raw.order_by(LinkQuality.at).first()
    if not first:
        return
    hour = first.at.replace(minute=0, second=0, microsecond=0)
    group = raw.filter(LinkQuality.at < hour + timedelta(hours=1))
    totals: dict[str, Stats] = defaultdict(Stats)
    for (data,) in group.with_entities(LinkQuality.data):
        for name in data["tcp"]:
            totals[name].sample(name, data)
    group.delete(synchronize_session=False)
    session.expunge(first)
    session.add(LinkQuality(at=hour, hourly=True, data={name: vars(value) for name, value in totals.items()}))


def save_quality(session: Session, at: datetime, tcp: Reading, ping: Reading) -> None:
    last = session.query(LinkQuality).order_by(LinkQuality.at.desc()).first()
    previous = (
        last.data["ping"] if last and not last.hourly and timedelta(0) < at - last.at <= timedelta(seconds=16) else {}
    )
    delta = {k: abs(v - previous[k]) for k, v in ping.items() if v is not None and previous.get(k) is not None}
    session.add(LinkQuality(at=at, hourly=False, data={"tcp": tcp, "ping": ping, "delta": delta}))
    if not last or last.at.hour != at.hour or last.at.date() != at.date():
        compact(session, at)


def diagnosis(tcp: Reading, ping: Reading) -> str:
    failed = [name for name, value in tcp.items() if name != "Router" and value is None]
    local = "Router" in tcp and tcp["Router"] is None
    if local and ping.get("Router") is not None:
        return "Router answers ping. Check the management service."
    if local:
        return (
            "Router checks failed. Check LAN or router power."
            if failed
            else "Internet reachable. Check router management access."
        )
    if failed and all(tcp[k] is None for k in tcp if k != "Router"):
        if any(v is not None for k, v in ping.items() if k != "Router"):
            return "External pings work. Check TCP filtering or service availability."
        return (
            "Router reachable. Possible WAN or ISP outage." if "Router" in tcp else "External destinations unreachable."
        )
    if failed:
        return "Partial reachability. Check the destination or route to " + ", ".join(failed) + "."
    if any(v is None for v in ping.values()):
        return "TCP reachable. Some echo replies missing or filtered."
    return "All TCP checks passed."


def _legacy(session: Session, start: datetime, end: datetime, step: int, bins: list[dict[str, Stats]]) -> bool:
    """Spread legacy counts across the observed span. Never interpolate across monitoring gaps."""
    used = False
    for row in session.query(ConnectivityPeriod).filter(
        ConnectivityPeriod.checked_at >= start, ConnectivityPeriod.started_at < end
    ):
        seconds = (row.checked_at - row.started_at).total_seconds()
        offset = (row.started_at - start).total_seconds()

        def before(bound: float, duration: float = seconds, count: int = row.checks, base: float = offset) -> int:
            if duration <= 0:
                return count if bound > base else 0
            return max(0, min(count, ceil((bound - base) * (count - 1) / duration)))

        for i in range(max(0, int(offset // step)), min(len(bins), int((offset + seconds) // step) + 1)):
            n = before(min((end - start).total_seconds(), (i + 1) * step)) - before(i * step)
            if n > 0:
                used = True
                for name, ms in row.readings.items():
                    bins[i][name].tcp += n
                    if ms is None:
                        bins[i][name].failed += n
    return used


def report(session: Session, start: datetime, end: datetime) -> Hour:
    """UTC, end exclusive. Whole hourly summaries only, to avoid inventing partial hours."""
    seconds = (end - start).total_seconds()
    step = next(v for v in (60, 300, 900, 3600, 10800, 21600, 43200) if seconds / v <= 288)
    hourly = (
        session.query(LinkQuality.at)
        .filter(LinkQuality.hourly.is_(True), LinkQuality.at < end, LinkQuality.at >= start - timedelta(hours=1))
        .first()
        is not None
    )
    if hourly:
        step = max(3600, step)
    bins: list[dict[str, Stats]] = [defaultdict(Stats) for _ in range(ceil(seconds / step))]
    first = session.query(LinkQuality.at).order_by(LinkQuality.at).first()
    legacy_end = min(first[0], end) if first else end
    legacy = start < legacy_end and _legacy(session, start, legacy_end, step, bins)
    latest = None
    query = (
        session.query(LinkQuality.at, LinkQuality.hourly, LinkQuality.data)
        .filter(LinkQuality.at >= start, LinkQuality.at < end)
        .order_by(LinkQuality.at)
    )
    for at, rolled, data in query.yield_per(1000):
        group = bins[int((at - start).total_seconds() // step)]
        if rolled:
            if at + timedelta(hours=1) <= end:
                for name, item in data.items():
                    group[name].add(item)
        else:
            latest = (at, data)
            for name in data["tcp"]:
                group[name].sample(name, data if at > start + timedelta(seconds=9) else {**data, "delta": {}})
    names = sorted({key for group in bins for key in group}, key=lambda k: (k != "Router", k))
    series = {}
    for name in names:
        total = Stats()
        for group in bins:
            total.add(vars(group[name]))
        series[name] = {"total": total.values(), "points": [group[name].values() for group in bins]}
    return {
        "times": [(start + timedelta(seconds=i * step)).replace(tzinfo=UTC).isoformat() for i in range(len(bins))],
        "step": step,
        "legacy": legacy,
        "hourly": hourly,
        "series": series,
        "diagnosis": diagnosis(latest[1]["tcp"], latest[1]["ping"])
        if latest and end - latest[0] < timedelta(seconds=30)
        else None,
    }
