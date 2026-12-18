"""Run historical detector inputs against private, short-lived alert memory."""

from collections import Counter
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from src.config import AppConfig
from src.events import catalogue as events
from src.events.engine import DETECTORS
from src.events.facts import CycleFacts
from src.events.store import Alerting, Resolved
from src.models import Base, Device, LineSample, Notification, ScanSample, VisibilityWindow
from src.routers.status import RouterState

LINE = {events.INTERNET_DOWN, events.DSL_SYNC, events.DSL_QUALITY, events.ROUTER_CHANGED, events.ROUTER_RESOURCES}
LIMIT = 2500


def _lines(session: Session, start: datetime, end: datetime) -> Iterator[CycleFacts]:
    config = AppConfig()
    rows = (
        session.query(LineSample)
        .filter(LineSample.at.between(start, end))
        .order_by(LineSample.at.desc())
        .limit(LIMIT)
        .all()
    )
    for row in reversed(rows):
        state = RouterState(
            row.router,
            connection={True: "Connected", False: "Disconnected", None: None}[row.online],
            dsl_status={True: "Up", False: "Down", None: None}[row.dsl_up],
            connection_uptime=row.connection_uptime,
            rate_down_kbit=row.rate_down_kbit,
            rate_up_kbit=row.rate_up_kbit,
            margin_down_db=row.margin_down_db,
            margin_up_db=row.margin_up_db,
            crc_errors=row.crc_errors,
            retrains=row.retrains,
            uptime=row.uptime,
            firmware=row.firmware,
            cpu_percent=row.cpu_percent,
            memory_percent=row.memory_percent,
        )
        yield CycleFacts(row.at, row.at, config, routers=[state])


def _scans(session: Session, start: datetime, end: datetime) -> Iterator[CycleFacts]:
    config = AppConfig()
    rows = (
        session.query(ScanSample)
        .filter(ScanSample.at.between(start, end))
        .order_by(ScanSample.at.desc())
        .limit(LIMIT)
        .all()
    )
    for row in reversed(rows):
        counts = {"WiFi": row.wifi, "Bluetooth": row.bluetooth, "ARP": row.network}
        yield CycleFacts(
            row.at,
            row.at + timedelta(seconds=row.duration_seconds),
            config,
            scanner_results=counts,
            scanner_failures=row.failures or {},
        )


def _wifi(
    session: Session, sandbox: Session, start: datetime, end: datetime, setting: Resolved
) -> Iterator[CycleFacts]:
    networks = setting.options["networks"]
    if not networks:
        raise ValueError("Choose or type at least one network")
    names = [network["ssid"] for network in networks]
    rows = (
        session.query(VisibilityWindow, Device)
        .join(Device, Device.mac_address == VisibilityWindow.mac_address)
        .filter(
            Device.device_type == "wifi_ap",
            Device.ssid.in_(names),
            VisibilityWindow.last_seen >= start,
            VisibilityWindow.first_seen <= end,
        )
        .order_by(VisibilityWindow.first_seen.desc())
        .limit(LIMIT)
        .all()
    )
    config = AppConfig()
    seen = set()
    for window, device in reversed(rows):
        mac = device.mac_address
        if mac not in seen:
            sandbox.add(
                Device(
                    mac_address=mac,
                    device_type="wifi_ap",
                    ssid=device.ssid,
                    trust_status=device.trust_status,
                    authentication=device.authentication,
                    encryption=device.encryption,
                )
            )
            seen.add(mac)
        at = max(start, window.first_seen)
        ap = SimpleNamespace(
            ssid=device.ssid, bssid=mac, authentication=device.authentication, encryption=device.encryption
        )
        yield CycleFacts(at, at, config, wifi=[ap])


def _inputs(
    session: Session, sandbox: Session, setting: Resolved, start: datetime, end: datetime
) -> tuple[str, Iterator[CycleFacts]]:
    key = setting.spec.key
    if key in LINE:
        return "Line polls. Disconnections include unanswered polls.", _lines(session, start, end)
    if key == events.SCANNER_FAILING:
        return "Scan failures and aggregate WiFi, Bluetooth and ARP counts. Other recoveries may be missing.", _scans(
            session, start, end
        )
    return "One observation per Wi-Fi window using current security and trust labels.", _wifi(
        session, sandbox, start, end, setting
    )


def _simulate(
    session: Session, setting: Resolved, start: datetime, end: datetime
) -> tuple[str, int, list[Notification]]:
    engine = create_engine("sqlite://")
    try:
        Base.metadata.create_all(engine)
        with Session(engine) as sandbox:
            note, cycles = _inputs(session, sandbox, setting, start, end)
            hits = []
            count = 0
            for facts in cycles:
                count += 1
                alerting = Alerting(sandbox, setting, facts.finished)
                DETECTORS[setting.spec.key](alerting, facts)
                sandbox.flush()
                hits.extend(alerting.created)
            if count == LIMIT:
                note += f" Limited to latest {count} observations."
            return note, count, hits
    finally:
        engine.dispose()


def preview(session: Session, current: Resolved, options: dict[str, Any], days: int) -> dict[str, Any]:
    end = datetime.now(UTC).replace(tzinfo=None)
    start = end - timedelta(days=days)
    proposed = replace(current, enabled=True, options=current.spec.clean(options, current.options))
    replay = proposed.spec.key in LINE | {events.SCANNER_FAILING, events.EVIL_TWIN}
    if replay:
        note, count, hits = _simulate(session, proposed, start, end)
    else:
        note = "Recorded alerts only. Missing detector inputs prevent replay with proposed settings."
        hits = (
            session.query(Notification)
            .filter(Notification.kind == current.spec.kind, Notification.created_at.between(start, end))
            .order_by(Notification.created_at.desc())
            .limit(LIMIT)
            .all()[::-1]
        )
        count = len(hits)
        if count == LIMIT:
            note += " Showing the latest 2500."
    daily = Counter(hit.created_at.date().isoformat() for hit in hits)
    return {
        "replay": replay,
        "note": note,
        "samples": count,
        "total": len(hits),
        "per_day": round(len(hits) / days, 2),
        "daily": daily,
        "latest": [f"{hit.created_at:%Y-%m-%d %H:%M} UTC · {hit.title}" for hit in reversed(hits[-3:])],
    }
