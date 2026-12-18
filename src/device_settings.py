"""Device settings and opt-in standard battery readings."""

import re
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from sqlalchemy.orm import Session

from src.ble_inspection import _short
from src.events.store import general_setting
from src.models import BatterySample, Device, PresenceWatch, VpnSnapshot
from src.notifications import NotificationBatch, initialise_watch
from src.presence_policy import PROFILES, Preferences
from src.presence_policy import decision as decision
from src.web_dependencies import AuthUser, DbSession, limiter

router = APIRouter()


@router.put("/devices/{mac_address}/preferences")
@limiter.limit("30/minute")
def save_preferences(
    request: Request, mac_address: str, settings: Preferences, session: DbSession, _user: AuthUser = None
) -> dict[str, bool]:
    device = session.query(Device).filter_by(mac_address=mac_address, merged_into=None).first()
    if not device:
        raise HTTPException(404, "Unknown device")
    if settings.battery and (device.device_type != "bluetooth" or not device.ble_metadata):
        raise HTTPException(422, "Battery tracking requires a BLE device.")
    if not settings.battery:
        settings.threshold = 0
        session.query(BatterySample).filter_by(mac_address=mac_address).delete()
    previous = device.preferences or {}
    device.preferences = settings.model_dump()
    if any(previous.get(k) != device.preferences[k] for k in ("minimum", "scale", "profile")):
        watch = session.query(PresenceWatch).filter_by(mac_address=mac_address).first()
        if watch:
            initialise_watch(session, watch)
    return {"saved": True}


def vpn_status(session: Session) -> list[dict[str, Any]]:
    cutoff = datetime.now(UTC).replace(tzinfo=None) - timedelta(minutes=6)
    return [
        {"router": row.router, "at": row.at, "peers": row.peers if row.at >= cutoff else None}
        for row in session.query(VpnSnapshot)
    ]


def policy_context(session: Session, device: Device) -> dict[str, Any]:
    samples = (
        session.query(BatterySample)
        .filter_by(mac_address=device.mac_address)
        .order_by(BatterySample.at.desc())
        .limit(60)
        .all()
    )
    return {"policy": decision(device), "profiles": PROFILES, "samples": samples[::-1]}


def battery_level(services: list[dict[str, Any]]) -> int | None:
    for service in services:
        if _short(service.get("uuid", "")) != "180f":
            continue
        for char in service["characteristics"]:
            if _short(char["uuid"]) == "2a19" and (
                match := re.fullmatch(r"(100|[0-9]{1,2})%", char.get("value") or "")
            ):
                return int(match[1])
    return None


def store_battery(session: Session, device: Device, services: list[dict[str, Any]]) -> None:
    prefs = Preferences.model_validate(device.preferences or {})
    level = battery_level(services)
    if not prefs.battery or level is None:
        return
    mac = device.mac_address
    now = datetime.now(UTC)
    latest = session.query(BatterySample).filter_by(mac_address=mac).order_by(BatterySample.at.desc()).first()
    session.add(BatterySample(mac_address=mac, level=level, at=now.replace(tzinfo=None)))
    enabled, channels, timezone = general_setting(session)
    if enabled and prefs.threshold and level <= prefs.threshold and (not latest or latest.level > prefs.threshold):
        NotificationBatch(session, now).add(
            "low_battery",
            "Low battery",
            f"{device.device_name or mac} reported {level}% battery.",
            mac=mac,
            channels=channels,
            timezone=timezone,
        )
