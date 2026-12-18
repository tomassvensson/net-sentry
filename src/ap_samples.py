"""Store what access points support and how busy they are, without a row for every poll."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from src.models import AccessPointSample

if TYPE_CHECKING:
    from sqlalchemy.orm import Session

# An unchanged radio is written again after this long, so a chart has points and "still there" is visible.
REPEAT_AFTER = timedelta(minutes=10)
# Busyness (utilization, stations, signal) counts as changed from this much on; the rest on any difference.
_UTILIZATION_STEP = 5
_SIGNAL_STEP = 4
_STATIC = ("channel", "width_mhz", "standards", "security", "features", "streams")


@dataclass(frozen=True)
class ApReading:
    """One radio or one scanned BSSID right now. ``band`` is "2.4", "5" or "6" (GHz)."""

    mac_address: str
    band: str | None = None
    channel: int | None = None
    width_mhz: int | None = None
    standards: str | None = None
    security: str | None = None
    features: str | None = None
    streams: int | None = None
    signal_dbm: int | None = None
    noise_dbm: int | None = None
    utilization_percent: int | None = None
    stations: int | None = None


def short_band(band: str | None) -> str | None:
    """``"5 GHz"`` -> ``"5"``."""
    return band.split()[0] if band else None


def security_label(authentication: str | None, encryption: str | None = None) -> str | None:
    """``WPA2``, ``WPA3``, ``WPA2/WPA3``, ``WPA``, ``WEP`` or ``Open`` from what a scan calls the security."""
    text = f"{authentication or ''} {encryption or ''}".upper()
    if not text.strip():
        return None
    wpa3, wpa2 = "WPA3" in text or "SAE" in text, "WPA2" in text or "RSN" in text or "CCMP" in text
    if wpa3 and wpa2:
        return "WPA2/WPA3"
    for name, present in (("WPA3", wpa3), ("WPA2", wpa2), ("WPA", "WPA" in text), ("WEP", "WEP" in text)):
        if present:
            return name
    return "Open" if "OPEN" in text or "NONE" in text else None


def _moved(old: int | None, new: int | None, step: int) -> bool:
    return (old is None) != (new is None) or (old is not None and new is not None and abs(old - new) >= step)


def _changed(last: AccessPointSample, reading: ApReading) -> bool:
    if any(getattr(last, name) != getattr(reading, name) for name in _STATIC):
        return True
    return (
        _moved(last.utilization_percent, reading.utilization_percent, _UTILIZATION_STEP)
        or _moved(last.signal_dbm, reading.signal_dbm, _SIGNAL_STEP)
        or last.stations != reading.stations
    )


def store_readings(session: Session, readings: list[ApReading], source: str, at: datetime) -> int:
    """Add a row for each reading that differs from the last stored one of its radio, or is old. Returns the count."""
    unique = {(item.mac_address, item.band): item for item in readings}
    if not unique:
        return 0
    last: dict[tuple[str, str | None], AccessPointSample] = {}
    since = at - REPEAT_AFTER
    recent = session.query(AccessPointSample).filter(
        AccessPointSample.source == source,
        AccessPointSample.mac_address.in_({mac for mac, _ in unique}),
        AccessPointSample.at >= since - REPEAT_AFTER,
    )
    for row in recent.order_by(AccessPointSample.at, AccessPointSample.id):
        last[(row.mac_address, row.band)] = row
    added = 0
    for key, reading in unique.items():
        previous = last.get(key)
        if previous is not None and previous.at > since and not _changed(previous, reading):
            continue
        session.add(AccessPointSample(source=source, at=at, **{name: getattr(reading, name) for name in _FIELDS}))
        added += 1
    return added


_FIELDS = tuple(ApReading.__dataclass_fields__)
