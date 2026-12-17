"""Delete devices with everything recorded about them, or hide them from the device table."""

from collections.abc import Iterable
from datetime import datetime

from sqlalchemy.orm import Session

from src.models import (
    BatterySample,
    Device,
    DeviceAddress,
    EventState,
    Notification,
    PingSample,
    PresenceWatch,
    PriorityPeriod,
    RouterLatencySample,
    TrafficCounter,
    TrafficHour,
    VisibilityWindow,
    WifiSample,
)
from src.presence_calendar import as_naive_utc, as_utc

_CHUNK = 500  # stays below SQLite's limit on the number of bound parameters


def _chunks(values: list[str]) -> Iterable[list[str]]:
    for start in range(0, len(values), _CHUNK):
        yield values[start : start + _CHUNK]


def delete_devices(session: Session, macs: Iterable[str]) -> int:
    """Delete the devices, the records merged into them, and all their history; return how many devices were deleted.

    A device that is still around is found again at the next scan and starts over as a new device.
    """
    wanted = sorted(set(macs))
    if not wanted:
        return 0
    found = {
        mac
        for chunk in _chunks(wanted)
        for (mac,) in session.query(Device.mac_address).filter(Device.mac_address.in_(chunk))
    }
    merged = {
        mac
        for chunk in _chunks(sorted(found))
        for (mac,) in session.query(Device.mac_address).filter(Device.merged_into.in_(chunk))
    }
    every = sorted(found | merged)
    for chunk in _chunks(every):
        for model, column in (
            (VisibilityWindow, VisibilityWindow.mac_address),
            (DeviceAddress, DeviceAddress.mac_address),
            (WifiSample, WifiSample.mac_address),
            (PingSample, PingSample.mac_address),
            (RouterLatencySample, RouterLatencySample.mac_address),
            (BatterySample, BatterySample.mac_address),
            (PriorityPeriod, PriorityPeriod.mac_address),
            (TrafficHour, TrafficHour.subject),
            (TrafficCounter, TrafficCounter.subject),
            (PresenceWatch, PresenceWatch.mac_address),
            (Notification, Notification.mac_address),
            (EventState, EventState.subject),  # what alerts remember about the device
            (Device, Device.mac_address),
        ):
            session.query(model).filter(column.in_(chunk)).delete(synchronize_session=False)
    return len(found)


def hide_devices(session: Session, macs: Iterable[str], now: datetime) -> int:
    """Hide the devices from the device table until they appear again; return how many were hidden."""
    at = as_naive_utc(as_utc(now))
    count = 0
    for chunk in _chunks(sorted(set(macs))):
        count += (
            session.query(Device)
            .filter(Device.mac_address.in_(chunk), Device.merged_into.is_(None))
            .update({Device.hidden_at: at}, synchronize_session=False)
        )
    return count


def unhide_devices(session: Session, macs: Iterable[str]) -> int:
    """Show hidden devices in the device table again; return how many were hidden."""
    count = 0
    for chunk in _chunks(sorted(set(macs))):
        count += (
            session.query(Device)
            .filter(Device.mac_address.in_(chunk), Device.hidden_at.is_not(None))
            .update({Device.hidden_at: None}, synchronize_session=False)
        )
    return count
