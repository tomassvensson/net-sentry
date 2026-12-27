"""Device visibility tracking logic.

Manages the lifecycle of visibility windows — when a device is seen,
the current window is extended; when it disappears for longer than
the configured gap, a new window is created.
"""

import logging
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import inspect as sa_inspect
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from src.ap_samples import ApReading, security_label, short_band, store_readings
from src.ble_metadata import merge_metadata
from src.bluetooth_scanner import BluetoothDevice
from src.config import BluetoothMergeConfig
from src.models import Device, VisibilityWindow
from src.network_discovery import NetworkDevice
from src.presence_calendar import as_naive_utc, as_utc
from src.routers.stations import frequency_band
from src.wifi_scanner import WifiNetwork

logger = logging.getLogger(__name__)

# If a device is not seen for this many seconds, a new visibility window starts
DEFAULT_GAP_SECONDS = 300  # 5 minutes


def upsert_wifi_device(session: Session, network: WifiNetwork) -> Device:
    """Insert or update a WiFi device record.

    Args:
        session: Active database session.
        network: Scanned WiFi network data.

    Returns:
        The Device record (new or updated).
    """
    device = session.query(Device).filter_by(mac_address=network.bssid).first()

    if device is None:
        device = Device(
            mac_address=network.bssid,
            device_type="wifi_ap",
            vendor=network.vendor,
            device_name=network.device_name,
            ssid=network.ssid,
            network_type=network.network_type,
            authentication=network.authentication,
            encryption=network.encryption,
            radio_type=network.radio_type,
            channel=network.channel,
        )
        session.add(device)
        logger.info("New WiFi device discovered.")
    else:
        # Update mutable fields
        device.ssid = network.ssid or device.ssid
        device.vendor = network.vendor or device.vendor
        device.device_name = network.device_name or device.device_name
        device.network_type = network.network_type or device.network_type
        device.authentication = network.authentication or device.authentication
        device.encryption = network.encryption or device.encryption
        device.radio_type = network.radio_type or device.radio_type
        device.channel = network.channel or device.channel

    return device


def upsert_bluetooth_device(session: Session, bt_device: BluetoothDevice) -> Device | None:
    """Insert or update a Bluetooth device record.

    Args:
        session: Active database session.
        bt_device: Scanned Bluetooth device data.

    Returns:
        The Device record (new or updated), or None if MAC is missing.
    """
    if not bt_device.mac_address:
        logger.debug("Skipping Bluetooth device without MAC: %s", bt_device.device_name)
        return None

    device = session.query(Device).filter_by(mac_address=bt_device.mac_address).first()

    if device is None:
        device = Device(
            mac_address=bt_device.mac_address,
            device_type="bluetooth",
            vendor=bt_device.vendor,
            device_name=bt_device.device_name,
        )
        session.add(device)
        logger.info("New Bluetooth device discovered.")
    else:
        device.vendor = bt_device.vendor or device.vendor
        device.device_name = bt_device.device_name or device.device_name

    if bt_device.ble_metadata is not None:
        # Added up over scans: a device takes turns advertising different messages.
        incoming = {**bt_device.ble_metadata, "at": bt_device.scan_time.isoformat()}
        device.ble_metadata = merge_metadata(device.ble_metadata, incoming)
        if bt_device.ble_metadata.get("address_type") == "random" and device.device_type == "bluetooth":
            device.vendor = None

    return device


def update_visibility(
    session: Session,
    mac_address: str,
    scan_time: datetime,
    signal_dbm: float | None = None,
    gap_seconds: int = DEFAULT_GAP_SECONDS,
) -> tuple[VisibilityWindow, bool, datetime | None]:
    """Update or create a visibility window for a device.

    If the device was last seen within `gap_seconds`, extend the current
    window. Otherwise, create a new window.

    Args:
        session: Active database session.
        mac_address: Device MAC address.
        scan_time: Time of the current scan.
        signal_dbm: Signal strength in dBm (if available).
        gap_seconds: Max gap in seconds before starting a new window.

    Returns:
        Tuple of (VisibilityWindow, is_new_window, previous_last_seen) where
        is_new_window is True when a new window was created (i.e. the device
        reconnected) and previous_last_seen is the last_seen of the most recent
        prior window (only set when is_new_window=True, None otherwise).
    """
    if scan_time.tzinfo is not None:
        scan_time = as_utc(scan_time)
    gap = timedelta(seconds=gap_seconds)

    # A merged record that is seen by itself again must not stay hidden.
    merged = session.query(Device).filter(Device.mac_address == mac_address, Device.merged_into.is_not(None)).first()
    if merged is not None:
        merged.merged_into = None

    # Background radio writes may arrive ahead of the older, slower scan cycle.
    # Check both ends of the interval so an old sample cannot join a distant future window.
    windows = session.query(VisibilityWindow).filter(VisibilityWindow.mac_address == mac_address)
    window = (
        windows.filter(
            VisibilityWindow.last_seen >= scan_time - gap,
            VisibilityWindow.first_seen <= scan_time + gap,
        )
        .order_by(VisibilityWindow.last_seen.desc(), VisibilityWindow.id.desc())
        .first()
    )
    if window is not None:
        if as_utc(scan_time) < as_utc(window.first_seen):
            window.first_seen = scan_time
        latest = as_utc(scan_time) >= as_utc(window.last_seen)
        if latest:
            window.last_seen = scan_time
        window.scan_count += 1
        if signal_dbm is not None:
            if latest or window.signal_strength_dbm is None:
                window.signal_strength_dbm = signal_dbm
            if window.min_signal_dbm is None or signal_dbm < window.min_signal_dbm:
                window.min_signal_dbm = signal_dbm
            if window.max_signal_dbm is None or signal_dbm > window.max_signal_dbm:
                window.max_signal_dbm = signal_dbm
        return window, False, None

    prior_window = windows.order_by(VisibilityWindow.last_seen.desc()).first()
    # Backfills are not a new return to the network.
    previous_last_seen = (
        prior_window.last_seen if prior_window and as_utc(prior_window.last_seen) < as_utc(scan_time) else None
    )

    # Create new visibility window
    new_window = VisibilityWindow(
        mac_address=mac_address,
        first_seen=scan_time,
        last_seen=scan_time,
        signal_strength_dbm=signal_dbm,
        min_signal_dbm=signal_dbm,
        max_signal_dbm=signal_dbm,
        scan_count=1,
    )
    session.add(new_window)
    return new_window, True, previous_last_seen


def track_wifi_scan(
    session: Session,
    networks: list[WifiNetwork],
    gap_seconds: int = DEFAULT_GAP_SECONDS,
) -> list[tuple[Device, VisibilityWindow, datetime | None]]:
    """Process a WiFi scan result: update devices and visibility windows.

    Args:
        session: Active database session.
        networks: List of scanned WiFi networks.
        gap_seconds: Max gap seconds for visibility windows.

    Returns:
        List of (Device, VisibilityWindow, previous_last_seen) tuples for each
        network.  ``previous_last_seen`` is the last_seen of the most recent
        prior window when a new window is opened, or ``None`` otherwise.
    """
    results: list[tuple[Device, VisibilityWindow, datetime | None]] = []
    for network in networks:
        device = upsert_wifi_device(session, network)
        window, is_new, previous_last_seen = update_visibility(
            session,
            mac_address=network.bssid,
            scan_time=network.scan_time,
            signal_dbm=network.signal_dbm,
            gap_seconds=gap_seconds,
        )
        if is_new and device.reconnect_count is not None:
            device.reconnect_count += 1
        results.append((device, window, previous_last_seen))
    store_scan_readings(session, networks)
    return results


def store_scan_readings(session: Session, networks: list[WifiNetwork]) -> None:
    """Keep what the scan saw of each access point (width, standards, load, signal) as history."""
    readings = [
        ApReading(
            network.bssid,
            short_band(frequency_band(network.frequency_mhz, network.channel)),
            network.channel or None,
            network.width_mhz,
            network.standards,
            security_label(network.authentication, network.encryption),
            network.features,
            None,
            round(network.signal_dbm) if network.signal_dbm is not None else None,
            None,
            network.utilization_percent,
            network.stations,
        )
        for network in networks
    ]
    if readings:
        store_readings(session, readings, "scan", as_naive_utc(as_utc(max(network.scan_time for network in networks))))


def track_bluetooth_scan(
    session: Session,
    bt_devices: list[BluetoothDevice],
    gap_seconds: int = DEFAULT_GAP_SECONDS,
    merge: BluetoothMergeConfig | None = None,
) -> list[tuple[Device, VisibilityWindow, datetime | None]]:
    """Process a Bluetooth scan result: update devices and visibility windows.

    With ``merge`` enabled, a new random address that continues a device which just stopped being seen becomes
    an old address of that device (see :func:`src.ble_lookalikes.predecessor`), and so does every later sighting
    of it: the device keeps one record instead of one per address.

    Args:
        session: Active database session.
        bt_devices: List of scanned Bluetooth devices.
        gap_seconds: Max gap seconds for visibility windows.
        merge: Settings for following devices that change their random address.

    Returns:
        List of (Device, VisibilityWindow, previous_last_seen) tuples for each
        device.  ``previous_last_seen`` is the last_seen of the most recent
        prior window when a new window is opened, or ``None`` otherwise.
    """
    results: list[tuple[Device, VisibilityWindow, datetime | None]] = []
    # Addresses of this scan, and devices that took over an address in it: none of these can be the one a new
    # address continues.
    present = {bt_device.mac_address for bt_device in bt_devices}
    for bt_device in bt_devices:
        device = upsert_bluetooth_device(session, bt_device)
        if device is None:
            continue
        known = device not in session.new
        if merge is not None and merge.enabled:
            device = _follow_address(session, device, bt_device, known, present, merge)
        window, is_new, previous_last_seen = update_visibility(
            session,
            mac_address=device.mac_address,
            scan_time=bt_device.scan_time,
            signal_dbm=bt_device.signal_dbm,
            gap_seconds=gap_seconds,
        )
        if is_new and device.reconnect_count is not None:
            device.reconnect_count += 1
        results.append((device, window, previous_last_seen))
    return results


def _follow_address(
    session: Session,
    device: Device,
    seen: BluetoothDevice,
    known: bool,
    present: set[str],
    merge: BluetoothMergeConfig,
) -> Device:
    """The record a sighting counts for: the device itself, or the device this address is an old or new one of."""
    from src.ble_lookalikes import link_alias, predecessor

    if device.merged_into:
        canonical = session.query(Device).filter_by(mac_address=device.merged_into, merged_into=None).first()
        if canonical is None:
            return device
        link_alias(device, canonical, seen.scan_time)
        present.add(canonical.mac_address)
        return canonical
    if known or not _random_address(device, seen):
        return device
    session.flush()  # the new record must be visible to the query, and must not match itself
    found = predecessor(
        session,
        device,
        seen.signal_dbm,
        seen.scan_time,
        present,
        timedelta(seconds=merge.handover_seconds),
        merge.signal_db,
    )
    if found is None:
        return device
    link_alias(device, found, seen.scan_time)
    present.add(found.mac_address)  # one new address per device and scan
    logger.info("A Bluetooth device continued under a new random address.")
    return found


def _random_address(device: Device, seen: BluetoothDevice) -> bool:
    """A random Bluetooth address: reported as such, or without a manufacturer prefix to look up."""
    address_type = (seen.ble_metadata or {}).get("address_type")
    return address_type == "random" or (address_type is None and not device.vendor)


def get_all_devices_with_latest_window(
    session: Session,
) -> list[tuple[Device, VisibilityWindow | None]]:
    """Get all devices with their most recent visibility window.

    Args:
        session: Active database session.

    Returns:
        List of (Device, VisibilityWindow or None) tuples.
    """
    from src.device_query import devices_with_latest

    query, _ = devices_with_latest(session)
    return [(device, window) for device, window in query.order_by(Device.device_type, Device.mac_address)]


def _bulk_upsert_portable(session: Session, rows: list[dict[str, Any]]) -> None:
    """Portable device upsert for non-SQLite databases (merge per row)."""
    for row in rows:
        existing = session.query(Device).filter_by(mac_address=row["mac_address"]).first()
        if existing is None:
            session.add(Device(**row))
        else:
            for key, val in row.items():
                if val is not None:
                    setattr(existing, key, val)


def bulk_upsert_network_devices(session: Session, devices: list[NetworkDevice]) -> int:
    """Insert or update multiple network devices in a single database round-trip.

    Uses SQLite's ``INSERT OR REPLACE`` / ``ON CONFLICT DO UPDATE`` semantics
    via SQLAlchemy's dialect-specific insert, falling back to individual upserts
    for non-SQLite databases.

    Args:
        session: Active database session.
        devices: List of NetworkDevice records from ARP/ping-sweep scans.

    Returns:
        Number of rows inserted or updated.
    """
    if not devices:
        return 0

    # Determine dialect to pick the right insert strategy
    dialect_name = sa_inspect(session.get_bind()).dialect.name

    rows = [
        {
            "mac_address": d.mac_address,
            "device_type": "network",
            "vendor": d.vendor,
            "device_name": d.hostname,
            "hostname": d.hostname,
            "ip_address": d.ip_address,
            "network_segment": d.network_segment,
        }
        for d in devices
        if d.mac_address
    ]
    if not rows:
        return 0

    if dialect_name == "sqlite":
        stmt = sqlite_insert(Device).values(rows)
        update_cols = {
            "vendor": stmt.excluded.vendor,
            "hostname": stmt.excluded.hostname,
            "ip_address": stmt.excluded.ip_address,
            "network_segment": stmt.excluded.network_segment,
        }
        stmt = stmt.on_conflict_do_update(index_elements=["mac_address"], set_=update_cols)
        session.execute(stmt)
    else:
        _bulk_upsert_portable(session, rows)

    return len(rows)
