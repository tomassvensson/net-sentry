"""Format a scan for the terminal."""

import re
from datetime import datetime

from sqlalchemy.orm import Session as DbSession
from tabulate import tabulate

from src.categorizer import get_category_label
from src.device_tracker import (
    get_all_devices_with_latest_window,
)
from src.models import Device, VisibilityWindow
from src.oui_lookup import is_multicast_mac, is_randomized_mac
from src.port_scanner import decode_open_ports
from src.whitelist import WhitelistManager


def _friendly_vendor(vendor: str | None, mac: str) -> str:
    """Return a human-friendly vendor name, shortening common verbose names.

    Instead of using a hardcoded lookup table, this uses regex-based
    shortening rules to normalize verbose vendor strings automatically.

    Args:
        vendor: Raw vendor string from OUI database.
        mac: MAC address of the device.

    Returns:
        Friendly vendor string for display.
    """
    if vendor:
        return _shorten_vendor_name(vendor)

    try:
        if is_randomized_mac(mac):
            return "(Randomized MAC)"
    except ValueError:
        pass

    return "(Unknown vendor)"


# Regex rules for shortening verbose vendor names automatically
_VENDOR_SHORTEN_RULES: list[tuple[str, str]] = [
    # Remove common suffixes
    (
        (
            r"\s*,?\s*(?:Inc\.?|Incorporated|Corp(?:oration)?\.?|Co\.\s*,?\s*Ltd\.?"
            r"|Ltd\.?|LLC|GmbH|SA|AB|AG|SE|BV|NV|PLC|SRL|SpA|Pty|OY|AS|Aps)\s*$"
        ),
        "",
    ),
    # Remove "Technologies" / "Technology" at end
    (r"\s+Technolog(?:y|ies)\s*$", ""),
    # Remove " Electronics" at end if preceded by brand
    (r"\s+Electronics?\s*$", ""),
    # Remove trailing parenthetical details
    (r"\s*\(.*\)\s*$", ""),
    # Strip trailing commas and whitespace
    (r",\s*$", ""),
]


def _shorten_vendor_name(vendor: str) -> str:
    """Shorten a verbose vendor name to a concise brand name.

    Applies regex rules to strip common legal suffixes and verbose
    qualifiers from vendor strings returned by the OUI database.

    Args:
        vendor: Raw vendor name.

    Returns:
        Shortened/cleaned vendor name.
    """
    result = vendor
    # Apply two passes to handle nested patterns
    for _ in range(2):
        for pattern, replacement in _VENDOR_SHORTEN_RULES:
            result = re.sub(pattern, replacement, result, flags=re.IGNORECASE)

    return result.strip() or vendor


def _best_name(
    device: Device,
    whitelist: WhitelistManager | None = None,
) -> str:
    """Get the best human-readable name for a device.

    Priority: whitelist name > device_name > hostname > ssid > vendor > mac.

    Args:
        device: Device record.
        whitelist: Optional whitelist manager for custom names.

    Returns:
        Best available name.
    """
    # Check whitelist for custom name
    if whitelist:
        custom = whitelist.get_custom_name(device.mac_address)
        if custom:
            return custom

    if device.device_name:
        return device.device_name
    if device.hostname:
        return device.hostname
    if device.ssid and device.ssid != "<Hidden>":
        return device.ssid
    if device.vendor:
        return f"{_shorten_vendor_name(device.vendor)} device"
    return device.mac_address


def _format_signal(signal_dbm: float | None) -> str:
    """Format signal strength for display.

    Args:
        signal_dbm: Signal in dBm, or None.

    Returns:
        Human-readable signal string.
    """
    if signal_dbm is None:
        return "N/A"
    if signal_dbm >= -50:
        quality = "Excellent"
    elif signal_dbm >= -60:
        quality = "Good"
    elif signal_dbm >= -70:
        quality = "Fair"
    elif signal_dbm >= -80:
        quality = "Weak"
    else:
        quality = "Very Weak"
    return f"{signal_dbm:.0f} dBm ({quality})"


def _format_time(dt: datetime | None) -> str:
    """Format a datetime for display.

    Args:
        dt: Datetime to format.

    Returns:
        Formatted string.
    """
    if dt is None:
        return "N/A"
    return dt.strftime("%Y-%m-%d %H:%M:%S")


_DEVICE_TYPE_LABELS: dict[str, str] = {
    "wifi_ap": "WiFi AP",
    "wifi_client": "WiFi Client",
    "bluetooth": "Bluetooth",
    "network": "Network",
}


_CATEGORY_RELEVANCE: dict[str, int] = {
    "router": 0,
    "access_point": 1,
    "computer": 2,
    "mobile": 3,
    "tablet": 4,
    "nas": 5,
    "printer": 6,
    "tv": 7,
    "speaker": 8,
    "gaming": 9,
    "camera": 10,
    "iot": 11,
    "wearable": 12,
    "appliance": 13,
    "network": 14,
    "virtual": 15,
    "unknown": 16,
}


def _device_sort_key(
    item: tuple[Device, VisibilityWindow | None],
) -> tuple[int, int, int, str]:
    """Sort key: whitelisted first, then category relevance, then named, then MAC."""
    device, _window = item
    is_wl = 0 if device.is_whitelisted else 1
    cat_rank = _CATEGORY_RELEVANCE.get(device.category or "unknown", 16)
    has_name = 0 if (device.device_name or device.hostname) else 1
    return (is_wl, cat_rank, has_name, device.mac_address)


def _display_results(session: DbSession, whitelist: WhitelistManager | None = None) -> None:
    """Display all tracked devices in a human-readable table.

    Args:
        session: Active database session.
        whitelist: Optional whitelist manager for custom names.
    """
    results = get_all_devices_with_latest_window(session)
    results = [(device, window) for device, window in results if not is_multicast_mac(device.mac_address)]

    if not results:
        print("\nNo devices found.")
        return

    results.sort(key=_device_sort_key)

    headers = [
        "Type",
        "Category",
        "Name / SSID",
        "Vendor",
        "MAC Address",
        "Signal",
        "Segment",
        "Open Ports",
        "First Seen",
        "Last Seen",
        "Details",
    ]

    rows = [_build_device_row(device, window, whitelist) for device, window in results]

    _print_device_table(rows, headers)


def _build_device_row(
    device: Device,
    window: VisibilityWindow | None,
    whitelist: WhitelistManager | None,
) -> list[str]:
    """Build a single table row for a device.

    Args:
        device: Device record.
        window: Visibility window (may be None).
        whitelist: Optional whitelist manager.

    Returns:
        List of column values for the table row.
    """
    type_label = _DEVICE_TYPE_LABELS.get(device.device_type, device.device_type)
    category = get_category_label(device.category) if device.category else ""
    name = _best_name(device, whitelist)
    vendor = _friendly_vendor(device.vendor, device.mac_address)

    if device.is_whitelisted:
        name = f"✓ {name}"

    signal_str = _format_signal(window.signal_strength_dbm if window else None)
    first_seen = _format_time(window.first_seen if window else None)
    last_seen = _format_time(window.last_seen if window else None)
    details = _format_details(device)
    segment = device.network_segment or ""
    open_ports = _format_open_ports(device.open_ports)

    return [
        type_label,
        category,
        name,
        vendor,
        device.mac_address,
        signal_str,
        segment,
        open_ports,
        first_seen,
        last_seen,
        details,
    ]


def _format_open_ports(encoded: str | None) -> str:
    """Format the open_ports column for display.

    Args:
        encoded: Comma-separated ``port/service`` string from the database,
            or None if not yet scanned.

    Returns:
        Human-readable port list (e.g. ``"22/ssh 80/http"``) or empty string.
    """
    if not encoded:
        return ""
    ports = decode_open_ports(encoded)
    return " ".join(p.label for p in ports)


def _format_details(device: Device) -> str:
    """Format the details column for a device row.

    Args:
        device: Device record.

    Returns:
        Pipe-separated detail string.
    """
    parts: list[str] = []
    if device.authentication and device.authentication != "Open":
        parts.append(f"Auth: {device.authentication}")
    if device.encryption and device.encryption != "None":
        parts.append(f"Enc: {device.encryption}")
    if device.radio_type:
        parts.append(device.radio_type)
    if device.channel:
        parts.append(f"Ch {device.channel}")
    if device.extra_info:
        parts.append(device.extra_info)
    return " | ".join(parts)


def _print_device_table(rows: list[list[str]], headers: list[str]) -> None:
    """Print the device table and summary statistics.

    Args:
        rows: Table rows.
        headers: Column headers.
    """
    print("\n" + "=" * 140)
    print("  DISCOVERED DEVICES")
    print("=" * 140)
    print(tabulate(rows, headers=headers, tablefmt="grid"))
    print(f"\nTotal devices: {len(rows)}")
    print(f"  WiFi APs:         {sum(1 for r in rows if r[0] == 'WiFi AP')}")
    print(f"  Bluetooth:        {sum(1 for r in rows if r[0] == 'Bluetooth')}")
    print(f"  Network devices:  {sum(1 for r in rows if r[0] == 'Network')}")
    print()
