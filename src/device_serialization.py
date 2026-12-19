"""JSON representations of devices, visibility windows and timelines."""

from typing import Any

from sqlalchemy.orm import Session

from src.device_addresses import addresses_by_mac
from src.device_status import get_trust_status
from src.models import (
    Device,
    VisibilityWindow,
)
from src.oui_lookup import is_randomized_mac
from src.port_scanner import decode_open_ports
from src.udp_scanner import decode_udp_ports
from src.wifi_metadata import load_metadata


def _serialize_devices(session: Session, devices: list[Device]) -> list[dict[str, Any]]:
    """Serialize devices with all their stored addresses."""
    macs = [device.mac_address for device in devices]
    stored = addresses_by_mac(session, macs if len(macs) <= 500 else None)  # avoid a huge IN list for exports
    return [
        {
            **_serialize_device(device),
            "ip_addresses": [
                {
                    "address": row.address,
                    "source": row.source,
                    "first_seen": row.first_seen.isoformat(),
                    "last_seen": row.last_seen.isoformat(),
                }
                for row in stored.get(device.mac_address, [])
            ],
        }
        for device in devices
    ]


def _serialize_device(device: Device) -> dict[str, Any]:
    """Serialize a Device to a dict."""
    return {
        "id": device.id,
        "mac_address": device.mac_address,
        "mac_address_type": "locally_administered"
        if is_randomized_mac(device.mac_address)
        else "globally_administered",
        "wifi_metadata": load_metadata(device.wifi_metadata),
        "device_type": device.device_type,
        "vendor": device.vendor,
        "device_name": device.device_name,
        "ssid": device.ssid,
        "hostname": device.hostname,
        "ip_address": device.ip_address,
        "merged_into": device.merged_into,
        "ping_rtt_ms": device.ping_rtt_ms,
        "ping_rtt_upper_bound": device.ping_rtt_upper_bound,
        "ping_checked_at": device.ping_checked_at.isoformat() if device.ping_checked_at else None,
        "ping_attempts": device.ping_attempts,
        "ping_replies": device.ping_replies,
        "ping_loss_percent": device.ping_loss_percent,
        "ping_statistics_started_at": (
            device.ping_statistics_started_at.isoformat() if device.ping_statistics_started_at else None
        ),
        "open_ports": [{"port": p.port, "service": p.service} for p in decode_open_ports(device.open_ports)],
        "ports_scanned": device.open_ports is not None,
        # Keep potentially sensitive reply bodies on the detail page only.
        "services": {
            port: {key: value for key, value in info.items() if key != "reply"}
            for port, info in (device.service_info or {}).items()
            if isinstance(info, dict)
        },
        "services_probed_at": device.services_probed_at.isoformat() if device.services_probed_at else None,
        "open_udp_ports": [
            {"port": p.port, "service": p.service, "state": p.state} for p in decode_udp_ports(device.open_udp_ports)
        ],
        "udp_ports_scanned": device.open_udp_ports is not None,
        "quick_udp_scan_at": device.quick_udp_scan_at.isoformat() if device.quick_udp_scan_at else None,
        "full_udp_scan_at": device.full_udp_scan_at.isoformat() if device.full_udp_scan_at else None,
        "port_scan_pending": device.port_scan_requested_at is not None,
        "quick_port_scan_at": device.quick_port_scan_at.isoformat() if device.quick_port_scan_at else None,
        "full_port_scan_at": device.full_port_scan_at.isoformat() if device.full_port_scan_at else None,
        "category": device.category,
        "is_whitelisted": device.is_whitelisted,
        "tags": device.tags,
        "trust_status": get_trust_status(device.trust_status).key,
        "reconnect_count": device.reconnect_count,
        "label": device.label,
        "notes": device.notes,
        "photo_path": device.photo_path,
        "created_at": device.created_at.isoformat() if device.created_at else None,
        "updated_at": device.updated_at.isoformat() if device.updated_at else None,
    }


def _serialize_window(window: VisibilityWindow) -> dict[str, Any]:
    """Serialize a VisibilityWindow to a dict."""
    return {
        "id": window.id,
        "mac_address": window.mac_address,
        "first_seen": window.first_seen.isoformat() if window.first_seen else None,
        "last_seen": window.last_seen.isoformat() if window.last_seen else None,
        "signal_strength_dbm": window.signal_strength_dbm,
        "min_signal_dbm": window.min_signal_dbm,
        "max_signal_dbm": window.max_signal_dbm,
        "scan_count": window.scan_count,
        "ping_attempts": window.ping_attempts,
        "ping_replies": window.ping_replies,
        "ping_loss_percent": window.ping_loss_percent,
        "ping_statistics_started_at": (
            window.ping_statistics_started_at.isoformat() if window.ping_statistics_started_at else None
        ),
    }


def _build_timeline_api_entries(windows: list[VisibilityWindow], gap_threshold_seconds: int) -> list[dict[str, Any]]:
    """Build window and gap entries for the timeline API response.

    Args:
        windows: Ordered list of visibility windows.
        gap_threshold_seconds: Minimum gap duration to report as a gap entry.

    Returns:
        List of dicts with ``type`` of ``"window"`` or ``"gap"``.
    """
    entries: list[dict[str, Any]] = []
    for i, w in enumerate(windows):
        entries.append({"type": "window", **_serialize_window(w)})
        if i + 1 < len(windows):
            next_w = windows[i + 1]
            gap_seconds = (next_w.first_seen - w.last_seen).total_seconds()
            if gap_seconds >= gap_threshold_seconds:
                entries.append(
                    {
                        "type": "gap",
                        "gap_start": w.last_seen.isoformat() if w.last_seen else None,
                        "gap_end": next_w.first_seen.isoformat() if next_w.first_seen else None,
                        "gap_seconds": int(gap_seconds),
                    }
                )
    return entries
