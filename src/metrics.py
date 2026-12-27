"""Prometheus metrics for Net Sentry device scanner."""

from __future__ import annotations

import logging
from collections import Counter as Counts
from typing import TYPE_CHECKING

from prometheus_client import Counter, Gauge, Histogram, Info

if TYPE_CHECKING:
    from src.models import Device
    from src.whitelist import WhitelistManager

logger = logging.getLogger(__name__)

# Application info
APP_INFO = Info("net_sentry", "Net Sentry Device Visibility Tracker")
APP_INFO.info({"version": "0.1.0"})

# Scan metrics
SCAN_TOTAL = Counter("net_sentry_scans_total", "Total number of scan cycles completed")
SCAN_DURATION = Histogram(
    "net_sentry_scan_duration_seconds",
    "Duration of a scan cycle in seconds",
    buckets=(1, 5, 10, 30, 60, 120, 300),
)
SCAN_ERRORS = Counter("net_sentry_scan_errors_total", "Total scan errors", ["scanner_type"])

# Device metrics
DEVICES_TOTAL = Gauge("net_sentry_devices_total", "Total known devices", ["device_type"])
DEVICES_CURRENTLY_VISIBLE = Gauge(
    "net_sentry_devices_visible",
    "Devices seen within the configured visibility gap",
    ["device_type"],
)
NEW_DEVICES_TOTAL = Counter("net_sentry_new_devices_total", "Total new devices discovered", ["device_type"])
UNKNOWN_DEVICES_TOTAL = Counter(
    "net_sentry_unknown_devices_total",
    "Total new devices outside the whitelist",
    ["device_type"],
)

# Visibility window metrics
ACTIVE_WINDOWS = Gauge("net_sentry_active_visibility_windows", "Number of active visibility windows")

# Alert metrics
ALERTS_TOTAL = Counter("net_sentry_alerts_total", "Total alerts raised", ["severity"])

# MQTT metrics
MQTT_MESSAGES_SENT = Counter("net_sentry_mqtt_messages_sent_total", "Total MQTT messages sent")
MQTT_ERRORS = Counter("net_sentry_mqtt_errors_total", "Total MQTT publish errors")

# Scanner-specific metrics
WIFI_NETWORKS_FOUND = Gauge("net_sentry_wifi_networks_found", "WiFi networks found in last scan")
BLUETOOTH_DEVICES_FOUND = Gauge("net_sentry_bluetooth_devices_found", "Bluetooth devices found in last scan")
ARP_HOSTS_FOUND = Gauge("net_sentry_arp_hosts_found", "ARP hosts found in last scan")
SCAN_DURATION_BY_SCANNER = Histogram(
    "net_sentry_scanner_duration_seconds",
    "Duration of an individual scanner in seconds",
    ["scanner"],
    buckets=(0.1, 0.5, 1, 5, 10, 30, 60),
)


def record_scan_results(
    wifi_count: int = 0,
    bluetooth_count: int = 0,
    arp_count: int = 0,
) -> None:
    """Record scan result counts in Prometheus metrics.

    Args:
        wifi_count: Number of WiFi networks found.
        bluetooth_count: Number of Bluetooth devices found.
        arp_count: Number of ARP hosts found.
    """
    WIFI_NETWORKS_FOUND.set(wifi_count)
    BLUETOOTH_DEVICES_FOUND.set(bluetooth_count)
    ARP_HOSTS_FOUND.set(arp_count)


_inventory_types: set[str] = {"wifi_ap", "wifi_client", "bluetooth", "network"}


def record_inventory(devices: list[tuple[str, bool]]) -> None:
    """Refresh all labels, including types that disappeared after a merge or deletion."""
    total = Counts(kind for kind, _ in devices)
    visible = Counts(kind for kind, present in devices if present)
    _inventory_types.update(total)
    for kind in _inventory_types:
        DEVICES_TOTAL.labels(device_type=kind).set(total[kind])
        DEVICES_CURRENTLY_VISIBLE.labels(device_type=kind).set(visible[kind])
    ACTIVE_WINDOWS.set(visible.total())


def record_new_devices(inserted: dict[str, Device], whitelist: WhitelistManager) -> None:
    """Count newly committed records, excluding aliases linked to an existing device."""
    for mac, device in inserted.items():
        if device.merged_into:
            continue
        NEW_DEVICES_TOTAL.labels(device_type=device.device_type).inc()
        if not whitelist.is_known(mac):
            UNKNOWN_DEVICES_TOTAL.labels(device_type=device.device_type).inc()
