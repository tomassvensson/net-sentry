"""Persist discoveries and update their visibility windows."""

import logging

from sqlalchemy.orm import Session as DbSession

from src.alert import AlertManager
from src.categorizer import categorize_device
from src.config import AppConfig
from src.device_addresses import normalise
from src.device_tracker import (
    update_visibility,
)
from src.home_assistant import HaDevice, enrich_from_ha
from src.ipv6_scanner import Ipv6Neighbor
from src.mdns_scanner import MdnsDevice
from src.models import Device
from src.network_discovery import (
    NetworkDevice,
)
from src.network_latency import PingResult, record_ping
from src.ssdp_scanner import SsdpDevice
from src.whitelist import WhitelistManager

logger = logging.getLogger(__name__)


def _upsert_network_device(
    session: DbSession,
    arp_dev: NetworkDevice,
    whitelist: WhitelistManager,
    alert_mgr: AlertManager,
    netbios_names: dict[str, str],
    gap_seconds: int,
    config: AppConfig | None = None,
    ha_lookup: dict[str, HaDevice] | None = None,
) -> Device:
    """Insert/update a network device from ARP scan.

    Args:
        session: Database session.
        arp_dev: NetworkDevice from ARP scan.
        whitelist: Whitelist manager.
        alert_mgr: Alert manager.
        netbios_names: Map of IP to NetBIOS name.
        gap_seconds: Visibility gap threshold.
        config: Application config (for port scan settings).
        ha_lookup: Pre-fetched Home Assistant entity lookup.

    Returns:
        The inserted or updated Device row.
    """
    existing = session.query(Device).filter_by(mac_address=arp_dev.mac_address).first()
    address_changed = existing is not None and existing.ip_address != arp_dev.ip_address

    # Resolve NetBIOS name
    nb_name = netbios_names.get(arp_dev.ip_address, "")
    hostname = arp_dev.hostname or nb_name or None

    # Check Home Assistant for a friendly name / area
    ha_match = enrich_from_ha(arp_dev.mac_address, arp_dev.ip_address, ha_lookup or {})
    ha_name: str | None = ha_match.friendly_name if ha_match else None
    ha_area: str | None = ha_match.area if ha_match else None

    # Determine extra_info string
    extra_parts: list[str] = [f"IP: {arp_dev.ip_address}"]
    if ha_area:
        extra_parts.append(f"Area: {ha_area}")
    extra_info = " | ".join(extra_parts)

    if existing is None:
        device = Device(
            mac_address=arp_dev.mac_address,
            device_type="network",
            vendor=arp_dev.vendor,
            device_name=ha_name or hostname,
            hostname=hostname,
            ip_address=arp_dev.ip_address,
            extra_info=extra_info,
            network_segment=arp_dev.network_segment,
        )
        session.add(device)
        session.flush()  # populate device.id so we can update open_ports below

        alert_mgr.on_new_device(
            mac_address=arp_dev.mac_address,
            device_type="network",
            vendor=arp_dev.vendor,
            device_name=ha_name or hostname,
            is_whitelisted=whitelist.is_known(arp_dev.mac_address),
        )
    else:
        existing.device_name = ha_name or hostname or existing.device_name
        existing.hostname = hostname or existing.hostname
        existing.vendor = arp_dev.vendor or existing.vendor
        existing.ip_address = arp_dev.ip_address
        existing.extra_info = extra_info
        if arp_dev.network_segment:
            existing.network_segment = arp_dev.network_segment
        device = existing

    window, _, _ = update_visibility(
        session,
        mac_address=arp_dev.mac_address,
        scan_time=arp_dev.scan_time,
        gap_seconds=gap_seconds,
    )
    if address_changed:
        device.ping_rtt_ms = None
        device.ping_rtt_upper_bound = None
        device.ping_checked_at = None
    if arp_dev.ping_ttl is not None:
        device.ping_ttl = arp_dev.ping_ttl
    if arp_dev.ping_checked_at is not None:
        record_ping(
            session,
            device,
            PingResult(arp_dev.ping_rtt_ms, arp_dev.ping_rtt_upper_bound),
            arp_dev.ping_checked_at,
            attempts=arp_dev.ping_attempts,
            replies=arp_dev.ping_replies,
            window=window,
        )
    return device


def _upsert_mdns_device(
    session: DbSession,
    mdns_dev: MdnsDevice,
    whitelist: WhitelistManager,
    alert_mgr: AlertManager,
    gap_seconds: int,
) -> None:
    """Insert/update a device from mDNS discovery.

    Args:
        session: Database session.
        mdns_dev: MdnsDevice from mDNS scan.
        whitelist: Whitelist manager.
        alert_mgr: Alert manager.
        gap_seconds: Visibility gap threshold.
    """
    if not mdns_dev.mac_address:
        return

    existing = session.query(Device).filter_by(mac_address=mdns_dev.mac_address).first()

    if existing is None:
        device = Device(
            mac_address=mdns_dev.mac_address,
            device_type="network",
            vendor=mdns_dev.vendor,
            device_name=mdns_dev.hostname,
            hostname=mdns_dev.hostname,
            ip_address=mdns_dev.ip_address,
            extra_info=f"mDNS: {mdns_dev.service_type} | IP: {mdns_dev.ip_address}",
        )
        session.add(device)

        alert_mgr.on_new_device(
            mac_address=mdns_dev.mac_address,
            device_type="network",
            vendor=mdns_dev.vendor,
            device_name=mdns_dev.hostname,
            is_whitelisted=whitelist.is_known(mdns_dev.mac_address),
        )
    else:
        existing.hostname = mdns_dev.hostname or existing.hostname
        existing.vendor = mdns_dev.vendor or existing.vendor
        existing.ip_address = mdns_dev.ip_address or existing.ip_address
        if mdns_dev.service_type:
            svc = f"mDNS: {mdns_dev.service_type}"
            if existing.extra_info and svc not in existing.extra_info:
                existing.extra_info = f"{existing.extra_info} | {svc}"
            elif not existing.extra_info:
                existing.extra_info = svc

    update_visibility(
        session,
        mac_address=mdns_dev.mac_address,
        scan_time=mdns_dev.scan_time,
        gap_seconds=gap_seconds,
    )


def _upsert_ssdp_device(
    session: DbSession,
    ssdp_dev: SsdpDevice,
    whitelist: WhitelistManager,
    alert_mgr: AlertManager,
    gap_seconds: int,
) -> None:
    """Insert/update a device from SSDP discovery.

    Args:
        session: Database session.
        ssdp_dev: SsdpDevice from SSDP scan.
        whitelist: Whitelist manager.
        alert_mgr: Alert manager.
        gap_seconds: Visibility gap threshold.
    """
    if not ssdp_dev.mac_address:
        return

    existing = session.query(Device).filter_by(mac_address=ssdp_dev.mac_address).first()

    if existing is None:
        device = Device(
            mac_address=ssdp_dev.mac_address,
            device_type="network",
            vendor=ssdp_dev.vendor,
            device_name=ssdp_dev.server or None,
            ip_address=ssdp_dev.ip_address,
            extra_info=f"SSDP: {ssdp_dev.server} | IP: {ssdp_dev.ip_address}",
        )
        session.add(device)

        alert_mgr.on_new_device(
            mac_address=ssdp_dev.mac_address,
            device_type="network",
            vendor=ssdp_dev.vendor,
            device_name=ssdp_dev.server,
            is_whitelisted=whitelist.is_known(ssdp_dev.mac_address),
        )
    else:
        existing.vendor = ssdp_dev.vendor or existing.vendor
        existing.ip_address = ssdp_dev.ip_address or existing.ip_address
        if ssdp_dev.server:
            svc = f"SSDP: {ssdp_dev.server}"
            if existing.extra_info and svc not in existing.extra_info:
                existing.extra_info = f"{existing.extra_info} | {svc}"
            elif not existing.extra_info:
                existing.extra_info = svc

    update_visibility(
        session,
        mac_address=ssdp_dev.mac_address,
        scan_time=ssdp_dev.scan_time,
        gap_seconds=gap_seconds,
    )


def _upsert_ipv6_device(
    session: DbSession,
    ipv6_dev: Ipv6Neighbor,
    whitelist: WhitelistManager,
    alert_mgr: AlertManager,
    gap_seconds: int,
) -> None:
    """Insert/update a device from IPv6 neighbor discovery.

    Args:
        session: Database session.
        ipv6_dev: Ipv6Neighbor from IPv6 scan.
        whitelist: Whitelist manager.
        alert_mgr: Alert manager.
        gap_seconds: Visibility gap threshold.
    """
    existing = session.query(Device).filter_by(mac_address=ipv6_dev.mac_address).first()

    if existing is None:
        device = Device(
            mac_address=ipv6_dev.mac_address,
            device_type="network",
            ip_address=normalise(ipv6_dev.ipv6_address),
            extra_info=f"IPv6: {ipv6_dev.ipv6_address} ({ipv6_dev.state})",
        )
        session.add(device)

        alert_mgr.on_new_device(
            mac_address=ipv6_dev.mac_address,
            device_type="network",
            device_name=None,
            is_whitelisted=whitelist.is_known(ipv6_dev.mac_address),
        )
    else:
        # Enrich with IPv6 info if not already present
        ipv6_info = f"IPv6: {ipv6_dev.ipv6_address}"
        if existing.extra_info and ipv6_info not in existing.extra_info:
            existing.extra_info = f"{existing.extra_info} | {ipv6_info}"
        elif not existing.extra_info:
            existing.extra_info = ipv6_info
        # Update IP if not already set (prefer IPv4)
        if not existing.ip_address:
            existing.ip_address = normalise(ipv6_dev.ipv6_address)

    update_visibility(
        session,
        mac_address=ipv6_dev.mac_address,
        scan_time=ipv6_dev.scan_time,
        gap_seconds=gap_seconds,
    )


def _categorize_all_devices(session: DbSession, whitelist: WhitelistManager) -> None:
    """Categorize all devices that don't have a category yet.

    Args:
        session: Database session.
        whitelist: Whitelist manager for custom categories.
    """
    # Unknown devices are looked at again: identification may have found a name or model since.
    devices = session.query(Device).filter(Device.category.is_(None) | (Device.category == "unknown")).all()
    for device in devices:
        entry = whitelist.get_entry(device.mac_address)
        if entry and entry.category:
            device.category = entry.category
            device.is_whitelisted = True
        else:
            device.category = categorize_device(
                vendor=device.vendor,
                hostname=device.hostname or device.device_name,
                device_name=device.device_name,
                ssid=device.ssid,
                mac_address=device.mac_address,
                device_type=device.device_type,
            )
            device.is_whitelisted = whitelist.is_known(device.mac_address)
