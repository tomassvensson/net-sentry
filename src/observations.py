"""Last positive observations by source, plus explicit offline bounds from router polls."""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from src.models import Device, VpnSnapshot
from src.presence_calendar import as_utc

if TYPE_CHECKING:
    from sqlalchemy.orm import Session

    from src.main import _ScanData


def record_observations(session: Session, data: _ScanData, now: datetime) -> None:  # noqa: PLR0912, PLR0915  # legacy: split when next touched
    seen: dict[str, dict[str, float]] = defaultdict(dict)
    routers: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
    poll = as_utc(now).timestamp()

    def mark(mac: str, source: str, at: datetime) -> None:
        if mac:
            seen[mac][source] = max(seen[mac].get(source, 0), as_utc(at).timestamp())

    for dev in data.arp_devices:
        if not dev.needs_confirmation and dev.arp_type != "dhcp":
            mark(dev.mac_address, "IPv4 neighbour", dev.scan_time)
        if dev.ping_replies or dev.ping_rtt_ms is not None:
            mark(dev.mac_address, "Ping reply", dev.ping_checked_at or dev.scan_time)
        if dev.ip_address in data.netbios_names:
            mark(dev.mac_address, "NetBIOS reply", now)
    for result in data.ping_sweep_devices:
        mark(result.mac_address, "Ping sweep", result.scan_time)
    for neighbor in data.ipv6_neighbors:
        mark(neighbor.mac_address, "IPv6 neighbour", neighbor.scan_time)
    for mdns in data.mdns_devices:
        mark(mdns.mac_address, "mDNS", mdns.scan_time)
    for ssdp in data.ssdp_devices:
        mark(ssdp.mac_address, "SSDP", ssdp.scan_time)
    for wifi in data.wifi_networks:
        mark(wifi.bssid, "Wi-Fi access point", wifi.scan_time)
    for bt in data.bt_devices:
        # Windows also lists remembered pairings, including accessories that are away.
        if bt.device_class == "BLE" or not bt.is_paired:
            mark(bt.mac_address, "Bluetooth", bt.scan_time)

    for frame in data.monitor_devices:
        mark(frame.mac_address, "Wi-Fi frame", frame.scan_time)
    for plugin in data.plugin_results:
        mark(plugin.mac_address.upper(), plugin.source, plugin.scan_time)

    for state in data.router_states:
        if state.error or not state.reachable:
            continue
        if state.vpn_peers is not None:
            session.merge(VpnSnapshot(router=state.router, at=as_utc(now).replace(tzinfo=None), peers=state.vpn_peers))
        stations = {mac for station in state.stations or [] for mac in station.macs}
        for mac in stations | state.active_lan_macs | state.offline_lan_macs | state.latency_by_mac.keys():
            update: dict[str, Any] = {}
            if mac in stations or mac in state.active_lan_macs:
                update.update(online=True, checked=poll, confirmed=poll, link="Wi-Fi" if mac in stations else "LAN")
            elif mac in state.offline_lan_macs:
                update.update(online=False, checked=poll)
            if sample := state.latency_by_mac.get(mac):
                stamp, raw = sample
                if stamp / 1000 <= poll:
                    update.update(measured=stamp / 1000, raw=raw)
            if update:
                routers[mac][state.router] = update

    if data.bt_devices:
        aliases = session.query(Device.mac_address, Device.merged_into).filter(
            Device.mac_address.in_(seen), Device.merged_into.is_not(None)
        )
        for alias, owner in aliases:
            if owner and (bt_stamp := seen[alias].pop("Bluetooth", 0.0)):
                mark(owner, "Bluetooth", datetime.fromtimestamp(bt_stamp, UTC))
                if not seen[alias]:
                    del seen[alias]
    keys = seen.keys() | routers.keys()
    if not keys:
        return
    for device in session.query(Device).filter(Device.mac_address.in_(keys)):
        mac = device.mac_address
        old = device.observations or {}
        signals = {**old.get("signals", {}), **seen.get(mac, {})}
        boxes = dict(old.get("routers", {}))
        for name, changes in routers.get(mac, {}).items():
            box = dict(boxes.get(name, {}))
            if changes.get("measured", 0) <= box.get("measured", 0):
                changes.pop("measured", None)
                changes.pop("raw", None)
            box.update(changes)
            boxes[name] = box
        latest = max(
            [*signals.values(), *(max(b.get("confirmed", 0), b.get("measured", 0)) for b in boxes.values())], default=0
        )
        offline = old.get("offline")
        if offline and latest >= offline:
            offline = None
        # No missing polls or contradictory local replies may imply a departure.
        explicit_offline = any(b.get("online") is False and b.get("checked") == poll for b in boxes.values())
        all_offline = all(b.get("online") is False for b in boxes.values())
        if not offline and latest and mac not in seen and explicit_offline and all_offline and poll > latest:
            offline = poll
        device.observations = {"signals": signals, "routers": boxes, "offline": offline}


def evidence_context(device: Device) -> dict[str, Any]:
    """Dates for browser-local rendering. Never turn old router data into a new sighting."""
    data = device.observations or {}
    rows = []
    confirmed = []
    routers = []

    def date(stamp: float) -> datetime:
        return datetime.fromtimestamp(stamp, UTC)

    for source, at in data.get("signals", {}).items():
        rows.append((source, date(at)))
    for name, box in data.get("routers", {}).items():
        if box.get("confirmed"):
            confirmed.append(date(box["confirmed"]))
            rows.append((f"{name} · {box['link']} association", confirmed[-1]))
        if box.get("measured"):
            confirmed.append(date(box["measured"]))
            rows.append((f"{name} · latency response", confirmed[-1]))
        routers.append(
            dict(
                box,
                name=name,
                checked=date(box["checked"]) if box.get("checked") else None,
                measured=date(box["measured"]) if box.get("measured") else None,
            )
        )
    rows.sort(key=lambda row: row[1], reverse=True)
    return {
        "rows": rows,
        "routers": routers,
        "confirmed": max(confirmed, default=None),
        "offline": date(data["offline"]) if data.get("offline") else None,
        "ble_at": datetime.fromisoformat(at) if device.ble_metadata and (at := device.ble_metadata.get("at")) else None,
    }
