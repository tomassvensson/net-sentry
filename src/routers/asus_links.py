"""Ethernet and Wi-Fi link readings reported by ASUSWRT."""

import re
from typing import Any
from urllib.parse import urlsplit

from src.oui_lookup import normalize_mac
from src.routers.stations import Station, whole
from src.routers.status import EthernetLink

_PORT_SPEEDS = {"X": 0, "t": 10, "M": 100, "G": 1000, "Q": 2500, "F": 5000, "T": 10000}
_BANDS = {"1": "2.4 GHz", "2": "5 GHz", "3": "5 GHz (second band)", "4": "6 GHz"}
_AP_ADDRESS_FIELDS = ("mac", "ap2g", "ap5g", "ap5g1", "ap6g", "ap6g1", "apdwb")


def ethernet_ports(status: object) -> dict[str, EthernetLink] | None:
    """Keep the router's port labels and omit unknown speed codes."""
    if not isinstance(status, dict) or not isinstance(ports := status.get("portSpeed"), dict):
        return None
    result: dict[str, EthernetLink] = {}
    for label, code in ports.items():
        if not isinstance(label, str) or not re.fullmatch(r"(?:LAN|WAN) ?[0-9]{0,2}", label):
            continue
        speed = _PORT_SPEEDS.get(code) if isinstance(code, str) else None
        if speed is not None:
            result[label] = {"up": speed > 0, "speed_mbps": speed}
    return result or None


def _mac(value: object) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        mac = normalize_mac(value)
    except ValueError:
        return None
    return mac if mac != "00:00:00:00:00:00" else None


def _label(value: Any, limit: int) -> str | None:
    if not isinstance(value, str):
        return None
    return "".join(char for char in value if char.isprintable()).strip()[:limit] or None


def _rate(value: object) -> int | None:
    if match := re.fullmatch(r"(\d{1,5}(?:\.\d{1,3})?)(?:\s*Mbps)?", str(value).strip(), flags=re.IGNORECASE):
        return round(float(match[1]) * 1000) or None
    return None


def _connected_seconds(value: object) -> int | None:
    if match := re.fullmatch(r"(\d{1,6}):([0-5]\d):([0-5]\d)", str(value).strip()):
        hours, minutes, seconds = map(int, match.groups())
        return hours * 3600 + minutes * 60 + seconds
    return None


def mesh_nodes(raw: object) -> list[dict[str, Any]]:
    return [node for node in raw if isinstance(node, dict)] if isinstance(raw, list) else []


def node_names(mesh: object) -> dict[str, str]:
    names = {}
    for node in mesh_nodes(mesh):
        name = _label(node.get("alias"), 80) or _label(node.get("model_name"), 80)
        if name:
            for key in _AP_ADDRESS_FIELDS:
                if mac := _mac(node.get(key)):
                    names[mac] = name
    return names


def primary_mac(router_url: str, mesh: object, clients: object) -> str | None:
    host = urlsplit(router_url).hostname
    gateway = set()
    if isinstance(clients, dict):
        for key, row in clients.items():
            if (
                isinstance(row, dict)
                and str(row.get("isGateway")) == "1"
                and (mac := _mac(row.get("mac")) or _mac(key))
            ):
                gateway.add(mac)
    for node in mesh_nodes(mesh):
        if node.get("ip") == host or any(_mac(node.get(key)) in gateway for key in _AP_ADDRESS_FIELDS):
            return _mac(node.get("mac"))
    return None


def online_nodes(mesh: object) -> list[str]:
    return [mac for node in mesh_nodes(mesh) if str(node.get("online")) == "1" and (mac := _mac(node.get("mac")))][:12]


def node_ethernet_ports(reply: object, mac: str, node: str, *, primary: bool) -> dict[str, EthernetLink]:
    if not isinstance(reply, dict) or not isinstance(report := reply.get("port_info"), dict):
        return {}
    ports = next((value for key, value in report.items() if _mac(key) == mac), None)
    if not isinstance(ports, dict):
        return {}
    result: dict[str, EthernetLink] = {}
    for key, info in ports.items():
        if (
            not isinstance(info, dict)
            or not isinstance(key, str)
            or not (match := re.fullmatch(r"([LW])(\d{1,2})", key))
        ):
            continue
        on = str(info.get("is_on"))
        speed = whole(info.get("link_rate"))
        if on not in {"0", "1"} or speed is None or speed < 0:
            continue
        port = ("LAN " if match[1] == "L" else "WAN ") + match[2]
        link: EthernetLink = {"up": on == "1", "speed_mbps": speed if on == "1" else 0, "port": port, "node": node}
        if (maximum := whole(info.get("max_rate"))) is not None and maximum > 0:
            link["max_mbps"] = maximum
        if "client_macs" in info or "client_mac" in info:
            addresses = info.get("client_macs", info.get("client_mac"))
            candidates = addresses if isinstance(addresses, list) else [addresses]
            link["client_macs"] = sorted({client for address in candidates if (client := _mac(address))})
        identity = port if primary else f"{mac}/{port}"
        result[identity] = link
    return result


def wired_clients(
    clients: object, mesh: object, mesh_clients: object, primary: str | None
) -> dict[str, str | None] | None:
    if not isinstance(clients, dict):
        return None
    access_points = node_names(mesh)
    associations = _mesh_associations(mesh_clients)
    result: dict[str, str | None] = {}
    for key, client in clients.items():
        if not isinstance(client, dict) or str(client.get("isOnline")) != "1" or str(client.get("isWL")) != "0":
            continue
        mac = _mac(client.get("mac")) or _mac(key)
        if not mac or mac in access_points or str(client.get("amesh_isRe", "")) == "1":
            continue
        mesh_ap, _ = associations.get(mac, (None, None))
        ap_mac = _mac(client.get("amesh_papMac")) or mesh_ap
        result[mac] = "Main router" if ap_mac and ap_mac == primary else access_points.get(ap_mac or "")
    return result


def _mesh_associations(raw: object) -> dict[str, tuple[str, int | None]]:
    associations: dict[str, tuple[str, int | None]] = {}
    if not isinstance(raw, dict):
        return associations
    for key, bands in raw.items():
        parent = _mac(key)
        if not parent or not isinstance(bands, dict):
            continue
        for clients in bands.values():
            if not isinstance(clients, dict):
                continue
            for identity, details in clients.items():
                if (mac := _mac(identity)) and isinstance(details, dict):
                    associations[mac] = (parent, whole(details.get("rssi")))
    return associations


def _signal(value: int | None) -> int | None:
    return value if value is not None and -120 <= value < 0 else None


def wifi_stations(clients: object, mesh: object, mesh_clients: object = None) -> list[Station] | None:
    """Return online wireless clients with readings from the serving radio."""
    if not isinstance(clients, dict):
        return None
    access_points = node_names(mesh)

    associations = _mesh_associations(mesh_clients)
    stations = []
    for key, client in clients.items():
        if not isinstance(client, dict) or str(client.get("isOnline")) != "1":
            continue
        radio = whole(client.get("isWL"))
        mac = _mac(client.get("mac")) or _mac(key)
        if radio is None or radio <= 0 or mac is None:
            continue
        mesh_ap, mesh_rssi = associations.get(mac, (None, None))
        signal = _signal(whole(client.get("rssi")))
        if signal is None:
            signal = _signal(mesh_rssi)
        ap_mac = _mac(client.get("amesh_papMac"))
        via = access_points.get(ap_mac or "") or access_points.get(mesh_ap or "") or ap_mac or mesh_ap
        stations.append(
            Station(
                (mac,),
                signal_dbm=signal,
                band=_BANDS.get(str(radio)),
                speed_down_kbit=_rate(client.get("curTx")),
                speed_up_kbit=_rate(client.get("curRx")),
                via=via,
                ssid=_label(client.get("ssid"), 64),
                connected_seconds=_connected_seconds(client.get("wlConnectTime")),
            )
        )
    return stations
