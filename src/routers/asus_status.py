"""Read-only ASUSWRT WAN and router health fields used by Net Sentry."""

import re
from ipaddress import ip_address
from typing import Any
from urllib.parse import urlencode

from src import security_feed
from src.config import RouterConfig
from src.oui_lookup import normalize_mac
from src.routers import asuswrt
from src.routers.asus_links import (
    ethernet_ports,
    node_ethernet_ports,
    node_names,
    online_nodes,
    primary_mac,
    wifi_stations,
    wired_clients,
)
from src.routers.base import RouterError, base_url, http_request
from src.routers.dump import _parse_body
from src.routers.stations import Usage
from src.routers.status import (
    AUDIT,
    DEVICE,
    DNS,
    INTERNET,
    LINE,
    MESH,
    RESOURCES,
    STATIONS,
    MeshNode,
    RouterState,
    addresses,
)

ASUS_PARTS = frozenset({AUDIT, DEVICE, DNS, INTERNET, LINE, MESH, RESOURCES, STATIONS})
ASUS_POLL_SECONDS = 300


def _counter(value: object) -> int | None:
    if not isinstance(value, (str, int)) or isinstance(value, bool):
        return None
    try:
        text = str(value).strip()
        number = int(text, 16 if text.lower().startswith("0x") else 10)
    except ValueError:
        return None
    return number if 0 <= number <= 2**63 - 1 else None


def client_usage(clients: object) -> list[Usage]:
    result = []
    if isinstance(clients, dict):
        for key, client in clients.items():
            if not isinstance(client, dict):
                continue
            mac = str(client.get("mac") or key).upper()
            down, up = _counter(client.get("rx_bytes")), _counter(client.get("tx_bytes"))
            if re.fullmatch(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}", mac) and down is not None and up is not None:
                result.append(Usage((mac,), down, up))
    return result


def fetch_asus_state(router: RouterConfig, label: str, parts: set[str]) -> RouterState:  # noqa: PLR0912, PLR0915  # legacy: split when next touched
    """Fetch supported readings in one short login session."""
    if not router.resolved_password():
        raise RouterError(f"{label}: router password is missing.")
    base = base_url(router)
    token = asuswrt._login(router, base)
    state = RouterState(router=label)
    headers = asuswrt._headers(base, token)

    def request(path: str) -> Any:
        try:
            response = http_request(router, base + path, headers=headers)
        except RouterError:
            return {}
        return _parse_body(response.body)

    def read(hook: str) -> dict[str, Any]:
        data = request("/appGet.cgi?" + urlencode({"hook": hook}))
        if hook == "uptime()" and isinstance(data, str) and (match := re.search(r"\((\d+) secs since boot\)", data)):
            return {"uptime": match[1]}
        return data if isinstance(data, dict) else {}

    try:
        if AUDIT in parts:
            from src.routers.audit import asus

            state.audit = asus(read)
        if parts & {INTERNET, DNS, LINE}:
            wan = read("wanlink()")
            for name in ("status", "type", "ipaddr", "dns", "uptime"):
                key = f"wanlink_{name}"
                if key not in wan:
                    result = read(f"wanlink({name})")
                    for alias in (key, f"wanlink({name})", f"wanlink.{name}"):
                        if alias in result:
                            wan[key] = result[alias]
                            break
                    else:
                        if len(result) == 1:
                            wan[key] = next(iter(result.values()))
            _read_wan(state, wan)
        if parts & {DEVICE, LINE}:
            firmware = []
            for name in ("firmver", "buildno", "extendno"):
                value = read(f"nvram_get({name})").get(name)
                if not isinstance(value, str) or not value.strip():
                    break  # Never splice an extended identifier onto a missing base or build.
                firmware.append(value.strip())
            state.firmware = ".".join(firmware) or None
            uptime = read("uptime()").get("uptime")
            state.uptime = _counter(uptime)
            if state.uptime is None and isinstance(uptime, str):
                match = re.search(r"\((\d+) secs since boot\)", uptime)
                state.uptime = _counter(match[1]) if match else None
        if LINE in parts:
            netdev = read("netdev(appobj)").get("netdev")
            if isinstance(netdev, dict):
                state.bytes_received = _counter(netdev.get("INTERNET_rx"))
                state.bytes_sent = _counter(netdev.get("INTERNET_tx"))
            state.ethernet_ports = ethernet_ports(read("get_wan_lan_status()").get("get_wan_lan_status"))
        if parts & {LINE, MESH, STATIONS}:
            mesh = read("get_cfg_clientlist()").get("get_cfg_clientlist")
            state.mesh = _read_mesh(mesh)
            if parts & {LINE, STATIONS}:
                clients = read("get_clientlist()").get("get_clientlist")
                mesh_clients = read("get_allclientlist()").get("get_allclientlist")
                primary = primary_mac(router.url, mesh, clients)
                state.wired_clients = wired_clients(clients, mesh, mesh_clients, primary)
                state.usage = client_usage(clients) or None
                switches = {}
                for field, title in (
                    ("wrs_protect_enable", "AiProtection"),
                    ("wrs_vp_enable", "IPS"),
                    ("wrs_mals_enable", "Malicious sites"),
                    ("wrs_cc_enable", "Infected devices"),
                ):
                    flag = read(f"nvram_get({field})").get(field)
                    switches[title] = {"1": "on", "0": "off"}.get(str(flag), "unknown")
                security_feed.router_status(label, switches, len(state.usage or []))
            if STATIONS in parts:
                state.stations = wifi_stations(clients, mesh, mesh_clients)
            if LINE in parts:
                names = node_names(mesh)
                ports = state.ethernet_ports or {}
                for mac in online_nodes(mesh):
                    response = request("/get_port_status.cgi?" + urlencode({"node_mac": mac}))
                    node = "Main router" if mac == primary else names.get(mac, mac)
                    ports.update(node_ethernet_ports(response, mac, node, primary=mac == primary))
                state.ethernet_ports = ports or None
        if parts & {LINE, RESOURCES}:
            memory = read("memory_usage(appobj)").get("memory_usage")
            if isinstance(memory, dict):
                total = _counter(memory.get("mem_total"))
                used = _counter(memory.get("mem_used"))
                if total and used is not None and used <= total:
                    state.memory_percent = round(100 * used / total, 1)
            cpu = read("cpu_usage(appobj)").get("cpu_usage")
            if isinstance(cpu, dict):
                for key, value in cpu.items():
                    if not key.startswith("cpu") or not key.endswith("_total") or not key[3:-6].isdigit():
                        continue
                    total = _counter(value)
                    used = _counter(cpu.get(key.removesuffix("_total") + "_usage"))
                    if total and used is not None and used <= total:
                        state.cpu_ticks[key] = (total, used)
    finally:
        asuswrt._logout(router, base, token)
    return state


def _read_wan(state: RouterState, wan: dict[str, Any]) -> None:
    status = str(wan.get("wanlink_status", ""))
    if status in {"0", "1"}:
        state.connection = "Connected" if status == "1" else "Disconnected"
    if isinstance(ip := wan.get("wanlink_ipaddr"), str) and ip.strip():
        try:
            address = ip_address(ip.strip())
        except ValueError:
            pass
        else:
            if not address.is_unspecified:
                state.external_ip = str(address)
    dns = wan.get("wanlink_dns")
    if isinstance(dns, str):
        state.wan_dns = addresses(dns)
    wan_type = wan.get("wanlink_type")
    if isinstance(wan_type, str) and wan_type.strip():
        state.wan_type = wan_type.strip()[:32]
    state.connection_uptime = _counter(wan.get("wanlink_uptime"))


def _read_mesh(rows: object) -> list[MeshNode] | None:
    if not isinstance(rows, list) or not rows:
        return None
    result = []
    has_hop_counts = any(isinstance(row, dict) and (_counter(row.get("level")) or 0) > 0 for row in rows)
    for row in rows:
        if not isinstance(row, dict):
            return None
        level, online = _counter(row.get("level")), str(row.get("online", ""))
        if level is None or online not in {"0", "1"}:
            return None
        # Some XT8 builds report zero hops for all mesh members, including nodes.
        if has_hop_counts and level == 0:
            continue
        try:
            mac = normalize_mac(str(row.get("mac", "")))
        except ValueError:
            return None
        name = row.get("alias") or row.get("model_name")
        result.append(MeshNode(mac, str(name)[:120] if name else mac, online == "1"))
    return result
