"""Read-only router configuration snapshots. Never request password or key lists."""

from __future__ import annotations

import hashlib
import html
import ipaddress
import re
from typing import TYPE_CHECKING, Any

from src.routers import fritzbox
from src.routers.base import RouterError

if TYPE_CHECKING:
    from collections.abc import Callable

    from src.routers.status import RouterState, _Box

FLAGS = {
    "misc_http_x": "WAN administration",
    "wan0_upnp_enable": "UPnP",
    "wps_enable": "WPS",
    "fw_enable_x": "Firewall",
    "vts_enable_x": "Port forwarding",
    "wrs_protect_enable": "AiProtection",
    "wrs_vp_enable": "Two-way IPS",
    "wrs_mals_enable": "Malicious sites blocking",
    "wrs_cc_enable": "Infected device blocking",
}
MODES = {
    "open": "Open",
    "none": "Open",
    "shared": "WEP",
    "basic": "WEP",
    "psk": "WPA",
    "wpa": "WPA",
    "pskpsk2": "WPA/WPA2",
    "wpaand11i": "WPA/WPA2",
    "wpawpa2": "WPA/WPA2",
    "psk2": "WPA2",
    "11i": "WPA2",
    "wpa2": "WPA2",
    "psk2sae": "WPA2/WPA3",
    "11iandwpa3": "WPA2/WPA3",
    "sae": "WPA3",
    "wpa3": "WPA3",
    "owe": "OWE",
    "owetrans": "OWE transition",
}
LEVELS = {
    "Open": 0,
    "WEP": 1,
    "WPA": 2,
    "WPA/WPA2": 2,
    "WPA2": 3,
    "WPA2/WPA3": 4,
    "WPA3": 5,
    "OWE": 1,
    "OWE transition": 0,
}
BASE = ("WAN administration", "UPnP", "WPS", "DMZ host", "Forwarding rules", "Firewall", "VPN accounts")


def switch(raw: object) -> str:
    return {"0": "Off", "1": "On", "true": "On", "false": "Off"}.get(str(raw).lower(), "")


def risk(name: str, value: str) -> bool:
    if name.startswith("Wi-Fi "):
        return LEVELS.get(value, 3) < 3
    if name.startswith("WPS "):
        return value == "On"
    if name == "DMZ host":
        return value not in ("", "Off")
    if name in ("Firewall", "IPv6 firewall", "AiProtection"):
        return value == "Off"
    return name in ("Wildcard forwarding", "WAN administration", "UPnP", "WPS", "Port forwarding") and value == "On"


def _rules(entries: list[str]) -> str:
    if not entries:
        return "None"
    digest = hashlib.sha256("\n".join(sorted(entries)).encode()).hexdigest()[:16]
    return f"{len(entries)} · {digest}"


def _asus_rules(raw: object) -> str:
    if not isinstance(raw, str):
        return ""
    text = html.unescape(raw.replace("&#60;", "<").replace("&#62;", ">").replace("&#60", "<").replace("&#62", ">"))
    rows = [row.split(">") for row in text.split("<") if row]
    if any(len(row) < 5 for row in rows):
        return ""
    return _rules([">".join(row[1:]) for row in rows])


def _host(raw: object) -> str:
    if raw == "":
        return "Off"
    try:
        address = ipaddress.IPv4Address(str(raw))
        return "Off" if address.is_unspecified else str(address)
    except ValueError:
        return ""


def asus(read: Callable[[str], dict[str, Any]]) -> dict[str, str]:
    radios = [f"wl{i}_auth_mode_x" for i in range(3)]
    slots = [f"wgs1_c{i}_enable" for i in range(1, 11)]
    data = {}
    for fields in (list(FLAGS), ["dmz_ip", "vts_rulelist", *radios], slots):
        batch = read(";".join(f"nvram_get({key})" for key in fields))
        if fields != slots and not any(k in batch for k in fields):
            for field in fields:
                batch.update(read(f"nvram_get({field})"))
        data.update(batch)
    result = {name: switch(data.get(key)) for key, name in FLAGS.items()}
    result["DMZ host"] = _host(data.get("dmz_ip"))
    result["Forwarding rules"] = _asus_rules(data.get("vts_rulelist"))
    result["VPN accounts"] = ""
    if not result["UPnP"]:
        result["UPnP"] = switch(read("nvram_get(wan_upnp_enable)").get("wan_upnp_enable"))
    for i, key in enumerate(radios):
        result[f"Wi-Fi radio {i}"] = MODES.get(str(data.get(key)).lower(), "")
    for i, key in enumerate(slots, 1):
        if value := switch(data.get(key)):
            result[f"WireGuard peer slot {i}"] = value
    return result


def _accounts(box: _Box) -> str:
    raw = box.ask("LANConfigSecurity:1", "X_AVM-DE_GetUserList").get("NewX_AVM-DE_UserList")
    if not raw:
        return ""
    try:
        root = fritzbox._parse_xml(box.router, raw.encode())
    except RouterError:
        return ""
    names = [node.text for node in root.iter() if node.tag.rsplit("}", 1)[-1] == "Username" and node.text]
    return _rules(names) if names else ""


def fritz(box: _Box, state: RouterState) -> dict[str, str]:
    result = dict.fromkeys(BASE, "")
    result["WAN administration"] = switch(state.remote_access)
    result["Router accounts"] = _accounts(box)
    if "WANIPv6FirewallControl:1" in box.controls:
        firewall = box.ask("WANIPv6FirewallControl:1", "GetFirewallStatus")
        result["IPv6 firewall"] = switch(firewall.get("NewFirewallEnabled", firewall.get("FirewallEnabled")))
    upnp = box.ask("X_AVM-DE_UPnP:1", "GetInfo")
    result["UPnP"] = switch(upnp.get("NewEnable", upnp.get("NewEnabled")))
    if state.mappings is not None:
        result["Forwarding rules"] = _rules(
            [f"{m.protocol}|{m.external_port}|{m.client}|{m.internal_port}|{m.remote_host}" for m in state.mappings]
        )
        # A wildcard mapping is evidence of potential exposure, not proof of a configured DMZ.
        result["Wildcard forwarding"] = "On" if any(m.external_port == 0 for m in state.mappings) else "Off"
    for service in sorted(box.controls):
        if not re.fullmatch(r"WLANConfiguration:\d{1,2}", service):
            continue
        info = box.ask(service, "GetInfo")
        mode = str(info.get("NewBeaconType", "")).lower()
        result["Wi-Fi " + service.split(":")[1]] = MODES.get(mode, "")
        wps = box.ask(service, "X_AVM-DE_GetWPSInfo")
        enabled = switch(wps.get("NewX_AVM-DE_WPSEnable"))
        status = wps.get("NewX_AVM-DE_WPSStatus", "").lower()
        if not enabled:
            enabled = {"off": "Off", "active": "On", "inactive": "On"}.get(status, "")
        if enabled:
            result.pop("WPS", None)
            result["WPS " + service.split(":")[1]] = enabled
    return result
