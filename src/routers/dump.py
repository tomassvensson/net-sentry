"""Save a router's raw answers to a fixed list of read-only queries, with personal data masked.

Used to learn what a router model really returns (field names, units, what is supported) before building on
it: ``python -m src.routers --dump``. Only queries on the allow-lists below are sent; they read status and
statistics and change nothing. Never queried: Wi-Fi passwords and keys, configuration export, phone books,
call lists, answering machines, user accounts.

Masked by default (keep the structure, hide identities):
- MAC addresses keep their first half (the manufacturer prefix) and get a running number,
  e.g. ``DC:E5:5B:00:00:07``; the same MAC always gets the same number;
- names, SSIDs, serial numbers and user names become ``name-01`` etc. (the same value, the same placeholder,
  so shared names stay visible);
- public IP addresses become ``public-ip-1``; private and link-local addresses are kept;
- the FRITZ!Box event log is left out unless asked for (it contains free text).
"""

from __future__ import annotations

import ipaddress
import json
import re
import xml.etree.ElementTree as ET  # nosec B405 - see _xml_to_data
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode

from src.routers import asuswrt, fritzbox
from src.routers.base import RouterError, base_url, http_request

if TYPE_CHECKING:
    from src.config import RouterConfig

FORMAT_VERSION = 1

# FRITZ!Box TR-064: (service type without the "urn:dslforum-org:service:" prefix, action, arguments).
# Actions returning a "...Path" are followed: the file at that path (host list, Wi-Fi device list, mesh) is
# fetched and stored too.
FRITZBOX_QUERIES: tuple[tuple[str, str, dict[str, str]], ...] = (
    ("DeviceInfo:1", "GetInfo", {}),
    ("WANCommonInterfaceConfig:1", "GetCommonLinkProperties", {}),
    ("WANCommonInterfaceConfig:1", "GetTotalBytesSent", {}),
    ("WANCommonInterfaceConfig:1", "GetTotalBytesReceived", {}),
    ("WANCommonInterfaceConfig:1", "X_AVM-DE_GetOnlineMonitor", {"NewSyncGroupIndex": "0"}),
    ("WANDSLInterfaceConfig:1", "GetInfo", {}),
    ("WANDSLInterfaceConfig:1", "GetStatisticsTotal", {}),
    ("WANDSLInterfaceConfig:1", "X_AVM-DE_GetDSLInfo", {}),
    ("WANEthernetLinkConfig:1", "GetEthernetLinkStatus", {}),
    ("WANPPPConnection:1", "GetInfo", {}),
    ("WANPPPConnection:1", "GetStatusInfo", {}),
    ("WANIPConnection:1", "GetStatusInfo", {}),
    ("WANIPConnection:1", "GetInfo", {}),
    ("Layer3Forwarding:1", "GetDefaultConnectionService", {}),
    ("LANEthernetInterfaceConfig:1", "GetInfo", {}),
    ("LANEthernetInterfaceConfig:1", "GetStatistics", {}),
    ("LANHostConfigManagement:1", "GetInfo", {}),
    ("Hosts:1", "GetHostNumberOfEntries", {}),
    ("Hosts:1", "GetGenericHostEntry", {"NewIndex": "0"}),
    ("Hosts:1", "X_AVM-DE_GetHostListPath", {}),
    ("Hosts:1", "X_AVM-DE_GetMeshListPath", {}),
    *(
        (f"WLANConfiguration:{n}", action, args)
        for n in (1, 2, 3, 4)
        for action, args in (
            ("GetInfo", {}),
            ("GetTotalAssociations", {}),
            ("GetGenericAssociatedDeviceInfo", {"NewAssociatedDeviceIndex": "0"}),
            ("X_AVM-DE_GetWLANDeviceListPath", {}),
            ("GetStatistics", {}),
        )
    ),
)
_FRITZ_PREFIX = "urn:dslforum-org:service:"

# ASUS appGet.cgi hooks. Unknown hooks just come back empty or as an error on firmware without them.
ASUS_HOOKS: tuple[str, ...] = (
    "get_clientlist()",
    "get_allclientlist()",
    "get_wclientlist()",
    "get_cfg_clientlist()",
    "netdev(appobj)",
    "cpu_usage(appobj)",
    "memory_usage(appobj)",
    "uptime()",
    "wanlink()",
    "get_wan_unit()",
    "nvram_get(productid)",
    "nvram_get(odmpid)",
    "nvram_get(firmver)",
    "nvram_get(buildno)",
    "nvram_get(extendno)",
    "nvram_get(sw_mode)",
    "nvram_get(wl0_chanspec)",
    "nvram_get(wl1_chanspec)",
    "nvram_get(wl2_chanspec)",
    "nvram_get(wl0_bw)",
    "nvram_get(wl1_bw)",
    "nvram_get(wl2_bw)",
    "get_ethernet_wan_list()",
    "get_wan_lan_status()",
)

# Keys whose string values identify people or places. Matched on the lower-cased key without "New"/"X_AVM-DE_".
_SECRET_KEYS = ("name", "ssid", "serial", "user", "alias", "nick", "location", "contact")
# Keys containing "name" that describe the product, not the owner: kept.
_PRODUCT_KEYS = {"modelname", "manufacturername", "productname", "modelnumber", "firmwarename", "softwarename"}
# Interface labels (FRITZ!Box mesh "AP:5G:0", "LAN:1", ASUS "eth0", "wl1") describe the router, not people.
_INTERFACE_RE = re.compile(r"^(?:LAN|WLAN|WAN|AP|STA|UPLINK|PLC|DSL|eth|wl|ath|ra|br|vlan)[\w:.\-]{0,20}$", re.I)
_MAC_RE = re.compile(
    r"\b([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})[:-]"
    r"([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})\b"
)
_IPV4_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_IPV6_RE = re.compile(
    r"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{1,4}:){2,7}(?::|[0-9A-Fa-f]{1,4})(?![0-9A-Za-z:])|"
    r"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{1,4}:)+:(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4})*)?"
)


@dataclass
class Masker:
    """Consistent placeholders: the same original value always gets the same replacement."""

    macs: dict[str, str] = field(default_factory=dict)
    names: dict[str, str] = field(default_factory=dict)
    ips: dict[str, str] = field(default_factory=dict)

    def mac(self, match: re.Match[str]) -> str:
        original = ":".join(match.groups()).upper()
        if original not in self.macs:
            number = len(self.macs) + 1
            suffix = ":".join(f"{number >> shift & 255:02X}" for shift in (16, 8, 0))
            self.macs[original] = ":".join(match.groups()[:3]).upper() + ":" + suffix
        return self.macs[original]

    def name(self, value: str) -> str:
        if not value.strip():
            return value
        if value not in self.names:
            self.names[value] = f"name-{len(self.names) + 1:02d}"
        return self.names[value]

    def ip(self, match: re.Match[str]) -> str:
        text = match.group(0)
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            return text
        if address.is_private or address.is_link_local or address.is_loopback or address.is_unspecified:
            return text
        if address.version == 4 and address in ipaddress.ip_network("100.64.0.0/10"):
            return text  # carrier-grade NAT, not reachable from the internet
        if text not in self.ips:
            self.ips[text] = f"public-ip-{len(self.ips) + 1}"
        return self.ips[text]

    def text(self, value: str) -> str:
        value = _MAC_RE.sub(self.mac, value)
        value = _IPV4_RE.sub(self.ip, value)
        return _IPV6_RE.sub(self.ip, value)

    def data(self, value: Any, key: str = "") -> Any:
        """Mask a parsed structure: identifying keys by name, MACs and public IPs everywhere."""
        if isinstance(value, dict):
            return {self.text(str(k)): self.data(v, str(k)) for k, v in value.items()}
        if isinstance(value, list):
            return [self.data(item, key) for item in value]
        if isinstance(value, str):
            plain = key.removeprefix("New").replace("X_AVM-DE_", "").replace("_", "").lower()
            if (
                plain not in _PRODUCT_KEYS
                and any(part in plain for part in _SECRET_KEYS)
                and not _INTERFACE_RE.match(value)
            ):
                return self.name(value)
            return self.text(value)
        return value


def _xml_to_data(body: bytes) -> Any:
    """Generic XML -> dicts/lists/strings (repeated tags become lists, attributes are dropped)."""
    # Python 3.13's bundled expat limits entity expansion and ElementTree never fetches external entities.
    root = ET.fromstring(body)  # nosec B314

    def convert(element: ET.Element) -> Any:
        children = list(element)
        if not children:
            return (element.text or "").strip()
        result: dict[str, Any] = {}
        for child in children:
            tag = child.tag.rsplit("}", 1)[-1]
            value = convert(child)
            if tag in result:
                if not isinstance(result[tag], list):
                    result[tag] = [result[tag]]
                result[tag].append(value)
            else:
                result[tag] = value
        return result

    return {root.tag.rsplit("}", 1)[-1]: convert(root)}


def _parse_body(body: bytes) -> Any:
    text = body.decode("utf-8", errors="replace").strip()
    if text.startswith(("{", "[")):
        try:
            return json.loads(text)
        except ValueError:
            pass
    if text.startswith("<"):
        try:
            return _xml_to_data(body)
        except ET.ParseError:
            pass
    return text


def _fritz_control_urls(router: RouterConfig, base: str) -> dict[str, str]:
    """Service type (without prefix) -> control URL, from the box's TR-064 description."""
    description = _xml_to_data(http_request(router, base + "/tr64desc.xml").body)
    urls: dict[str, str] = {}

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            service = node.get("serviceType")
            if isinstance(service, str) and isinstance(node.get("controlURL"), str):
                urls[service.removeprefix(_FRITZ_PREFIX)] = node["controlURL"]
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(description)
    return urls


def _dump_fritzbox(router: RouterConfig, include_log: bool) -> list[dict[str, Any]]:
    base = base_url(router)
    controls = _fritz_control_urls(router, base)
    results: list[dict[str, Any]] = [{"call": "tr64desc.xml services", "ok": True, "data": sorted(controls)}]
    for service, action, arguments in FRITZBOX_QUERIES:
        name = f"{service}#{action}" + (f"({', '.join(f'{k}={v}' for k, v in arguments.items())})" if arguments else "")
        if service not in controls:
            results.append({"call": name, "ok": False, "error": "service not offered by this box"})
            continue
        try:
            data: dict[str, Any] = dict(
                fritzbox._soap(
                    router, base, action, arguments, service=_FRITZ_PREFIX + service, control_url=controls[service]
                )
            )
        except (RouterError, fritzbox._SoapFaultError) as exc:
            results.append({"call": name, "ok": False, "error": str(exc)})
            continue
        if "NewDeviceLog" in data and not include_log:
            data["NewDeviceLog"] = f"<{len(data['NewDeviceLog'].splitlines())} log lines left out; use --include-log>"
        results.append({"call": name, "ok": True, "data": data})
        for key, path in data.items():
            if key.endswith("Path") and isinstance(path, str) and path.startswith("/") and not path.startswith("//"):
                try:
                    content = _parse_body(http_request(router, base + path).body)
                    results.append({"call": f"{name} -> file", "ok": True, "data": content})
                except RouterError as exc:
                    results.append({"call": f"{name} -> file", "ok": False, "error": str(exc)})
    return results


def _dump_asuswrt(router: RouterConfig) -> list[dict[str, Any]]:
    base = base_url(router)
    token = asuswrt._login(router, base)
    results: list[dict[str, Any]] = []
    try:
        for hook in ASUS_HOOKS:
            try:
                response = http_request(
                    router, f"{base}/appGet.cgi?{urlencode({'hook': hook})}", headers=asuswrt._headers(base, token)
                )
                results.append({"call": hook, "ok": True, "data": _parse_body(response.body)})
            except RouterError as exc:
                results.append({"call": hook, "ok": False, "error": str(exc)})
    finally:
        asuswrt._logout(router, base, token)
    return results


def dump_router(router: RouterConfig, *, mask: bool = True, include_log: bool = False) -> dict[str, Any]:
    """All allow-listed read-only answers of one router, masked unless ``mask`` is False.

    Raises:
        RouterError: The router cannot be reached or the login fails.
    """
    if router.type == "fritzbox":
        calls = _dump_fritzbox(router, include_log)
    elif router.type == "asuswrt":
        calls = _dump_asuswrt(router)
    else:
        raise RouterError(f"{router.label}: no dump support for router type {router.type!r}")
    masker = Masker()
    return {
        "tool": "net-sentry router dump",
        "format": FORMAT_VERSION,
        "created": datetime.now(UTC).replace(microsecond=0).isoformat(),
        "router": {"type": router.type, "label": router.label},
        "masked": mask,
        "calls": masker.data(calls) if mask else calls,
        "summary": {
            "answered": sum(1 for call in calls if call["ok"]),
            "failed": sum(1 for call in calls if not call["ok"]),
            "masked_macs": len(masker.macs),
            "masked_names": len(masker.names),
            "masked_public_ips": len(masker.ips),
        },
    }
