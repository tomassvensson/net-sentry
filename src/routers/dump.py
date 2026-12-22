"""Save a router's raw answers to a fixed list of read-only queries, with personal data masked.

Used to learn what a router model really returns (field names, units, what is supported) before building on
it: ``python -m src.routers --dump``. Only queries on the allow-lists below are sent; they read status and
statistics and change nothing. Never queried: Wi-Fi passwords and keys, configuration export, phone books,
call lists, answering machines, user accounts.

Masked by default. The rule is "mask unless known to be harmless", because firmware adds fields and free text
can contain anything:
- kept: numbers (long ones only in counter, rate and time fields), dates, private IPv4 addresses, and short
  values of technical fields such as status, type, standard, mode, model and firmware version;
- MAC addresses keep their first half (the manufacturer prefix) and get a running number;
- names, SSIDs, serial numbers and user names become ``name-01`` etc., any other text ``text-01`` etc.
  (the same value, the same placeholder, so relations stay visible);
- public IPv4 and IPv6 addresses become ``public-ip-1``, unique-local ones ``local-ip-1`` and link-local
  ones with a real interface identifier (it can contain the MAC) ``link-local-ip-1``;
- session ids in paths are removed, and the router's configured name and host stay out of the file;
- the FRITZ!Box event log is left out unless asked for (it contains free text, which is then not masked).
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

FORMAT_VERSION = 2
_SERVICES_CALL = "tr64desc.xml services"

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
    ("WANDSLInterfaceConfig:1", "X_AVM-DE_GetDSLDiagnoseInfo", {}),
    ("WANCommonInterfaceConfig:1", "X_AVM-DE_GetAddonInfos", {}),
    ("WANDSLLinkConfig:1", "GetInfo", {}),
    ("WANDSLLinkConfig:1", "GetDSLLinkInfo", {}),
    ("WANDSLLinkConfig:1", "GetStatistics", {}),
    ("WANCommonInterfaceConfig:1", "GetTotalPacketsSent", {}),
    ("WANCommonInterfaceConfig:1", "GetTotalPacketsReceived", {}),
    ("WANPPPConnection:1", "GetLinkLayerMaxBitRates", {}),
    ("UserInterface:1", "GetInfo", {}),
    ("Time:1", "GetInfo", {}),
    ("WANEthernetLinkConfig:1", "GetEthernetLinkStatus", {}),
    ("WANPPPConnection:1", "GetInfo", {}),
    ("WANPPPConnection:1", "GetStatusInfo", {}),
    ("WANIPConnection:1", "GetStatusInfo", {}),
    ("WANIPConnection:1", "GetInfo", {}),
    ("Layer3Forwarding:1", "GetDefaultConnectionService", {}),
    *(
        (service, action, args)
        for service in ("WANPPPConnection:1", "WANIPConnection:1")
        for action, args in (
            ("GetExternalIPAddress", {}),
            ("X_AVM-DE_GetExternalIPv6Address", {}),
            ("X_GetDNSServers", {}),
            ("X_AVM-DE_GetDNSServer", {}),
            ("GetPortMappingNumberOfEntries", {}),
            ("GetGenericPortMappingEntry", {"NewPortMappingIndex": "0"}),
        )
    ),
    ("X_AVM-DE_UPnP:1", "GetInfo", {}),
    ("X_AVM-DE_RemoteAccess:1", "GetInfo", {}),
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
            ("GetPacketStatistics", {}),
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

# Keys whose values are always masked. Matched on the plain key: lower case, without "New", "X_AVM-DE_", "_".
_NAME_KEYS = (
    "name",
    "ssid",
    "serial",
    "user",
    "alias",
    "nick",
    "location",
    "contact",
    "password",
    "passphrase",
    "psk",
    "key",
    "token",
    "secret",
    "phone",
    "account",
    "provisioning",
    "uuid",
    "udn",
)
_SESSION_KEYS = {"sid", "session", "sessionid"}
# Product names, not the owner's.
_PRODUCT_KEYS = {"modelname", "manufacturername", "productname", "modelnumber", "firmwarename", "softwarename"}
# Fields whose values are technical vocabulary (if short and plain, see _PLAIN_RE).
_TECHNICAL_KEYS = _PRODUCT_KEYS | {
    "softwareversion",
    "hardwareversion",
    "version",
    "firmwareversion",
    "firmware",
    "devicefirmwareversion",
    "model",
    "manufacturer",
    "devicemanufacturer",
    "devicemodel",
    "productid",
    "odmpid",
    "firmver",
    "buildno",
    "extendno",
    "datapath",
    "profile",
    "currentprofile",
    "statuscode",
    "atucvendor",
    "aturvendor",
    "atuccountry",
    "aturcountry",
    "defaultconnectionservice",
    "lastconnectionerror",
    "transport",
    "band",
    "phymodes",
    "security",
    "meshrole",
    "channelwidth",
}
_TECHNICAL_ENDINGS = ("status", "state", "type", "types", "standard", "standards", "mode", "modes", "encapsulation")
_VOCABULARY = frozenset(
    [
        "up",
        "down",
        "true",
        "false",
        "yes",
        "no",
        "on",
        "off",
        "none",
        "auto",
        "unknown",
        "connected",
        "disconnected",
        "connecting",
        "ethernet",
        "dsl",
        "adsl",
        "vdsl",
        "pppoe",
        "dhcp",
        "static",
        "enabled",
        "disabled",
        "802.11",
        "homeplug",
        "tcp",
        "udp",
    ]
)
_PLAIN_RE = re.compile(r"[A-Za-z0-9 ._+/!(),-]{1,40}")
_NUMBERS_RE = re.compile(r"[-+]?\d+(?:\.\d+)?(?:(?:, ?|;|/| )[-+]?\d+(?:\.\d+)?)*")
_LONG_NUMBER_RE = re.compile(r"\d{9,}")
_COUNTER_KEY_RE = re.compile(
    r"bytes|packets|octets|blocks|update$|total|time|stamp|count|bps|rate|speed|received|sent|upload|download|connect|change|"
    r"^rx|^tx|rx$|tx$"
)
_DATE_RE = re.compile(r"\d{4}-\d\d-\d\d(?:[T ]\d\d:\d\d(?::\d\d)?(?:Z|[+-]\d\d:?\d\d)?)?|\d\d:\d\d(?::\d\d)?")
# Interface labels (FRITZ!Box mesh "AP:5G:0", "LAN:1", ASUS "eth0", "wl1"). Exact forms only: a looser pattern
# would let names like "Brians-Laptop" or "WLAN-Mueller" through.
_INTERFACE_RE = re.compile(
    r"(?:LAN|WLAN|WAN|AP|STA|UPLINK|PLC|DSL)(?::(?:\d{1,2}|[2-6]G)){1,3}|"
    r"(?:eth|wl|ath|ra|br|vlan)\d{1,2}(?:\.\d{1,4})?|br-lan"
)
_NODE_ID_RE = re.compile(r"[a-z]{1,4}-\d{1,5}")
_FILE_PATH_RE = re.compile(r"(/(?:[A-Za-z_-]{1,30}/)*[A-Za-z_-]{1,30}\.(?:lua|xml|json))(\?.*)?")
_MASKED_ADDRESS = (
    r"(?:\d{1,3}(?:\.\d{1,3}){3}|::1?|fe80::[0-9a-f]{1,4}|(?:public|local|link-local)-ip-\d+)(?:/\d{1,3})?"
)
_ADDRESSES_RE = re.compile(rf"{_MASKED_ADDRESS}(?:[,; ]+{_MASKED_ADDRESS})*")
_MAC_RE = re.compile(
    r"\b([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})[:-]"
    r"([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})\b"
)
_BARE_MAC_RE = re.compile("([0-9A-Fa-f]{2})" * 6)
_URL_RE = re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s'\"<>)]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_IPV6_RE = re.compile(
    r"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{1,4}:){2,7}(?::|[0-9A-Fa-f]{1,4})(?![0-9A-Za-z:])|"
    r"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{1,4}:)+:(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4})*)?"
)


def _plain_key(key: str) -> str:
    return key.removeprefix("New").replace("X_AVM-DE_", "").replace("X_AVM_DE_", "").replace("_", "").lower()


@dataclass
class Masker:
    """Consistent placeholders: the same original value always gets the same replacement."""

    macs: dict[str, str] = field(default_factory=dict)
    names: dict[str, str] = field(default_factory=dict)
    texts: dict[str, str] = field(default_factory=dict)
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

    def other(self, value: str) -> str:
        if value not in self.texts:
            self.texts[value] = f"text-{len(self.texts) + 1:02d}"
        return self.texts[value]

    def ip(self, match: re.Match[str]) -> str:
        text = match.group(0)
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            return text
        if address.is_loopback or address.is_unspecified:
            return text
        kind = "public"
        if address.version == 4:
            if address.is_private or address.is_link_local:
                return text
            # The carrier-grade NAT range is fixed by RFC 6598.
            if address in ipaddress.ip_network("100.64.0.0/10"):  # NOSONAR
                return text  # carrier-grade NAT, not reachable from the internet
        elif address.is_link_local:
            if int(address) & (2**64 - 1) < 0x10000:
                return text  # fe80::1: no MAC in it
            kind = "link-local"
        elif address in ipaddress.ip_network("fc00::/7"):
            kind = "local"  # the prefix is random per household, the rest can contain the MAC
        if text not in self.ips:
            number = sum(1 for done in self.ips.values() if done.startswith(f"{kind}-ip-")) + 1
            self.ips[text] = f"{kind}-ip-{number}"
        return self.ips[text]

    def text(self, value: str) -> str:
        """Addresses masked inside free text (our own error messages, opted-in log)."""
        value = _URL_RE.sub("<url>", value)
        value = _MAC_RE.sub(self.mac, value)
        value = _IPV4_RE.sub(self.ip, value)
        return _IPV6_RE.sub(self.ip, value)

    def value(self, value: str, key: str) -> str:  # noqa: PLR0911  # legacy: one return per redaction rule
        """One string of a router's answer: kept only if known to be harmless."""
        if not value.strip():
            return value
        plain = _plain_key(key)
        if plain in _SESSION_KEYS:
            return "<removed>"
        if plain == "devicelog":
            return self.text(value)
        if match := _MAC_RE.fullmatch(value):
            return self.mac(match)
        if ("mac" in plain or "bssid" in plain) and (match := _BARE_MAC_RE.fullmatch(value)):
            return self.mac(match)
        if plain not in _PRODUCT_KEYS and any(part in plain for part in _NAME_KEYS):
            return value if plain.endswith("name") and _INTERFACE_RE.fullmatch(value) else self.name(value)
        if plain.endswith("path") and (match := _FILE_PATH_RE.fullmatch(value)):
            return match[1] + ("?<removed>" if match[2] else "")
        if plain.endswith("uid") and _NODE_ID_RE.fullmatch(value):
            return value
        if _NUMBERS_RE.fullmatch(value):
            if not _LONG_NUMBER_RE.search(value) or _COUNTER_KEY_RE.search(plain):
                return value
            return self.other(value)  # could be an account or phone number
        if _DATE_RE.fullmatch(value) or value.lower() in _VOCABULARY:
            return value
        technical = plain in _TECHNICAL_KEYS or plain.endswith(_TECHNICAL_ENDINGS)
        identifier = _BARE_MAC_RE.search(value) or _LONG_NUMBER_RE.search(value)
        if technical and not identifier and _PLAIN_RE.fullmatch(value):
            return self.text(value)
        masked = self.text(value)
        return masked if _ADDRESSES_RE.fullmatch(masked) else self.other(value)

    def data(self, value: Any, key: str = "") -> Any:
        """Mask a parsed answer."""
        if isinstance(value, dict):
            return {self._key(str(k)): self.data(v, str(k)) for k, v in value.items()}
        if isinstance(value, list):
            return [self.data(item, key) for item in value]
        if isinstance(value, str):
            return self.value(value, key)
        if isinstance(value, int | float) and not isinstance(value, bool):
            masked = self.value(str(value), key)
            return value if masked == str(value) else masked
        return value

    def _key(self, key: str) -> str:
        masked = self.text(key)
        return masked if masked != key or re.fullmatch(r"[A-Za-z0-9_.:()-]{1,80}", key) else self.name(key)

    def calls(self, calls: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Mask the answers; which query it was stays readable."""
        result = []
        for call in calls:
            masked = dict(call)
            if "error" in call:
                masked["error"] = self.text(str(call["error"]))
            if "data" in call and call["call"] != _SERVICES_CALL:
                masked["data"] = self.data(call["data"])
            result.append(masked)
        return result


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
    if text.startswith("function "):  # ASUS wanlink(): one function per value
        found = re.findall(r"function (\w+)\(\)\s*\{\s*return\s*['\"]?([^'\";}]*)", text)
        if found:
            return dict(found)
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


def fritz_control_urls(router: RouterConfig, base: str) -> dict[str, str]:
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
    controls = fritz_control_urls(router, base)
    results: list[dict[str, Any]] = [{"call": _SERVICES_CALL, "ok": True, "data": sorted(controls)}]
    logged_in = False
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
            if not logged_in and "login failed" in str(exc):
                raise  # wrong credentials: retrying with every query would get the user blocked
            results.append({"call": name, "ok": False, "error": str(exc)})
            continue
        logged_in = True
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


def public_label(router: RouterConfig) -> str:
    """A label for files meant for sharing: the configured one can be a personal name or host."""
    return {"fritzbox": "FRITZ!Box", "asuswrt": "ASUS router"}.get(router.type, router.type)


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
    if mask:
        calls = [
            {**call, "error": str(call["error"]).replace(router.label, public_label(router))}
            if "error" in call
            else call
            for call in calls
        ]
    return {
        "tool": "net-sentry router dump",
        "format": FORMAT_VERSION,
        "created": datetime.now(UTC).replace(microsecond=0).isoformat(),
        "router": {"type": router.type, "label": public_label(router) if mask else router.label},
        "masked": mask,
        "calls": masker.calls(calls) if mask else calls,
        "summary": {
            "answered": sum(1 for call in calls if call["ok"]),
            "failed": sum(1 for call in calls if not call["ok"]),
            "masked_macs": len(masker.macs),
            "masked_names": len(masker.names),
            "masked_public_ips": sum(1 for done in masker.ips.values() if done.startswith("public-")),
            "masked_texts": len(masker.texts),
        },
    }
