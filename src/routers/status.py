"""Read-only FRITZ!Box state for the internet and router alerts.

Field names are from AVM's TR-064 documents (https://fritz.com/en/pages/interfaces). Everything is optional:
None means "not reported", which no alert may take for "zero" or "gone".
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, NotRequired, TypedDict

from src.oui_lookup import normalize_mac
from src.routers import fritzbox
from src.routers.base import RouterError, base_url, http_request
from src.routers.dump import fritz_control_urls
from src.routers.priority import DevicePriority, priorities_from_hosts
from src.routers.stations import (
    Radio,
    Station,
    Usage,
    add_wifi_list,
    latency_from_mesh,
    radios_from_mesh,
    stations_from_mesh,
    usage_from_mesh,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

    from src.config import RouterConfig

logger = logging.getLogger(__name__)

INTERNET, DSL, EXPOSURE, DNS, DEVICE, MESH, GUESTS = "internet", "dsl", "exposure", "dns", "device", "mesh", "guests"
# For the history: LINE is the connection and DSL plus traffic totals, STATIONS Wi-Fi and traffic per device.
LINE, STATIONS = "line", "stations"
AUDIT = "audit"
RESOURCES = "resources"
LOGIN_BACKOFF_SECONDS = 30 * 60
# The connection, uptime and DSL line are read every cycle (a few tiny requests). The rest changes rarely, and
# the host and mesh lists are large, so those are read every five minutes.
POLL_SECONDS = {AUDIT: 300, EXPOSURE: 300, DNS: 300, MESH: 300, GUESTS: 300, STATIONS: 300}
_TIMER_SLACK = 5
_NOT_SET = ("0.0.0.0", "::")  # nosec B104 - only compared, never bound
_MAX_MAPPINGS = 200
_MAX_FAILED_REQUESTS = 2
_PREFIX = "urn:dslforum-org:service:"
_END_OF_LIST = "713"  # SpecifiedArrayIndexInvalid


@dataclass(frozen=True, order=True)
class PortMapping:
    """One enabled port forwarding."""

    protocol: str
    external_port: int
    client: str
    internal_port: int
    remote_host: str = ""
    description: str = field(default="", compare=False)


@dataclass(frozen=True)
class MeshNode:
    """A repeater or other slave of the mesh."""

    mac: str
    name: str
    connected: bool


@dataclass(frozen=True)
class GuestClient:
    """A host on the guest network that is online."""

    mac: str
    name: str | None
    ip: str | None


class EthernetLink(TypedDict):
    up: bool
    speed_mbps: int
    max_mbps: NotRequired[int]
    port: NotRequired[str]
    node: NotRequired[str]
    client_macs: NotRequired[list[str]]


@dataclass
class RouterState:
    """What one router reported in this cycle."""

    router: str
    reachable: bool = True
    error: str | None = None
    uptime: int | None = None
    firmware: str | None = None
    connection: str | None = None
    connection_error: str | None = None
    connection_uptime: int | None = None
    external_ip: str | None = None
    dsl_status: str | None = None
    rate_down_kbit: int | None = None
    rate_up_kbit: int | None = None
    margin_down_db: float | None = None
    margin_up_db: float | None = None
    crc_errors: int | None = None
    retrains: int | None = None
    audit: dict[str, str] | None = None
    mappings: list[PortMapping] | None = None
    remote_access: bool | None = None
    wan_dns: list[str] | None = None
    lan_dns: list[str] | None = None
    mesh: list[MeshNode] | None = None
    guests: list[GuestClient] | None = None
    rate_max_down_kbit: int | None = None
    rate_max_up_kbit: int | None = None
    attenuation_down_db: float | None = None
    attenuation_up_db: float | None = None
    crc_exchange: int | None = None
    fec_errors: int | None = None
    errored_seconds: int | None = None
    severe_seconds: int | None = None  # severely errored seconds, at your router
    fec_exchange: int | None = None  # corrected errors counted at the exchange
    bytes_received: int | None = None
    bytes_sent: int | None = None
    used_down_bps: int | None = None
    used_up_bps: int | None = None
    stations: list[Station] | None = None
    usage: list[Usage] | None = None
    radios: list[Radio] | None = None
    prio_realtime_bps: int | None = None
    prio_high_bps: int | None = None
    prio_default_bps: int | None = None
    prio_low_bps: int | None = None
    priorities: list[DevicePriority] | None = None
    wan_type: str | None = None
    memory_percent: float | None = None
    cpu_percent: float | None = None
    cpu_ticks: dict[str, tuple[int, int]] = field(default_factory=dict, repr=False)
    ethernet_ports: dict[str, EthernetLink] | None = None
    wired_clients: dict[str, str | None] | None = None
    active_lan_macs: set[str] = field(default_factory=set)
    offline_lan_macs: set[str] = field(default_factory=set)
    vpn_peers: list[str] | None = None
    latency_by_mac: dict[str, tuple[int, int]] = field(default_factory=dict)


def number(value: str | None) -> int | None:
    """A TR-064 number, or None."""
    try:
        return int(value) if value not in (None, "") else None
    except ValueError:
        return None


def addresses(value: str | None) -> list[str] | None:
    """A list of servers, sorted, or None if there is none."""
    found = sorted({part for part in (value or "").replace(",", " ").split() if part not in _NOT_SET})
    return found or None


class _Box:
    """One polling round against one box."""

    def __init__(self, router: RouterConfig) -> None:
        self.router = router
        self.base = base_url(router)
        self.controls = fritz_control_urls(router, self.base)
        self.failed_requests = 0
        # The mesh file is large and both the mesh alert and the history need it: read once per round.
        self.topology: dict[str, Any] | None = None
        self.topology_read = False
        # The host list likewise, for guests and prioritization.
        self.host_items: list[Any] | None = None
        self.hosts_read = False

    def call(self, service: str, action: str, arguments: dict[str, str] | None = None) -> dict[str, str]:
        """One action; raises on any failure."""
        if service not in self.controls:
            raise fritzbox._SoapFaultError("-", f"{service} is not offered by this box")
        return fritzbox._soap(
            self.router, self.base, action, arguments, service=_PREFIX + service, control_url=self.controls[service]
        )

    def ask(self, service: str, action: str, args: dict[str, str] | None = None) -> dict[str, str]:
        """One action whose absence is fine; a box that stopped answering ends the round."""
        try:
            return self.call(service, action, args)
        except fritzbox._SoapFaultError as exc:
            logger.debug("%s: %s#%s: %s", self.router.label, service, action, exc)
        except RouterError:
            self.failed_requests += 1
            if self.failed_requests >= _MAX_FAILED_REQUESTS:
                raise
        return {}

    def file(self, path: str) -> bytes | None:
        """A file whose path an action returned."""
        if not path.startswith("/") or path.startswith("//"):
            return None
        try:
            return http_request(self.router, self.base + path).body
        except RouterError:
            self.failed_requests += 1
            return None


def fetch_state(router: RouterConfig, label: str, wanted: Iterable[str]) -> RouterState:
    """Query only what the wanted parts need.

    Raises:
        RouterError: Unreachable, or the login was refused.
    """
    parts = set(wanted)
    if LINE in parts:
        parts |= {INTERNET, DSL}
    if AUDIT in parts:
        parts.add(EXPOSURE)
    box = _Box(router)
    state = RouterState(router=label)
    try:
        info = box.call("DeviceInfo:1", "GetInfo")  # first, so a refused login ends the round after one attempt
    except fritzbox._SoapFaultError as exc:
        raise RouterError(f"{router.label}: {exc}. {fritzbox.AUTH_HINT}") from None
    state.uptime = number(info.get("NewUpTime"))
    state.firmware = info.get("NewSoftwareVersion") or None
    if parts & {INTERNET, EXPOSURE, DNS}:
        default = box.ask("Layer3Forwarding:1", "GetDefaultConnectionService").get("NewDefaultConnectionService", "")
        wan = "WANPPPConnection:1"
        if "WANIPConnection" in default or wan not in box.controls:
            wan = "WANIPConnection:1"
        if INTERNET in parts:
            _read_connection(box, state, wan)
        if EXPOSURE in parts:
            state.mappings = _read_mappings(box, wan)
            enabled = box.ask("X_AVM-DE_RemoteAccess:1", "GetInfo").get("NewEnabled")
            state.remote_access = enabled == "1" if enabled in ("0", "1") else None
        if DNS in parts:
            state.wan_dns = addresses(box.ask(wan, "X_GetDNSServers").get("NewDNSServers"))
            lan = box.ask("LANHostConfigManagement:1", "GetInfo")
            state.lan_dns = addresses(lan.get("NewDNSServers"))
    if AUDIT in parts:
        from src.routers.audit import fritz

        state.audit = fritz(box, state)
    if DSL in parts:
        _read_dsl(box, state)
    if LINE in parts:
        _read_usage(box, state)
        _read_classes(box, state)
    if STATIONS in parts:
        _read_stations(box, state)
        if (hosts := _read_hosts(box)) is not None:
            state.vpn_peers = _vpn_peers(hosts)
            state.priorities = priorities_from_hosts(box.router, hosts)
            state.active_lan_macs = _active_lan_macs(hosts)
            state.offline_lan_macs = _lan_macs(hosts, "0") - state.active_lan_macs
    if MESH in parts:
        state.mesh = _read_mesh(box)
    if GUESTS in parts:
        state.guests = _read_guests(box)
    return state


def _read_connection(box: _Box, state: RouterState, wan: str) -> None:
    info = box.ask(wan, "GetStatusInfo")
    state.connection = info.get("NewConnectionStatus") or None
    state.connection_error = info.get("NewLastConnectionError") or None
    state.connection_uptime = number(info.get("NewUptime"))
    address = box.ask(wan, "GetExternalIPAddress").get("NewExternalIPAddress")
    state.external_ip = address if address and address not in _NOT_SET else None


def _read_dsl(box: _Box, state: RouterState) -> None:
    info = box.ask("WANDSLInterfaceConfig:1", "GetInfo")
    if not info or info.get("NewEnable") == "0":
        return  # fibre, cable or an external modem
    state.dsl_status = info.get("NewStatus") or None
    if state.dsl_status == "Up":
        state.rate_down_kbit = number(info.get("NewDownstreamCurrRate")) or None
        state.rate_up_kbit = number(info.get("NewUpstreamCurrRate")) or None
        # AVM's document gives no unit; boxes report tenths of a dB (70 = 7 dB).
        down, up = number(info.get("NewDownstreamNoiseMargin")), number(info.get("NewUpstreamNoiseMargin"))
        state.margin_down_db = down / 10 if down is not None else None
        state.margin_up_db = up / 10 if up is not None else None
        state.rate_max_down_kbit = number(info.get("NewDownstreamMaxRate")) or None
        state.rate_max_up_kbit = number(info.get("NewUpstreamMaxRate")) or None
        down, up = number(info.get("NewDownstreamAttenuation")), number(info.get("NewUpstreamAttenuation"))
        # 0 and impossibly large values mean "not available".
        state.attenuation_down_db = down / 10 if down is not None and 0 < down < 2000 else None
        state.attenuation_up_db = up / 10 if up is not None and 0 < up < 2000 else None
    statistics = box.ask("WANDSLInterfaceConfig:1", "GetStatisticsTotal")
    state.crc_errors = number(statistics.get("NewCRCErrors"))
    state.retrains = number(statistics.get("NewLinkRetrain"))
    state.crc_exchange = number(statistics.get("NewATUCCRCErrors"))
    state.fec_errors = number(statistics.get("NewFECErrors"))
    state.errored_seconds = number(statistics.get("NewErroredSecs"))
    state.severe_seconds = number(statistics.get("NewSeverelyErroredSecs"))
    state.fec_exchange = number(statistics.get("NewATUCFECErrors"))


def _read_mappings(box: _Box, wan: str) -> list[PortMapping] | None:
    count = number(box.ask(wan, "GetPortMappingNumberOfEntries").get("NewPortMappingNumberOfEntries"))
    if count is None:
        return None
    found = []
    for index in range(min(count, _MAX_MAPPINGS)):
        try:
            entry = box.call(wan, "GetGenericPortMappingEntry", {"NewPortMappingIndex": str(index)})
        except fritzbox._SoapFaultError as exc:
            if exc.code == _END_OF_LIST:
                break
            return None  # an incomplete list would look like openings that were removed and added
        except RouterError:
            return None
        external = number(entry.get("NewExternalPort"))
        if entry.get("NewEnabled") == "0" or external is None:
            continue
        mapping = PortMapping(
            protocol=entry.get("NewProtocol", "").upper(),
            external_port=external,
            client=entry.get("NewInternalClient", ""),
            internal_port=number(entry.get("NewInternalPort")) or external,
            remote_host="" if (host := entry.get("NewRemoteHost", "")) in _NOT_SET else host,
            description=entry.get("NewPortMappingDescription", ""),
        )
        found.append(mapping)
    return found


def mean_bits_per_second(samples: str | None) -> int | None:
    """The average of a comma-separated list of bytes per second, in bit/s."""
    found = [value for part in (samples or "").split(",") if (value := number(part.strip())) is not None]
    return round(8 * sum(found) / len(found)) if found else None


def _read_usage(box: _Box, state: RouterState) -> None:
    common = "WANCommonInterfaceConfig:1"
    link = box.ask(common, "GetCommonLinkProperties")
    state.used_down_bps = mean_bits_per_second(link.get("NewX_AVM-DE_DownstreamCurrentUtilization"))
    state.used_up_bps = mean_bits_per_second(link.get("NewX_AVM-DE_UpstreamCurrentUtilization"))
    state.bytes_received = number(box.ask(common, "GetTotalBytesReceived").get("NewTotalBytesReceived"))
    state.bytes_sent = number(box.ask(common, "GetTotalBytesSent").get("NewTotalBytesSent"))


def _read_classes(box: _Box, state: RouterState) -> None:
    """Upload per priority class. AVM documents bytes per second, and they add up to the upload exactly."""
    monitor = box.ask("WANCommonInterfaceConfig:1", "X_AVM-DE_GetOnlineMonitor", {"NewSyncGroupIndex": "0"})
    for name in ("prio_realtime_bps", "prio_high_bps", "prio_default_bps", "prio_low_bps"):
        setattr(state, name, mean_bits_per_second(monitor.get(f"New{name}")))


def _read_stations(box: _Box, state: RouterState) -> None:
    stations: list[Station] | None = None
    if (topology := _read_topology(box)) is not None:
        try:
            state.latency_by_mac = latency_from_mesh(topology)
            stations, state.usage = stations_from_mesh(topology), usage_from_mesh(topology)
            state.radios = radios_from_mesh(topology)
        except (ValueError, TypeError, AttributeError):
            logger.debug("%s: unexpected mesh topology", box.router.label, exc_info=True)
    # The same file from every WLANConfiguration service, so one is enough.
    answer = box.ask("WLANConfiguration:1", "X_AVM-DE_GetWLANDeviceListPath")
    if body := box.file(answer.get("NewX_AVM-DE_WLANDeviceListPath", "")):
        try:
            items = list(fritzbox._parse_xml(box.router, body).iter("Item"))
        except RouterError:
            logger.debug("%s: unreadable Wi-Fi device list", box.router.label, exc_info=True)
        else:
            entries = [{fritzbox._local(child.tag): (child.text or "").strip() for child in item} for item in items]
            stations = add_wifi_list(stations or [], entries)
    state.stations = stations


def _read_topology(box: _Box) -> dict[str, Any] | None:
    if box.topology_read:
        return box.topology
    box.topology_read = True
    path = box.ask("Hosts:1", "X_AVM-DE_GetMeshListPath").get("NewX_AVM-DE_MeshListPath", "")
    if body := box.file(path):
        try:
            data = json.loads(body)
        except ValueError:
            logger.debug("%s: unreadable mesh topology", box.router.label, exc_info=True)
        else:
            box.topology = data if isinstance(data, dict) else None
    return box.topology


def _read_mesh(box: _Box) -> list[MeshNode] | None:
    topology = _read_topology(box)
    if topology is None:
        return None
    try:
        return mesh_slaves(topology)
    except (ValueError, TypeError, AttributeError):
        logger.debug("%s: unreadable mesh topology", box.router.label, exc_info=True)
        return None


def mesh_slaves(topology: dict[str, Any]) -> list[MeshNode] | None:
    """The meshed slaves and whether any of their links is connected (node ids change between requests)."""
    nodes = topology.get("nodes")
    if not isinstance(nodes, list):
        return None
    found = []
    for node in nodes:
        if not node.get("is_meshed") or node.get("mesh_role") != "slave":
            continue
        try:
            mac = normalize_mac(node.get("device_mac_address") or "")
        except ValueError:
            continue
        links = [link for port in node.get("node_interfaces") or [] for link in port.get("node_links") or []]
        name = node.get("device_friendly_name") or node.get("device_name") or mac
        found.append(MeshNode(mac, str(name), any(link.get("state") == "CONNECTED" for link in links)))
    return found


def _read_hosts(box: _Box) -> list[Any] | None:
    if box.hosts_read:
        return box.host_items
    box.hosts_read = True
    path = box.ask("Hosts:1", "X_AVM-DE_GetHostListPath").get("NewX_AVM-DE_HostListPath", "")
    if (body := box.file(path)) is not None:
        try:
            box.host_items = list(fritzbox._parse_xml(box.router, body).iter("Item"))
        except RouterError:
            logger.debug("%s: unreadable host list", box.router.label, exc_info=True)
    return box.host_items


def _active_lan_macs(items: list[Any]) -> set[str]:
    return _lan_macs(items, "1")


def _lan_macs(items: list[Any], flag: str) -> set[str]:
    """Host list entries explicitly marked online or offline, excluding VPN peers."""
    active = set()
    for item in items:
        entry = {fritzbox._local(child.tag): (child.text or "").strip() for child in item}
        if entry.get("Active") == flag and entry.get("X_AVM-DE_VPN", "0") == "0":
            try:
                active.add(normalize_mac(entry.get("MACAddress", "")))
            except ValueError:
                continue
    return active


def _read_guests(box: _Box) -> list[GuestClient] | None:
    items = _read_hosts(box)
    if items is None:
        return None
    entries = [{fritzbox._local(child.tag): (child.text or "").strip() for child in item} for item in items]
    if entries and not any("X_AVM-DE_Guest" in entry for entry in entries):
        return None  # firmware without the guest flag
    guests = []
    for entry in entries:
        if entry.get("X_AVM-DE_Guest") != "1" or entry.get("Active") != "1":
            continue
        try:
            mac = normalize_mac(entry.get("MACAddress", ""))
        except ValueError:
            continue
        guests.append(GuestClient(mac, entry.get("HostName") or None, entry.get("IPAddress") or None))
    return guests


class RouterPoller:
    """Polls each cycle, but leaves a box alone for a while after it refused the login."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._refused: dict[str, float] = {}
        self._read_at: dict[tuple[str, str], float] = {}
        self._asus_previous: dict[str, tuple[float, RouterState]] = {}

    def poll(self, routers: list[RouterConfig], wanted: Iterable[str]) -> list[RouterState]:
        """Return freshly polled router states, including failures."""
        from src.routers.asus_status import ASUS_PARTS, ASUS_POLL_SECONDS

        parts = set(wanted)
        states = []
        labels: set[str] = set()
        for router in routers:
            label = router.label if router.label not in labels else f"{router.label} at {router.url}"
            labels.add(label)
            supported = parts
            if router.type == "asuswrt":
                supported = parts & ASUS_PARTS
                if not supported:
                    continue
                key = (router.url, "asuswrt")
                now = self._clock()
                if key in self._read_at and now - self._read_at[key] < ASUS_POLL_SECONDS:
                    continue
            elif router.type != "fritzbox":
                continue
            state = self._poll_one(router, label, supported)
            if state is not None:
                states.append(state)
                if router.type == "asuswrt":
                    self._read_at[(router.url, "asuswrt")] = self._clock()
        return states

    def _poll_one(self, router: RouterConfig, label: str, parts: set[str]) -> RouterState | None:
        # A corrected password is tried at once.
        password = router.resolved_password()
        if router.type == "asuswrt" and not password:
            return RouterState(router=label, error=f"{label}: router password is missing.")
        secret = "\0".join((router.url, router.username, password))
        key = hashlib.sha256(secret.encode()).hexdigest()
        now = self._clock()
        if now < self._refused.get(key, 0):
            # A skipped poll is neither another failed attempt nor a recovery.
            return None
        due = {part for part in parts if self._is_due(key, part, now)}
        try:
            if router.type == "asuswrt":
                from src.routers.asus_status import fetch_asus_state

                state = fetch_asus_state(router, label, due)
                self._asus_rates(key, now, state)
            else:
                state = fetch_state(router, label, due)
        except RouterError as exc:
            message = str(exc)
            answered = "login failed" in message or "UPnP error" in message
            if answered:
                self._refused[key] = self._clock() + LOGIN_BACKOFF_SECONDS
            return RouterState(router=label, reachable=answered, error=message)
        self._refused.pop(key, None)
        self._read_at.update({(key, part): now for part in due})
        return state

    def _asus_rates(self, key: str, now: float, state: RouterState) -> None:
        previous = self._asus_previous.get(key)
        self._asus_previous[key] = (now, state)
        if previous is None or not 0 < (elapsed := now - previous[0]) <= 900:
            return
        before = previous[1]
        for counter, rate in (("bytes_received", "used_down_bps"), ("bytes_sent", "used_up_bps")):
            old, new = getattr(before, counter), getattr(state, counter)
            if old is not None and new is not None and 0 <= (bps := (new - old) * 8 / elapsed) <= 25e9:
                setattr(state, rate, round(bps))
        total_delta = used_delta = 0
        if not state.cpu_ticks or state.cpu_ticks.keys() != before.cpu_ticks.keys():
            return
        for core, (total, used) in state.cpu_ticks.items():
            old_total, old_used = before.cpu_ticks[core]
            if not 0 <= used - old_used <= total - old_total:
                return
            total_delta += total - old_total
            used_delta += used - old_used
        if total_delta:
            state.cpu_percent = round(100 * used_delta / total_delta, 1)

    def _is_due(self, key: str, part: str, now: float) -> bool:
        last = self._read_at.get((key, part))
        return last is None or now - last >= POLL_SECONDS.get(part, 0) - _TIMER_SLACK


poller = RouterPoller()


def _vpn_peers(items: list[Any]) -> list[str]:
    peers = []
    for item in items:
        fields = {fritzbox._local(child.tag): (child.text or "").strip() for child in item}
        if fields.get("X_AVM-DE_VPN") == "1" and fields.get("Active") == "1":
            peers.append(fields.get("HostName") or fields.get("IPAddress") or "Unnamed VPN peer")
    return peers
