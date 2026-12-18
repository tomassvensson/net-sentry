"""Wi-Fi clients and per-device traffic from a FRITZ!Box's mesh topology and Wi-Fi device list.

Mesh schema: https://fritz.support/resources/Mesh-Topology.pdf. In a link, ``rx`` is from node 2 to node 1
(normally client to access point, so the device's upload) and ``tx`` the other direction; rates are kbit/s,
``rcpi`` is dBm and 255 means unknown. A node's ``wan_counters`` count from the node's point of view: ``rx``
is what it received from the internet.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from src.ap_samples import ApReading, short_band
from src.oui_lookup import normalize_mac

_UNKNOWN = 255
_NO_MAC = "00:00:00:00:00:00"


_STANDARDS = ("a", "b", "g", "n", "ac", "ax", "be")
_GENERATION = {"be": 7, "ax": 6, "ac": 5, "n": 4}
_SECURITY = {"WPA3PSK": "WPA3", "WPA2_WPA3_MIXED": "WPA2/WPA3", "WPA2PSK": "WPA2", "WPA3": "WPA3", "WPA2": "WPA2"}
_SECURITY_ORDER = ("WPA3", "WPA2/WPA3", "WPA2")


@dataclass(frozen=True)
class WifiTraits:
    """What a client's Wi-Fi link supports, as far as the router reports it."""

    standards: str | None = None  # "a/n/ac/ax/be"
    security: str | None = None  # "WPA3"
    width_mhz: int | None = None
    streams: int | None = None  # spatial streams, the "2" of 2 x 2
    features: str | None = None  # "MLO,11k,11v"


def wifi_generation(standards: str | None) -> int | None:
    """The marketing number (Wi-Fi 4 to 7) of the newest standard in ``a/n/ac/ax``, if there is one."""
    found = {_GENERATION[name] for name in (standards or "").split("/") if name in _GENERATION}
    return max(found) if found else None


def _traits(interface: dict[str, Any]) -> WifiTraits:
    modes = {str(mode) for mode in interface.get("phymodes") or []}
    standards = "/".join(name for name in _STANDARDS if name in modes) or None
    width_text = str((interface.get("current_channel_info") or {}).get("channel_width") or "")  # "160 MHz"
    width = whole(width_text.split()[0]) if width_text.split() else None
    counts = [
        whole(entry[1])
        for key in ("supported_streams_tx", "supported_streams_rx")
        for entry in interface.get(key) or []
        if isinstance(entry, (list, tuple)) and len(entry) == 2
    ]
    streams = max((count for count in counts if count), default=None)
    features = [
        name
        for name, present in (
            ("MLO", bool(interface.get("mlo_modes"))),
            ("11k", interface.get("11k_friendly") is True),
            ("11v", interface.get("11v_friendly") is True),
        )
        if present
    ]
    return WifiTraits(
        standards, _SECURITY.get(str(interface.get("security"))), width, streams, ",".join(features) or None
    )


def merge_traits(found: list[WifiTraits]) -> WifiTraits:
    """One client with several links (bands): every standard and feature, the best security, the widest channel."""
    standards = {name for item in found for name in (item.standards or "").split("/") if name}
    features = {name for item in found for name in (item.features or "").split(",") if name}
    security = next((name for name in _SECURITY_ORDER if any(item.security == name for item in found)), None)
    return WifiTraits(
        "/".join(name for name in _STANDARDS if name in standards) or None,
        security,
        max((item.width_mhz for item in found if item.width_mhz), default=None),
        max((item.streams for item in found if item.streams), default=None),
        ",".join(name for name in ("MLO", "11k", "11v") if name in features) or None,
    )


@dataclass(frozen=True)
class Station:
    """A Wi-Fi client right now. ``macs`` has every address of the device, the main one first."""

    macs: tuple[str, ...]
    signal_dbm: int | None = None
    strength_percent: int | None = None
    band: str | None = None
    speed_down_kbit: int | None = None
    speed_up_kbit: int | None = None
    via: str | None = None  # the repeater, if not the box itself
    ssid: str | None = None
    connected_seconds: int | None = None
    traits: WifiTraits | None = None


@dataclass(frozen=True)
class Radio:
    """One radio of an access point of the router (the box or a repeater). ``macs`` are the node's addresses."""

    macs: tuple[str, ...]
    reading: ApReading


@dataclass(frozen=True)
class Usage:
    """A device's internet byte counters."""

    macs: tuple[str, ...]
    down_bytes: int
    up_bytes: int
    name: str | None = None


def whole(value: Any) -> int | None:
    """An integer from JSON or XML, or None."""
    if isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return None


def _mac(value: Any) -> str | None:
    try:
        mac = normalize_mac(value) if value else None
    except (ValueError, TypeError, AttributeError):
        return None
    return mac if mac != _NO_MAC else None


def node_macs(node: dict[str, Any]) -> tuple[str, ...]:
    """All addresses of a node (Wi-Fi 7 devices have one per link and one for all links)."""
    found = [_mac(node.get("device_mac_address"))]
    for port in node.get("node_interfaces") or []:
        found.extend((_mac(port.get("mac_address")), _mac(port.get("mld_mac_address"))))
    return tuple(dict.fromkeys(mac for mac in found if mac))


def _node_name(node: dict[str, Any]) -> str | None:
    name = node.get("device_friendly_name") or node.get("device_name")
    return str(name)[:80] if name else None


def frequency_band(frequency: int | None, channel: int | None = None) -> str | None:
    """``2.4 GHz``, ``5 GHz`` or ``6 GHz`` from a frequency (kHz or MHz), else from the channel."""
    if frequency:
        mhz = frequency / 1000 if frequency >= 100_000 else frequency
        if 2400 <= mhz < 2500:
            return "2.4 GHz"
        if 5000 <= mhz < 5925:
            return "5 GHz"
        if 5925 <= mhz <= 7200:
            return "6 GHz"
    if channel:
        if 1 <= channel <= 14:
            return "2.4 GHz"
        if 32 <= channel <= 177:
            return "5 GHz"
    return None


def _signal(value: Any) -> int | None:
    number = whole(value)
    return number if number is not None and number != _UNKNOWN and -120 <= number < 0 else None


def _interface_band(interface: dict[str, Any]) -> str | None:
    info = interface.get("current_channel_info") or {}
    return frequency_band(whole(info.get("primary_freq")), whole(interface.get("current_channel")))


def stations_from_mesh(topology: dict[str, Any]) -> list[Station]:
    """Connected Wi-Fi clients. A device with several links at once (Wi-Fi 7) is one station."""
    nodes = {node.get("uid"): node for node in topology.get("nodes") or []}
    interfaces: dict[str, dict[str, Any]] = {}
    links: dict[str, dict[str, Any]] = {}
    for node in nodes.values():
        for interface in node.get("node_interfaces") or []:
            interfaces[str(interface.get("uid"))] = interface
            for link in interface.get("node_links") or []:
                if link.get("state") == "CONNECTED" and link.get("type") == "WLAN":
                    links[str(link.get("uid"))] = link

    by_client: dict[Any, list[tuple[Station, int]]] = {}
    for link in links.values():
        first, second = nodes.get(link.get("node_1_uid")), nodes.get(link.get("node_2_uid"))
        if first is None or second is None:
            continue
        # The client is the one that is not the master, and between a repeater and a device, the device.
        client_first = second.get("mesh_role") == "master" or (
            bool(second.get("is_meshed")) and not first.get("is_meshed")
        )
        client, access_point = (first, second) if client_first else (second, first)
        if client.get("mesh_role") == "master" or not (macs := node_macs(client)):
            continue
        rx, tx = whole(link.get("cur_data_rate_rx")), whole(link.get("cur_data_rate_tx"))
        signal = _signal(link.get("tx_rcpi" if client_first else "rx_rcpi"))
        down, up = (rx, tx) if client_first else (tx, rx)
        ends = [interfaces.get(str(link.get(key)), {}) for key in ("node_interface_1_uid", "node_interface_2_uid")]
        band = next((name for end in ends if (name := _interface_band(end))), None)
        via = _node_name(access_point) if access_point.get("mesh_role") != "master" else None
        own = next((end for end in ends if end.get("node_uid") == client.get("uid")), {})
        station = Station(macs, signal, None, band, down, up, via, traits=_traits(own) if own else None)
        by_client.setdefault(client.get("uid"), []).append((station, max(down or 0, up or 0)))

    result = []
    for found in by_client.values():
        fastest = max(found, key=lambda item: item[1])[0]
        bands = sorted({station.band for station, _ in found if station.band})
        result.append(
            Station(
                fastest.macs,
                fastest.signal_dbm,
                None,
                " + ".join(bands) or None,
                fastest.speed_down_kbit,
                fastest.speed_up_kbit,
                fastest.via,
                traits=merge_traits([station.traits for station, _ in found if station.traits])
                if any(station.traits for station, _ in found)
                else None,
            )
        )
    return result


def add_wifi_list(stations: list[Station], entries: list[dict[str, str]]) -> list[Station]:
    """Add the Wi-Fi list's percent, and clients that the mesh topology does not have."""
    result = list(stations)
    position = {mac: index for index, station in enumerate(stations) for mac in station.macs}
    for entry in entries:
        if not (mac := _mac(entry.get("AssociatedDeviceMACAddress"))):
            continue
        percent = whole(entry.get("X_AVM-DE_SignalStrength"))
        percent = percent if percent is not None and 0 < percent <= 100 else None
        channel = whole(entry.get("AssociatedDeviceChannel"))
        if not channel or entry.get("AssociatedDeviceAuthState") in {"0", "false"}:
            continue  # listed, but not connected to an access point of this box
        index = position.get(mac)
        if index is not None:
            known = result[index]
            result[index] = Station(
                known.macs,
                known.signal_dbm,
                percent,
                known.band or frequency_band(None, channel),
                known.speed_down_kbit,
                known.speed_up_kbit,
                known.via,
                traits=known.traits,
            )
            continue
        speed = whole(entry.get("X_AVM-DE_Speed"))
        position[mac] = len(result)
        band = frequency_band(None, channel)
        result.append(Station((mac,), None, percent, band, speed * 1000 if speed else None))
    return result


def radios_from_mesh(topology: dict[str, Any]) -> list[Radio]:
    """The radios of every access point in the mesh: standards, width, channel, busyness and clients."""
    found = []
    for node in topology.get("nodes") or []:
        if not (macs := node_macs(node)):
            continue
        for interface in node.get("node_interfaces") or []:
            channel = whole(interface.get("current_channel"))
            if interface.get("type") != "WLAN" or interface.get("opmode") != "AP" or not channel:
                continue
            traits = _traits(interface)
            utilization = whole(interface.get("channel_utilization"))
            noise = whole(interface.get("anpi"))
            clients = sum(
                1
                for link in interface.get("node_links") or []
                if link.get("state") == "CONNECTED" and link.get("type") == "WLAN"
            )
            reading = ApReading(
                macs[0],
                short_band(_interface_band(interface)),
                channel,
                traits.width_mhz,
                traits.standards,
                traits.security,
                traits.features,
                traits.streams,
                None,
                noise if noise is not None and -120 <= noise < 0 else None,
                utilization if utilization is not None and 0 <= utilization <= 100 else None,
                clients,
            )
            found.append(Radio(macs, reading))
    return found


def usage_from_mesh(topology: dict[str, Any]) -> list[Usage]:
    """Each device's internet byte counters."""
    found = []
    for node in topology.get("nodes") or []:
        counters = (node.get("metrics") or {}).get("wan_counters") or {}
        counted = counters.get("bytes") or {}
        down, up = whole(counted.get("rx")), whole(counted.get("tx"))
        if down is None or up is None or down < 0 or up < 0:
            continue
        if macs := node_macs(node):
            found.append(Usage(macs, down, up, _node_name(node)))
    return found


def latency_from_mesh(topology: dict[str, Any]) -> dict[str, tuple[int, int]]:
    """Latest successful measurement (Unix milliseconds, raw rt_latency) per node MAC.

    Disconnected nodes retain old results. Never use polling time as measurement time.
    """
    readings: dict[str, tuple[int, int]] = {}
    for node in topology.get("nodes") or []:
        metrics = node.get("metrics")
        sample = metrics.get("latency_measurement") if isinstance(metrics, dict) else None
        if not isinstance(sample, dict) or sample.get("status_code") != "SUCCESS":
            continue
        stamp, raw = sample.get("timestamp"), sample.get("rt_latency")
        if type(stamp) is not int or type(raw) is not int or not 10**12 <= stamp < 10**13 or raw < 0:
            continue
        if (mac := _mac(node.get("device_mac_address"))) and (mac not in readings or stamp > readings[mac][0]):
            readings[mac] = (stamp, raw)
    return readings
