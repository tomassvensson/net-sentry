"""Bounded, observed Wi-Fi metadata; no device identity guesses."""

import json
from typing import Any

from src.oui_lookup import is_multicast_mac, normalize_mac

_FRAME_NAMES = {
    0: "Association request",
    1: "Association response",
    2: "Reassociation request",
    3: "Reassociation response",
    4: "Probe request",
    5: "Probe response",
    8: "Beacon",
    10: "Disassociation",
    11: "Authentication",
    12: "Deauthentication",
    13: "Action",
}
_WPS_NAMES = {0x1011: "device_name", 0x1021: "manufacturer", 0x1023: "model_name", 0x1024: "model_number"}
_LIST_FIELDS = ("frame_types", "bssids", "capabilities", "probed_ssids")


def load_metadata(encoded: str | None) -> dict[str, Any]:
    """Read our optional metadata safely, including legacy empty values."""
    try:
        value = json.loads(encoded or "{}")
        return value if isinstance(value, dict) else {}
    except (ValueError, TypeError):
        return {}


def merge_metadata(previous: dict[str, Any], incoming: dict[str, Any], accumulate: bool = True) -> dict[str, Any]:
    """Retain bounded evidence lists; counters describe only the latest capture."""
    merged = {**previous, **incoming}
    for key in _LIST_FIELDS:
        merged[key] = list(dict.fromkeys(previous.get(key, []) + incoming.get(key, [])))[-16:]
    for key in ("ap_evidence", "wildcard_probe"):
        merged[key] = bool(previous.get(key) or incoming.get(key))
    if accumulate:
        for key in ("frames", "retry_frames"):
            merged[key] = previous.get(key, 0) + incoming.get(key, 0)
    return merged


def _wps_fields(payload: bytes) -> dict[str, str]:
    fields = {}
    offset = 4  # Vendor OUI and WPS type.
    while offset + 4 <= len(payload):
        tag = int.from_bytes(payload[offset : offset + 2], "big")
        length = int.from_bytes(payload[offset + 2 : offset + 4], "big")
        offset += 4
        if offset + length > len(payload):
            break
        if tag in _WPS_NAMES:
            text = payload[offset : offset + length].decode("utf-8", errors="replace")
            text = "".join(char for char in text if char.isprintable()).strip()[:128]
            if text:
                fields[_WPS_NAMES[tag]] = text
        if tag == 0x1054 and len(payload[offset : offset + length]) == 8:
            category = int.from_bytes(payload[offset : offset + 2], "big")
            label = {
                1: "Computer",
                3: "Printer / scanner",
                4: "Camera",
                5: "Storage",
                6: "Network equipment",
                7: "Display",
                8: "Media device",
                9: "Gaming device",
                10: "Telephone",
                11: "Audio device",
            }.get(category)
            if label:
                fields["wps_type"] = label
        offset += length
    return fields


def _radio_traits(tag: int, payload: bytes) -> list[str]:
    """Only decode explicitly advertised capabilities, never infer missing bands."""
    if tag in (1, 50):
        return [f"{(rate & 127) / 2:g} Mbps" for rate in payload if 0 < rate & 127 < 126]
    if tag == 255 and payload:
        return {35: ["HE (Wi-Fi 6)"], 59: ["6 GHz"], 108: ["EHT (Wi-Fi 7)"]}.get(payload[0], [])
    if tag == 59:
        return [
            label
            for lower, upper, label in ((81, 84, "2.4 GHz"), (115, 130, "5 GHz"), (131, 137, "6 GHz"))
            if any(lower <= op <= upper for op in payload)
        ]
    if tag == 127:
        return [
            name
            for bit, name in ((19, "BSS transition"), (31, "Interworking"), (32, "QoS map"))
            if bit // 8 < len(payload) and payload[bit // 8] & (1 << (bit % 8))
        ]
    if tag == 221:
        return {b"\x50\x6f\x9a\x09": ["Wi-Fi Direct"], b"\x00\x50\xf2\x02": ["WMM"], b"\x00\x50\xf2\x04": ["WPS"]}.get(
            payload[:4], []
        )
    return []


def observe_wifi_packet(packet: Any) -> dict[str, Any]:
    """Read MAC headers and advertised IEs, without attempting payload decryption."""
    from scapy.all import Dot11, Dot11Elt, RadioTap

    dot11 = packet.getlayer(Dot11)
    direction = int(dot11.FCfield) & 3
    kind = (
        _FRAME_NAMES.get(int(dot11.subtype), "Management frame")
        if dot11.type == 0
        else {
            0: "Direct/ad-hoc data",
            1: "Client-to-AP data",
            2: "AP-to-client data",
            3: "Bridge/WDS data",
        }[direction]
    )
    result: dict[str, Any] = {
        "frame_types": [kind],
        "frames": 1,
        "retry_frames": int(bool(int(dot11.FCfield) & 8)),
        "ap_evidence": (dot11.type == 0 and dot11.subtype in (5, 8)) or (dot11.type == 2 and direction == 2),
        "bssids": [],
        "capabilities": [],
        "probed_ssids": [],
    }
    bssid = (
        dot11.addr1
        if dot11.type == 2 and direction == 1
        else (dot11.addr2 if dot11.type == 2 and direction == 2 else dot11.addr3 if direction != 3 else None)
    )
    if bssid:
        try:
            mac = normalize_mac(bssid)
            if mac != "00:00:00:00:00:00" and not is_multicast_mac(mac):
                result["bssids"] = [mac]
        except ValueError:
            pass
    radio = packet.getlayer(RadioTap)
    frequency = getattr(radio, "ChannelFrequency", 0) if radio else 0
    if isinstance(frequency, int):
        if frequency == 2484:
            result["channel"] = 14
        elif 2412 <= frequency <= 2472 and (frequency - 2407) % 5 == 0:
            result["channel"] = (frequency - 2407) // 5
        elif 5005 <= frequency <= 5895 and (frequency - 5000) % 5 == 0:
            result["channel"] = (frequency - 5000) // 5
        elif 5955 <= frequency <= 7115 and (frequency - 5950) % 5 == 0:
            result["channel"] = (frequency - 5950) // 5
    element = packet.getlayer(Dot11Elt)
    for _ in range(64):
        if element is None:
            break
        raw = bytes(element)
        if len(raw) < 2 or len(raw) < 2 + raw[1]:
            break
        tag, payload = raw[0], raw[2 : 2 + raw[1]]
        if dot11.type == 0 and dot11.subtype in (4, 5):
            result["capabilities"].extend(_radio_traits(tag, payload))
        if tag == 0 and dot11.type == 0 and dot11.subtype == 4:
            if payload:
                result["probed_ssids"] = [payload.decode("utf-8", errors="replace")[:32]]
            else:
                result["wildcard_probe"] = True
        if tag == 3 and len(payload) == 1 and 1 <= payload[0] <= 233 and "channel" not in result:
            result["channel"] = payload[0]
        if tag in (45, 191):
            result["capabilities"].append("HT (802.11n)" if tag == 45 else "VHT (802.11ac)")
        if tag == 221 and payload.startswith(b"\x00\x50\xf2\x04"):
            result.update(_wps_fields(payload))
        element = element.payload.getlayer(Dot11Elt)
    return result
