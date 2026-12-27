"""Decode public advertisement fields without retaining manufacturer or service payloads.

Kept: the address type, transmit power, company IDs, service UUIDs and, for Apple and Microsoft, the type of
each advertised message (e.g. "Find My", "AirPods pairing"). These say what kind of device advertised, not who
owns it. Payload bytes beyond a message type are never stored.
"""

from typing import Any
from uuid import UUID

APPLE = 0x004C
MICROSOFT = 0x0006
# Apple Continuity message types, as published by protocol research (e.g. Martin et al., "Handoff All Your
# Privacy", 2019, and the furiousMAC continuity dissector).
APPLE_TYPES = {
    0x02: "iBeacon",
    0x03: "AirPrint",
    0x05: "AirDrop",
    0x06: "HomeKit",
    0x07: "AirPods or Beats pairing",
    0x08: "Hey Siri",
    0x09: "AirPlay target",
    0x0A: "AirPlay source",
    0x0B: "Watch unlock",
    0x0C: "Handoff",
    0x0D: "Wi-Fi settings",
    0x0E: "Instant Hotspot",
    0x0F: "Nearby action",
    0x10: "Nearby info",
    0x12: "Find My",
}
MICROSOFT_TYPES = {0x01: "Connected Devices (Windows, Xbox)", 0x03: "Swift Pair"}
_LIMITS = {"companies": 16, "services": 32, "kinds": 16}


def message_kinds(company: int, data: bytes) -> list[str]:
    """The types of the messages in one company's manufacturer data; nothing else of the payload."""
    kinds = []
    if company == APPLE:
        index = 0
        while index + 1 < len(data):  # type, length, value; one advertisement can hold several
            kind, length = data[index], data[index + 1]
            label = APPLE_TYPES.get(kind, "unknown message")
            kinds.append(f"Apple: {label} (0x{kind:02X})")
            index += 2 + length
    elif company == MICROSOFT and data:
        label = MICROSOFT_TYPES.get(data[0], "unknown message")
        kinds.append(f"Microsoft: {label} (0x{data[0]:02X})")
    return kinds


def merge_metadata(previous: dict[str, Any] | None, incoming: dict[str, Any]) -> dict[str, Any]:
    """Everything a device advertised so far: devices take turns sending different messages.

    Company IDs, services and message types add up (bounded); address type and transmit power are the latest.
    """
    merged = {**(previous or {}), **incoming}
    for key, limit in _LIMITS.items():
        values = sorted({*(previous or {}).get(key, []), *incoming.get(key, [])})
        if values:
            merged[key] = values[:limit]
    return merged


def advertisement_metadata(device: object, advertisement: object | None) -> dict[str, Any]:
    from bleak.uuids import uuidstr_to_str

    try:
        from bleak.backends import _manufacturers

        companies_by_id = _manufacturers.MANUFACTURERS
    except ImportError:  # Older Bleak distributions may omit the registry.
        companies_by_id = {}

    details = getattr(device, "details", None)
    props = details.get("props") if isinstance(details, dict) else None
    kind = props.get("AddressType") if isinstance(props, dict) else None
    result: dict[str, Any] = {}
    if kind in ("public", "random"):
        result["address_type"] = kind
    # Report the disclosure without copying a second, possibly personal name.
    if getattr(advertisement, "local_name", None):
        result["advertised_name"] = True
    power = getattr(advertisement, "tx_power", None)
    if type(power) is int and -127 <= power <= 126:
        result["tx_power"] = power
    companies = getattr(advertisement, "manufacturer_data", None)
    if isinstance(companies, dict):
        ids = sorted(key for key in companies if type(key) is int and 0 <= key <= 65535)
        if ids:
            result["companies"] = [f"{companies_by_id.get(key, 'Unlisted')} (0x{key:04X})" for key in ids[:16]]
        kinds = sorted(
            {
                kind
                for key in ids
                if isinstance(companies[key], (bytes, bytearray))
                for kind in message_kinds(key, bytes(companies[key]))
            }
        )
        if kinds:
            result["kinds"] = kinds[:16]
    services = getattr(advertisement, "service_uuids", None)
    data = getattr(advertisement, "service_data", None)
    values = list(services) if isinstance(services, (list, tuple)) else []
    if isinstance(data, dict):
        values.extend(data)
    labels = set()
    for value in values:
        try:
            uuid = str(UUID(str(value)))
        except ValueError:
            continue
        label = uuidstr_to_str(uuid)
        if uuid == "0000fe2c-0000-1000-8000-00805f9b34fb":
            label = "Google Fast Pair"
            payload = data.get(value) if isinstance(data, dict) else None
            if isinstance(payload, (bytes, bytearray)) and len(payload) == 3:
                kinds = result.setdefault("kinds", [])
                hint = "Google Fast Pair: model ID advertised"
                if hint not in kinds and len(kinds) < _LIMITS["kinds"]:
                    kinds.append(hint)
        short = uuid.startswith("0000") and uuid.endswith("-0000-1000-8000-00805f9b34fb")
        code = f"0x{uuid[4:8].upper()}" if short else uuid
        labels.add(f"{label} ({code})")
    if labels:
        result["services"] = sorted(labels)[:32]
    return result
