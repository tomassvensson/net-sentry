"""Decode public advertisement fields without retaining manufacturer or service payloads."""

from typing import Any
from uuid import UUID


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
    power = getattr(advertisement, "tx_power", None)
    if type(power) is int and -127 <= power <= 126:
        result["tx_power"] = power
    companies = getattr(advertisement, "manufacturer_data", None)
    if isinstance(companies, dict):
        ids = sorted(key for key in companies if type(key) is int and 0 <= key <= 65535)
        if ids:
            result["companies"] = [f"{companies_by_id.get(key, 'Unlisted')} (0x{key:04X})" for key in ids[:16]]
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
        short = uuid.startswith("0000") and uuid.endswith("-0000-1000-8000-00805f9b34fb")
        code = f"0x{uuid[4:8].upper()}" if short else uuid
        labels.add(f"{label} ({code})")
    if labels:
        result["services"] = sorted(labels)[:32]
    return result
