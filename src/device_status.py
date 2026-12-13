"""Operator-assigned trust status for devices."""

from dataclasses import dataclass


@dataclass(frozen=True)
class TrustStatus:
    """One selectable status with its table icon."""

    key: str
    label: str
    icon: str
    description: str


TRUST_STATUSES: tuple[TrustStatus, ...] = (
    TrustStatus("not_set", "Not set", "○", "No assessment yet"),
    TrustStatus("known", "Known", "✅", "Recognised device that belongs here"),
    TrustStatus("guest", "Guest", "👤", "Recognised visitor or temporary device"),
    TrustStatus("unknown", "Unknown", "❔", "Looked at, but not identified"),
    TrustStatus("suspicious", "Suspicious", "⚠️", "Unexpected or possibly hostile device"),
)
DEFAULT_TRUST_STATUS = "not_set"
_BY_KEY = {status.key: status for status in TRUST_STATUSES}
TRUST_STATUS_KEYS = tuple(_BY_KEY)


def get_trust_status(key: str | None) -> TrustStatus:
    """Return the status for ``key``, treating missing or unrecognised values as not set."""
    return _BY_KEY.get(key or DEFAULT_TRUST_STATUS, _BY_KEY[DEFAULT_TRUST_STATUS])
