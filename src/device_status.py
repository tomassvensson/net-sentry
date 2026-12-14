"""Operator-assigned status for devices: trust, role or group, shown as an icon in the device table."""

from dataclasses import dataclass
from typing import Literal, get_args


@dataclass(frozen=True)
class TrustStatus:
    """One selectable status with its table icon.

    ``tone`` picks the colour family (CSS class ``trust-tone-<tone>``): unset, good, work, group, info,
    neutral or bad.
    """

    key: str
    label: str
    icon: str
    description: str
    tone: str


# Order is the order of the picker and of sorting by status. Keys are stored in the database (max 20 chars):
# rename labels freely, but keep keys stable.
TRUST_STATUSES: tuple[TrustStatus, ...] = (
    TrustStatus("not_set", "Not set", "○", "No assessment yet", "unset"),
    TrustStatus("known", "Known", "✅", "Recognised device that belongs here", "good"),
    TrustStatus("family", "Family", "👪", "Belongs to someone in the household", "good"),
    TrustStatus("business", "Business", "💼", "Work or business device", "work"),
    TrustStatus("office", "Office", "🏢", "Shared office equipment or office network", "work"),
    TrustStatus("cluster_1", "Cluster 1", "1️⃣", "Member of cluster 1", "group"),
    TrustStatus("cluster_2", "Cluster 2", "2️⃣", "Member of cluster 2", "group"),
    TrustStatus("server", "Server", "🗄️", "Server, NAS or other always-on host", "info"),
    TrustStatus("network", "Network gear", "🌐", "Router, switch, access point or modem", "info"),
    TrustStatus("smart_home", "Smart home", "💡", "IoT: plugs, lights, sensors, cameras, hubs", "info"),
    TrustStatus("media", "Media", "📺", "TV, speaker, streaming box or console", "info"),
    TrustStatus("printer", "Printer", "🖨️", "Printer or scanner", "info"),
    TrustStatus("mobile", "Mobile", "📱", "Phone, tablet or wearable", "info"),
    TrustStatus("guest", "Guest", "👤", "Recognised visitor or temporary device", "info"),
    TrustStatus("neighbour", "Neighbour", "🏘️", "Seen nearby, but not ours", "neutral"),
    TrustStatus("lab", "Lab / test", "🧪", "Test, development or temporary setup", "neutral"),
    TrustStatus("retired", "Retired", "💤", "No longer in use; expected to disappear", "neutral"),
    TrustStatus("unknown", "Unknown", "❔", "Looked at, but not identified", "neutral"),
    TrustStatus("suspicious", "Suspicious", "⚠️", "Unexpected or possibly hostile device", "bad"),
    TrustStatus("blocked", "Blocked", "⛔", "Not allowed here; block or remove it", "bad"),
)
# Accepted API values; must list the same keys as TRUST_STATUSES (checked below).
TrustStatusKey = Literal[
    "not_set",
    "known",
    "family",
    "business",
    "office",
    "cluster_1",
    "cluster_2",
    "server",
    "network",
    "smart_home",
    "media",
    "printer",
    "mobile",
    "guest",
    "neighbour",
    "lab",
    "retired",
    "unknown",
    "suspicious",
    "blocked",
]
DEFAULT_TRUST_STATUS = "not_set"
_BY_KEY = {status.key: status for status in TRUST_STATUSES}
TRUST_STATUS_KEYS = tuple(_BY_KEY)
if get_args(TrustStatusKey) != TRUST_STATUS_KEYS:  # pragma: no cover - guards edits to the two lists
    raise RuntimeError("TrustStatusKey must list the TRUST_STATUSES keys in order")


def get_trust_status(key: str | None) -> TrustStatus:
    """Return the status for ``key``, treating missing or unrecognised values as not set."""
    return _BY_KEY.get(key or DEFAULT_TRUST_STATUS, _BY_KEY[DEFAULT_TRUST_STATUS])
