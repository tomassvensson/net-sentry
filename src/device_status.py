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
    TrustStatus("trusted", "Trusted", "🛡️", "Fully trusted, e.g. your own admin machine", "good"),
    TrustStatus("personal", "Mine", "🙋", "Your own personal device", "good"),
    TrustStatus("family", "Family", "👪", "Belongs to someone in the household", "good"),
    TrustStatus("partner", "Partner", "💞", "Belongs to your partner", "good"),
    TrustStatus("kids", "Kids", "🧒", "A child's device", "good"),
    TrustStatus("flatmate", "Flatmate", "🏠", "Belongs to a flatmate or lodger", "good"),
    TrustStatus("business", "Business", "💼", "Work or business device", "work"),
    TrustStatus("office", "Office", "🏢", "Shared office equipment or office network", "work"),
    TrustStatus("byod", "Work + private", "🎒", "Personal device also used for work", "work"),
    TrustStatus("client", "Client", "🤝", "A customer's or client's device", "work"),
    TrustStatus("contractor", "Contractor", "🧰", "Contractor or service technician", "work"),
    TrustStatus("school", "School", "🎓", "School or university device", "work"),
    TrustStatus("cluster_1", "Cluster 1", "1️⃣", "Member of cluster 1", "group"),
    TrustStatus("cluster_2", "Cluster 2", "2️⃣", "Member of cluster 2", "group"),
    TrustStatus("cluster_3", "Cluster 3", "3️⃣", "Member of cluster 3", "group"),
    TrustStatus("cluster_4", "Cluster 4", "4️⃣", "Member of cluster 4", "group"),
    TrustStatus("cluster_5", "Cluster 5", "5️⃣", "Member of cluster 5", "group"),
    TrustStatus("cluster_6", "Cluster 6", "6️⃣", "Member of cluster 6", "group"),
    TrustStatus("server", "Server", "🗄️", "Server or other always-on host", "info"),
    TrustStatus("nas", "NAS / storage", "💾", "NAS, file server or backup target", "info"),
    TrustStatus("network", "Network gear", "🌐", "Router, switch, access point or modem", "info"),
    TrustStatus("computer", "Computer", "🖥️", "Desktop computer", "info"),
    TrustStatus("laptop", "Laptop", "💻", "Laptop or notebook", "info"),
    TrustStatus("mobile", "Mobile", "📱", "Phone or tablet", "info"),
    TrustStatus("wearable", "Wearable", "⌚", "Watch, fitness band, earbuds or headphones", "info"),
    TrustStatus("smart_home", "Smart home", "💡", "IoT: plugs, lights, switches, hubs", "info"),
    TrustStatus("sensor", "Sensor", "🌡️", "Temperature, motion, door, leak or air sensor", "info"),
    TrustStatus("camera", "Camera", "📷", "Security camera, doorbell or baby monitor", "info"),
    TrustStatus("security", "Alarm / security", "🚨", "Alarm system, smart lock or access control", "info"),
    TrustStatus("media", "Media", "📺", "TV, speaker, streaming box or console", "info"),
    TrustStatus("gaming", "Gaming", "🎮", "Games console or gaming PC", "info"),
    TrustStatus("printer", "Printer", "🖨️", "Printer or scanner", "info"),
    TrustStatus("appliance", "Appliance", "🧺", "Washer, fridge, oven, vacuum robot or other appliance", "info"),
    TrustStatus("energy", "Energy", "🔋", "Solar inverter, battery, heat pump or energy meter", "info"),
    TrustStatus("vehicle", "Vehicle", "🚗", "Car, e-bike or charging station", "info"),
    TrustStatus("garden", "Garden", "🌱", "Irrigation, mower robot or weather station", "info"),
    TrustStatus("pet", "Pet", "🐾", "Pet feeder, camera or tracker", "info"),
    TrustStatus("guest", "Guest", "👤", "Recognised visitor or temporary device", "info"),
    TrustStatus("neighbour", "Neighbour", "🏘️", "Seen nearby, but not ours", "neutral"),
    TrustStatus("public", "Public network", "🌍", "Public hotspot or shared network nearby", "neutral"),
    TrustStatus("lab", "Lab / test", "🧪", "Test, development or temporary setup", "neutral"),
    TrustStatus("temporary", "Temporary", "⏳", "Here for a limited time, e.g. a rental or event", "neutral"),
    TrustStatus("loaner", "Borrowed", "🔁", "Borrowed or lent out", "neutral"),
    TrustStatus("spare", "Spare", "📦", "Spare device, kept in storage", "neutral"),
    TrustStatus("repair", "In repair", "🔧", "Being repaired or set up", "neutral"),
    TrustStatus("retired", "Retired", "💤", "No longer in use; expected to disappear", "neutral"),
    TrustStatus("private_mac", "Private MAC", "🎭", "Randomized address, not yet tied to a device", "neutral"),
    TrustStatus("ignored", "Ignored", "🙈", "Not worth attention", "neutral"),
    TrustStatus("unknown", "Unknown", "❔", "Looked at, but not identified", "neutral"),
    TrustStatus("keep_an_eye", "Keep an eye on", "👀", "Not a problem yet, but worth watching", "neutral"),
    TrustStatus("vulnerable", "Vulnerable", "🩹", "Outdated or with known security holes; update or isolate it", "bad"),
    TrustStatus("suspicious", "Suspicious", "⚠️", "Unexpected or possibly hostile device", "bad"),
    TrustStatus("tracker", "Unwanted tracker", "📍", "Tracker that seems to follow you", "bad"),
    TrustStatus("rogue_ap", "Rogue access point", "📡", "Access point imitating or abusing your network", "bad"),
    TrustStatus("intruder", "Intruder", "🥷", "On your network without permission", "bad"),
    TrustStatus("compromised", "Compromised", "☣️", "Known or likely to be compromised", "bad"),
    TrustStatus("quarantine", "Quarantined", "🚧", "Isolated until it is checked", "bad"),
    TrustStatus("blocked", "Blocked", "⛔", "Not allowed here; block or remove it", "bad"),
)
# Accepted API values; must list the same keys as TRUST_STATUSES (checked below).
TrustStatusKey = Literal[
    "not_set",
    "known",
    "trusted",
    "personal",
    "family",
    "partner",
    "kids",
    "flatmate",
    "business",
    "office",
    "byod",
    "client",
    "contractor",
    "school",
    "cluster_1",
    "cluster_2",
    "cluster_3",
    "cluster_4",
    "cluster_5",
    "cluster_6",
    "server",
    "nas",
    "network",
    "computer",
    "laptop",
    "mobile",
    "wearable",
    "smart_home",
    "sensor",
    "camera",
    "security",
    "media",
    "gaming",
    "printer",
    "appliance",
    "energy",
    "vehicle",
    "garden",
    "pet",
    "guest",
    "neighbour",
    "public",
    "lab",
    "temporary",
    "loaner",
    "spare",
    "repair",
    "retired",
    "private_mac",
    "ignored",
    "unknown",
    "keep_an_eye",
    "vulnerable",
    "suspicious",
    "tracker",
    "rogue_ap",
    "intruder",
    "compromised",
    "quarantine",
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
