"""Every alert and the options the operator can set."""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from src.device_status import TRUST_STATUS_KEYS, TRUST_STATUSES
from src.oui_lookup import normalize_mac

GENERAL = "*"
NEW_PORT = "new_port"
UNKNOWN_JOINS = "unknown_joins"
ARP_SPOOFING = "arp_spoofing"
EVIL_TWIN = "evil_twin"
SUSPICIOUS_VISIBLE = "suspicious_visible"
NEARBY_LINGERS = "nearby_lingers"
NEARBY_LEAVES = "nearby_leaves"
SCANNER_FAILING = "scanner_failing"
PING_DEGRADED = "ping_degraded"
KIND_PREFIX = "alert_"

PRIORITIES = ((1, "Lowest"), (2, "Low"), (3, "Normal"), (4, "High"), (5, "Urgent"))
_MAX_ITEMS = 100
_MAX_ITEM_LENGTH = 64
_MAX_SSID_BYTES = 32


@dataclass(frozen=True)
class Option:
    """One setting of an alert; ``kind`` is flag, number, choice, statuses, ports, macs, words or networks."""

    name: str
    kind: str
    label: str
    default: Any
    low: int = 0
    high: int = 10080
    choices: tuple[tuple[Any, str], ...] = ()
    hint: str = ""

    def clean(self, value: object) -> Any:
        """The value in its stored form; ``ValueError`` with a message for the operator otherwise."""
        if self.kind == "flag":
            if isinstance(value, bool):
                return value
        elif self.kind == "number":
            if isinstance(value, int) and not isinstance(value, bool) and self.low <= value <= self.high:
                return value
            raise ValueError(f"{self.label}: enter a whole number from {self.low} to {self.high}")
        elif self.kind == "choice":
            for choice, _ in self.choices:
                if type(choice) is type(value) and choice == value:
                    return choice
        elif self.kind == "networks":
            if isinstance(value, list) and len(value) <= _MAX_ITEMS:
                return self._clean_networks(value)
        elif isinstance(value, list) and len(value) <= _MAX_ITEMS:
            return list(dict.fromkeys(self._clean_item(item) for item in value))
        raise ValueError(f"{self.label}: invalid value")

    def _clean_networks(self, items: list[object]) -> list[dict[str, Any]]:
        """``[{"ssid": name, "aps": [MAC, ...]}]``; entries with the same name are combined."""
        merged: dict[str, list[str]] = {}
        check = Option(self.name, "macs", self.label, [])
        for item in items:
            if not isinstance(item, dict) or set(item) - {"ssid", "aps"}:
                raise ValueError(f"{self.label}: invalid value")
            name, macs = item.get("ssid"), item.get("aps", [])
            if not isinstance(name, str) or not name.strip():
                raise ValueError("Enter the network name (SSID), also for a hidden network")
            if is_hidden_ssid(name):
                raise ValueError("A hidden network needs its real name, so that a copy of it can be recognised")
            if len(name.encode()) > _MAX_SSID_BYTES:
                raise ValueError(f"A network name (SSID) has at most {_MAX_SSID_BYTES} bytes: {name[:40]!r} is longer")
            cleaned = check.clean(macs)
            merged[name] = list(dict.fromkeys([*merged.get(name, []), *cleaned]))
        return [{"ssid": name, "aps": macs} for name, macs in merged.items()]

    def _clean_item(self, item: object) -> Any:
        text = str(item).strip()
        if self.kind == "ports":
            if re.fullmatch(r"[0-9]{1,5}", text) and 1 <= int(text) <= 65535:
                return int(text)
            raise ValueError(f"{self.label}: {text[:20]!r} is not a TCP port")
        if self.kind == "macs":
            if re.fullmatch(r"[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}", text):
                return normalize_mac(text)
            raise ValueError(f"{self.label}: {text[:20]!r} is not a MAC address")
        if self.kind == "statuses":
            if text in TRUST_STATUS_KEYS:
                return text
            raise ValueError(f"{self.label}: {text[:20]!r} is not a status")
        if not text or len(text) > _MAX_ITEM_LENGTH:
            raise ValueError(f"{self.label}: each entry needs 1-{_MAX_ITEM_LENGTH} characters")
        return text


def is_hidden_ssid(name: str | None) -> bool:
    """Whether a scanner reported a network without its name (empty, zero bytes or its placeholder)."""
    text = (name or "").replace("\\x00", "").replace("\x00", "").strip()
    return text in ("", "<Hidden>")


@dataclass(frozen=True)
class EventSpec:
    """One alert as offered on the Alerts page."""

    key: str
    title: str
    summary: str
    options: tuple[Option, ...]
    priority: int = 3
    cooldown_minutes: int = 60
    # What is learned is kept when the alert is switched off and on, so that switching it on again cannot
    # quietly accept what changed meanwhile.
    keeps_memory: bool = False
    note: str = ""

    @property
    def kind(self) -> str:
        """``Notification.kind`` of this alert."""
        return KIND_PREFIX + self.key

    @property
    def all_options(self) -> tuple[Option, ...]:
        """Its own options, then those that every alert has."""
        return (
            *self.options,
            Option(
                "cooldown_minutes",
                "number",
                "Do not repeat the same alert for (minutes)",
                self.cooldown_minutes,
            ),
            Option("priority", "choice", "Priority on the phone", self.priority, choices=PRIORITIES),
        )

    def defaults(self) -> dict[str, Any]:
        """The value of every option before anything is saved."""
        return {option.name: option.default for option in self.all_options}

    def clean(self, values: Mapping[str, object], current: Mapping[str, Any]) -> dict[str, Any]:
        """``current`` updated with validated ``values``."""
        known = {option.name: option for option in self.all_options}
        if unknown := sorted(set(values) - set(known)):
            raise ValueError(f"Unknown option(s): {', '.join(unknown)[:100]}")
        return {**current, **{name: known[name].clean(value) for name, value in values.items()}}


_STATUS_CHOICES = tuple((status.key, status.label) for status in TRUST_STATUSES)


def _statuses(name: str, label: str, default: list[str]) -> Option:
    return Option(name, "statuses", label, default, choices=_STATUS_CHOICES)


SPECS: tuple[EventSpec, ...] = (
    EventSpec(
        NEW_PORT,
        "New open port",
        "A port scan finds an open TCP port that was not open on that device before.",
        (
            Option("only_risky", "flag", "Only for the risky ports below", False),
            Option(
                "risky_ports",
                "ports",
                "Risky ports (high priority)",
                [21, 23, 139, 445, 2375, 3389, 5900, 5985, 6379],
                hint="By default FTP, telnet, NetBIOS, SMB, Docker, RDP, VNC, WinRM and Redis.",
            ),
            Option("first_scan_risky", "flag", "Also report risky ports found by a device's first scan", True),
            Option(
                "rescan_hours",
                "number",
                "Scan devices again every (hours, 0 = only manual scans)",
                24,
                high=720,
            ),
            Option("reopened_days", "number", "A reopened port counts as new after (days closed)", 7, high=365),
        ),
        priority=3,
        cooldown_minutes=0,
        keeps_memory=True,
        note="A full scan can report ports that were open all along but never probed.",
    ),
    EventSpec(
        UNKNOWN_JOINS,
        "Unknown device joins the LAN",
        "A device you have not recognised appears on your network, not just nearby.",
        (
            _statuses("statuses", "Statuses that count as unknown", ["not_set", "unknown", "suspicious", "blocked"]),
            Option("returning", "flag", "Also when such a device returns", False),
            Option("away_hours", "number", "Returning means away for at least (hours)", 24, low=1, high=8760),
            Option("without_mac", "flag", "Include hosts known only by IP (ping or SNMP)", False),
        ),
        priority=4,
        note="Devices on the LAN when you switch this on are not announced. Changing private MACs count as new.",
    ),
    EventSpec(
        ARP_SPOOFING,
        "Possible ARP spoofing",
        "The gateway's MAC address changes, or two MACs claim the same IP.",
        (
            Option("gateway_change", "flag", "The gateway's MAC changes", True),
            Option("ip_conflict", "flag", "Two MACs claim one IP", True),
            Option("flip_minutes", "number", "An IP going back and forth within (minutes) is a conflict", 10, low=1),
            Option(
                "expected_macs",
                "macs",
                "MACs that may take over an address",
                [],
                hint="For example a backup router or a sleep proxy.",
            ),
        ),
        priority=5,
        keeps_memory=True,
        note="Another network with the same gateway IP, or a replaced router, also triggers this.",
    ),
    EventSpec(
        EVIL_TWIN,
        "Possible evil twin",
        "Your network name appears from an unknown access point, or with weaker encryption.",
        (
            Option(
                "networks",
                "networks",
                "Your networks",
                [],
                hint="Required. A network without MAC addresses trusts the access points seen when first checked.",
            ),
            Option("unknown_ap", "flag", "An unknown access point uses the name", True),
            Option("weaker_security", "flag", "The name appears with weaker encryption", True),
        ),
        priority=5,
        keeps_memory=True,
        note="An exact copy of a trusted BSSID with the same encryption cannot be told apart.",
    ),
    EventSpec(
        SUSPICIOUS_VISIBLE,
        "Suspicious device visible",
        "A device with one of these statuses becomes visible.",
        (
            _statuses("statuses", "Statuses", ["suspicious", "blocked"]),
            Option("away_minutes", "number", "Again after it was not seen for (minutes)", 30),
        ),
        priority=5,
        cooldown_minutes=15,
        note="Statuses are set in the device table; nearby devices have none.",
    ),
    EventSpec(
        NEARBY_LINGERS,
        "Unknown nearby device lingers",
        "A recently discovered nearby device stays, or keeps coming back.",
        (
            Option("linger_minutes", "number", "Stays for (minutes, 0 = off)", 15),
            Option("visits", "number", "Or comes by this many times (0 = off)", 3, high=100),
            Option("within_hours", "number", "Visits counted within (hours)", 24, low=1, high=720),
            Option("gap_minutes", "number", "A new visit starts after being missed for (minutes)", 3, low=1),
            Option("familiar_days", "number", "Familiar, so ignored, after (days known, 0 = never)", 7, high=365),
            Option("ignore_names", "words", "Ignore devices with these names", []),
        ),
        cooldown_minutes=1440,
        note="Devices with their own setting on the Nearby devices page, including Never, count as known.",
    ),
    EventSpec(
        NEARBY_LEAVES,
        "Nearby device leaves",
        "A nearby device is no longer found.",
        (
            Option(
                "scope",
                "choice",
                "Which devices",
                "watched",
                choices=(("watched", "Those with their own notification settings"), ("any", "Any nearby device")),
            ),
            Option("leave_minutes", "number", "After it was missed for (minutes)", 15, low=1, high=1440),
            Option("device_channels", "flag", "Use the device's own channels if it has them", True),
        ),
        cooldown_minutes=0,
        note="Devices set to Never are skipped. Failed discovery and a stopped collector do not count as missed.",
    ),
    EventSpec(
        SCANNER_FAILING,
        "Scanner keeps failing",
        "A scanner that is switched on stops working.",
        (
            Option("failures", "number", "After this many failures in a row", 3, low=1, high=1000),
            Option("silent_rounds", "number", "Or after finding nothing this many times (0 = off)", 0, high=10000),
            Option("recovered", "flag", "Also tell me when it works again", True),
            Option("ignore", "words", "Ignore these scanners", [], hint="For example WiFi, Bluetooth, BLE, mDNS."),
        ),
        priority=4,
        cooldown_minutes=0,
        note="Finding nothing only counts for a scanner that has found something before.",
    ),
    EventSpec(
        PING_DEGRADED,
        "Ping loss or latency jumps",
        "The router or a watched device answers much worse than usual.",
        (
            Option("gateway", "flag", "The router (default gateway)", True),
            Option("watched", "flag", "Devices with presence notifications", True),
            _statuses("statuses", "Also devices with these statuses", []),
            Option("window", "number", "Judge the last (pings)", 20, low=5, high=100),
            Option("loss_increase", "number", "Loss rises by at least (percentage points)", 25, low=1, high=100),
            Option("latency_factor", "number", "Latency is at least (times the usual)", 3, low=2, high=100),
            Option("latency_extra", "number", "And slower by at least (ms)", 50, low=1),
            Option("recovered", "flag", "Also tell me when it is back to normal", True),
        ),
        cooldown_minutes=30,
        note="One ping per scan, so it first needs some minutes of history. Sleeping phones lose pings normally.",
    ),
)
BY_KEY = {spec.key: spec for spec in SPECS}
