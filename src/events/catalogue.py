"""Every alert and the options the operator can set."""

import ipaddress
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from src.device_status import TRUST_STATUS_KEYS, TRUST_STATUSES
from src.oui_lookup import normalize_mac

GENERAL = "*"
NEW_PORT = "new_port"
INBOUND = "inbound_activity"
SECURITY = "network_security"
UNKNOWN_JOINS = "unknown_joins"
ARP_SPOOFING = "arp_spoofing"
EVIL_TWIN = "evil_twin"
SUSPICIOUS_VISIBLE = "suspicious_visible"
NEARBY_LINGERS = "nearby_lingers"
NEARBY_LEAVES = "nearby_leaves"
SCANNER_FAILING = "scanner_failing"
LINK_QUALITY = "link_quality"
PING_DEGRADED = "ping_degraded"
INTERNET_DOWN = "internet_down"
DSL_SYNC = "dsl_sync"
DSL_QUALITY = "dsl_quality"
PORT_OPENING = "port_opening"
DNS_CHANGED = "dns_changed"
SECOND_DHCP = "second_dhcp"
PUBLIC_IP = "public_ip"
ROUTER_CHANGED = "router_changed"
ROUTER_RESOURCES = "router_resources"
MESH_OFFLINE = "mesh_offline"
GUEST_JOINS = "guest_joins"
LONG_RETURN = "long_return"
IMPORTANT_OFFLINE = "important_offline"
DAILY_DIGEST = "daily_digest"
KIND_PREFIX = "alert_"

GROUPS = (
    ("internet", "Internet and router"),
    ("network", "Network and security"),
    ("nearby", "Nearby"),
    ("health", "Availability and health"),
    ("summary", "Summary"),
)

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
        if self.name == "gateway_trust":
            scope, _, mac = text.partition("=")
            interface, _, gateway = scope.partition("@")
            if (
                not interface.strip()
                or len(interface) > 64
                or not re.fullmatch(r"[a-fA-F0-9]{2}([:-][a-fA-F0-9]{2}){5}", mac.strip())
            ):
                raise ValueError("Use interface@gateway=MAC, one per line")
            try:
                address = ipaddress.IPv4Address(gateway.strip())
            except ValueError as exc:
                raise ValueError("Use an IPv4 gateway address") from exc
            return f"{interface.strip()}@{address}={normalize_mac(mac.strip())}"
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
    group: str = "network"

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
        INBOUND,
        "Suspicious inbound activity",
        "Continuously watch this computer’s default IPv4 interface for port scans and bursts of TCP attempts or pings.",
        (
            Option("ports", "number", "Distinct TCP ports from one source in 60 seconds", 10, low=2, high=1000),
            Option("attempts", "number", "Attempts to one TCP port in 60 seconds", 20, low=2, high=1000),
            Option("pings", "number", "Echo requests from one source in 60 seconds", 20, low=2, high=1000),
        ),
        priority=4,
        cooldown_minutes=30,
        note="Runs with the dashboard service, even with no browser open. See Network Tools for live activity. "
        "Retries and authorized monitoring can trigger alerts. Requires Scapy and capture permissions.",
    ),
    EventSpec(
        SECURITY,
        "Network security signals",
        "Watch ASUS and FRITZ!Box configuration changes, ASUS and Synology logs, Wi-Fi bursts and traffic spikes.",
        (
            Option("listen_ip", "words", "Local receiver IPv4 address (UDP 5514)", []),
            Option("asus_ip", "words", "ASUS syslog sender IPv4 address", []),
            Option("nas_ip", "words", "Synology syslog sender IPv4 address", []),
            Option("disconnects", "number", "Deauthentication or disassociation frames per BSSID in 60 s", 12, low=2),
            Option("auth_frames", "number", "Authentication frames per BSSID in 60 s", 40, low=2),
            Option("failures", "number", "Failed logins from one address in 60 s", 3, low=1),
            Option("syslog_rows", "number", "Retained syslog rows", 200, low=1, high=100000),
            Option(
                "block_digest_hours",
                "number",
                "Routine firewall summary interval in hours (0 = immediate)",
                24,
                low=0,
                high=168,
            ),
            Option("blocks", "number", "Firewall blocks from one address in 60 s", 15, low=1),
            Option("destinations", "number", "Distinct blocked destinations from one address in 60 s", 5, low=2),
            Option("multiplier", "number", "Traffic spike relative to recent average", 4, low=2, high=100),
        ),
        priority=4,
        cooldown_minutes=30,
        keeps_memory=True,
        note="Leave all addresses empty to disable syslog. Match firewall rules to sender addresses. "
        "Use a trusted LAN. UDP cannot authenticate senders. Notifications may include IP or MAC addresses.",
    ),
    EventSpec(
        UNKNOWN_JOINS,
        "Unknown device joins the LAN",
        "A device you have not recognised appears on your network, not just nearby.",
        (
            _statuses(
                "statuses",
                "Tags that count as unknown",
                ["not_set", "private_mac", "unknown", "suspicious", "intruder", "blocked"],
            ),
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
            Option("sample", "flag", "Sample ARP packets for six seconds during discovery", True),
            Option("burst", "number", "Announcements per sender in one sample before warning", 5, low=2, high=4096),
            Option(
                "gateway_trust",
                "words",
                "Trusted gateways by network",
                [],
                hint="Use interface@gateway=MAC from ARP history. "
                "Windows uses the adapter ID and subnet so DHCP renewals keep the same rule.",
            ),
            Option("gateway_change", "flag", "The gateway's MAC changes", True),
            Option("ip_conflict", "flag", "Two MACs claim one IP", True),
            Option("flip_minutes", "number", "An IP going back and forth within (minutes) is a conflict", 10, low=1),
            Option(
                "expected_macs",
                "macs",
                "Allowed takeovers on every network (legacy)",
                [],
                hint="Prefer network-specific trust. This list also affects non-gateway IP conflicts.",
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
            Option("strict_bssid", "flag", "Require listed BSSIDs even for devices tagged Known", False),
            Option("weaker_security", "flag", "The name appears with weaker encryption", True),
        ),
        priority=5,
        keeps_memory=True,
        note="An exact copy of a trusted BSSID with the same encryption cannot be told apart.",
    ),
    EventSpec(
        SUSPICIOUS_VISIBLE,
        "Suspicious device visible",
        "A device with one of these tags becomes visible.",
        (
            _statuses(
                "statuses",
                "Tags",
                ["suspicious", "tracker", "rogue_ap", "intruder", "compromised", "quarantine", "blocked"],
            ),
            Option("away_minutes", "number", "Again after it was not seen for (minutes)", 30),
        ),
        priority=5,
        cooldown_minutes=15,
        note="Tags are set in the device table; nearby devices have none.",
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
        group="nearby",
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
        group="nearby",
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
        group="health",
    ),
    EventSpec(
        PING_DEGRADED,
        "Ping loss or latency jumps",
        "The router or a watched device answers much worse than usual.",
        (
            Option("gateway", "flag", "The router (default gateway)", True),
            Option("watched", "flag", "Devices with presence notifications", True),
            _statuses("statuses", "Also devices with these tags", []),
            Option("window", "number", "Judge the last (pings)", 20, low=5, high=100),
            Option("loss_increase", "number", "Loss rises by at least (percentage points)", 25, low=1, high=100),
            Option("latency_factor", "number", "Latency is at least (times the usual)", 3, low=2, high=100),
            Option("latency_extra", "number", "And slower by at least (ms)", 50, low=1),
            Option("recovered", "flag", "Also tell me when it is back to normal", True),
        ),
        cooldown_minutes=30,
        note="One ping per scan, so it first needs some minutes of history. Sleeping phones lose pings normally.",
        group="health",
    ),
    EventSpec(
        LINK_QUALITY,
        "Internet quality degraded",
        "Report sustained ping loss, slow replies or jitter for each destination.",
        (
            Option("minutes", "number", "Averaging window (minutes)", 5, low=1, high=60),
            Option("loss", "number", "Ping loss (%)", 20, high=100),
            Option("average", "number", "Mean ping (ms)", 150),
            Option("jitter", "number", "Mean jitter (ms)", 40),
            Option("router", "flag", "Include router", True),
            Option("recovered", "flag", "Notify on recovery", True),
        ),
        group="internet",
        cooldown_minutes=60,
        note="Set a threshold to zero to disable it. Evaluated at each discovery cycle. "
        "ICMP filtering can look like loss.",
    ),
    EventSpec(
        INTERNET_DOWN,
        "Internet down and back",
        "The router loses the internet connection, and how long it was down when it returns.",
        (
            Option("down_minutes", "number", "Report after (minutes down)", 2, high=1440),
            Option("back", "flag", "Tell me when it is back, with the duration", True),
            Option("router_silent", "flag", "Also when the router does not answer at all", True),
            Option("short_drops", "flag", "Also short reconnects (includes a daily forced reconnect)", False),
        ),
        priority=5,
        cooldown_minutes=0,
        note="A push cannot leave while the internet is down. It is retried for 10 minutes; after a longer outage "
        "the message that it is back gives the duration.",
        group="internet",
    ),
    EventSpec(
        DSL_SYNC,
        "DSL resync or lower rate",
        "The DSL line synchronises again, or syncs slower than usual.",
        (
            Option("resync", "flag", "The line resynchronises", True),
            Option("drop_percent", "number", "The rate is lower than usual by (percent, 0 = off)", 10, high=90),
        ),
        priority=4,
        cooldown_minutes=15,
        group="internet",
    ),
    EventSpec(
        DSL_QUALITY,
        "DSL line quality",
        "CRC errors rise or the noise margin falls, which often comes before dropouts.",
        (
            Option("crc_errors", "number", "CRC errors within the period (0 = off)", 100, high=1000000),
            Option("window_minutes", "number", "Period (minutes)", 15, low=1, high=1440),
            Option("margin_low", "number", "Noise margin below (dB, 0 = off)", 3, high=40),
            Option("margin_drop", "number", "Noise margin below usual by (dB, 0 = off)", 3, high=40),
            Option("recovered", "flag", "Also tell me when it is back to normal", True),
        ),
        priority=4,
        group="internet",
    ),
    EventSpec(
        PORT_OPENING,
        "New opening to the internet",
        "The router forwards a new port, or its remote access is switched on.",
        (
            Option("forwardings", "flag", "New port forwardings, also those devices open via UPnP or PCP", True),
            Option("remote_access", "flag", "Remote access to the router is switched on", True),
        ),
        priority=5,
        cooldown_minutes=0,
        keeps_memory=True,
        note="The router's interface does not list IPv6 openings, so those are not seen.",
        group="internet",
    ),
    EventSpec(
        DNS_CHANGED,
        "DNS server changed",
        "The DNS servers of the router or of this computer change, as in a DNS hijack.",
        (
            Option("internet_dns", "flag", "The router's internet DNS", True),
            Option("lan_dns", "flag", "The DNS the router gives to devices", True),
            Option("host_dns", "flag", "This computer's DNS", True),
            Option("expected", "words", "DNS servers that are fine", [], hint="IP addresses."),
        ),
        priority=5,
        keeps_memory=True,
        note="A VPN or another network also changes this computer's DNS.",
        group="internet",
    ),
    EventSpec(
        PUBLIC_IP,
        "Public IP changed",
        "The router gets a different public IPv4 address, which can break remote access.",
        (Option("show_address", "flag", "Put the addresses in the message", False),),
        cooldown_minutes=0,
        keeps_memory=True,
        group="internet",
    ),
    EventSpec(
        ROUTER_CHANGED,
        "Router restarted or updated",
        "The router restarts or its firmware changes.",
        (
            Option("reboot", "flag", "It restarted", True),
            Option("firmware", "flag", "Its firmware changed", True),
        ),
        cooldown_minutes=0,
        keeps_memory=True,
        group="internet",
    ),
    EventSpec(
        ROUTER_RESOURCES,
        "Router CPU or memory high",
        "An ASUS router reports sustained high CPU or memory use.",
        (
            Option("cpu", "number", "CPU threshold percent (0 disables)", 90, high=100),
            Option("memory", "number", "Memory threshold percent (0 disables)", 95, high=100),
            Option("minutes", "number", "For at least (minutes)", 10, low=5, high=1440),
        ),
        group="internet",
    ),
    EventSpec(
        MESH_OFFLINE,
        "Mesh repeater offline",
        "A repeater loses its connection to the mesh.",
        (
            Option("offline_minutes", "number", "After (minutes)", 5, high=1440),
            Option("recovered", "flag", "Also tell me when it is back", True),
        ),
        priority=4,
        cooldown_minutes=10,
        group="internet",
    ),
    EventSpec(
        GUEST_JOINS,
        "Device joins the guest network",
        "A device connects to the router's guest network.",
        (
            Option("away_minutes", "number", "Again after it was gone for (minutes)", 60),
            _statuses("ignore_statuses", "Not for devices with these tags", []),
        ),
        cooldown_minutes=10,
        group="internet",
    ),
    EventSpec(
        SECOND_DHCP,
        "Second DHCP server",
        "A device takes its address from a DHCP server that is not yours.",
        (Option("expected", "words", "Your DHCP servers", [], hint="IP addresses. Empty = learn the first one."),),
        priority=5,
        keeps_memory=True,
        note="Listens only, so it sees a server once a device chooses it.",
    ),
    EventSpec(
        LONG_RETURN,
        "Known device returns after a long absence",
        "Notify me when a previously seen device is detected again. Only time the collector was running counts.",
        (
            Option("away_days", "number", "Minimum days away", 14, low=1, high=3650),
            Option("follow", "flag", "Also notify me of each arrival and departure after the return", False),
            Option("follow_days", "number", "Follow the device for (days)", 30, low=1, high=3650),
            Option("change_minutes", "number", "Minutes away before a change counts", 5, low=1, high=10080),
            Option("macs", "macs", "Only these MAC addresses", [], hint="Leave empty for all previously seen devices."),
            _statuses("statuses", "Require one of these tags (optional)", []),
        ),
        cooldown_minutes=0,
        note=(
            "Existing device watches keep their settings. "
            "Turning off this rule or follow-up ends its temporary watches."
        ),
        group="health",
    ),
    EventSpec(
        IMPORTANT_OFFLINE,
        "Server, NAS or printer offline",
        "An important device disappears, without setting up notifications for each one.",
        (
            _statuses("statuses", "Devices with these tags", ["server", "printer"]),
            Option("nas", "flag", "Devices in the category NAS", True),
            Option("printers", "flag", "Devices in the category Printer", True),
            Option("offline_minutes", "number", "After being missed for (minutes)", 15, low=1, high=1440),
            Option("recovered", "flag", "Also tell me when it is back", True),
        ),
        priority=4,
        cooldown_minutes=0,
        note="Only devices seen since switching on are followed. Printers that sleep deeply may look offline.",
        group="health",
    ),
    EventSpec(
        DAILY_DIGEST,
        "Daily digest",
        "Collects low-priority alerts into one message a day instead of sending each one.",
        (
            Option("hour", "number", "Send from (hour, 0-23, your time zone)", 8, high=23),
            Option("up_to", "choice", "Collect alerts up to priority", 2, choices=PRIORITIES[:4]),
            Option("popups", "flag", "Still show those alerts as pop-ups", True),
        ),
        cooldown_minutes=0,
        keeps_memory=True,
        note="Device and nearby notifications are not collected, only alerts from this page.",
        group="summary",
    ),
)
BY_KEY = {spec.key: spec for spec in SPECS}
