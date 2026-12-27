"""SQLAlchemy database models for device visibility tracking."""

from collections.abc import Iterable
from datetime import datetime
from typing import Any

from sqlalchemy import JSON, BigInteger, Boolean, DateTime, Float, Index, Integer, String, Text, UniqueConstraint, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.orm.attributes import flag_modified
from sqlalchemy.sql.elements import ColumnElement

from src.device_status import DEFAULT_TRUST_STATUS, TRUST_STATUS_KEYS


class Base(DeclarativeBase):
    """Base class for all database models."""


class SyslogEntry(Base):
    __tablename__ = "syslog_entries"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    data: Mapped[dict[str, str]] = mapped_column(JSON, nullable=False)


class Device(Base):
    """A discovered wireless device (WiFi AP, station, or Bluetooth device).

    Stores the device's identity and the most recent metadata.
    """

    __tablename__ = "devices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    mac_address: Mapped[str] = mapped_column(String(17), unique=True, nullable=False, index=True)
    device_type: Mapped[str] = mapped_column(String(20), nullable=False)  # "wifi_ap", "wifi_client", "bluetooth"
    vendor: Mapped[str | None] = mapped_column(String(255), nullable=True)
    device_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ssid: Mapped[str | None] = mapped_column(String(255), nullable=True)
    network_type: Mapped[str | None] = mapped_column(String(50), nullable=True)
    authentication: Mapped[str | None] = mapped_column(String(100), nullable=True)
    encryption: Mapped[str | None] = mapped_column(String(100), nullable=True)
    radio_type: Mapped[str | None] = mapped_column(String(50), nullable=True)
    channel: Mapped[int | None] = mapped_column(Integer, nullable=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(45), nullable=True)
    observations: Mapped[dict[str, Any] | None] = mapped_column(JSON(none_as_null=True), nullable=True)
    preferences: Mapped[dict[str, Any] | None] = mapped_column(JSON(none_as_null=True), nullable=True)
    ble_metadata: Mapped[dict[str, Any] | None] = mapped_column(JSON(none_as_null=True), nullable=True)
    # Permission to read this device over Bluetooth: True = remembered, False = ask each time, None = use the
    # scan.ble_inspection_allowed_by_default setting.
    inspection_allowed: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    ping_rtt_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    ping_rtt_upper_bound: Mapped[bool | None] = mapped_column(nullable=True)
    ping_checked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    ping_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    ping_replies: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    ping_statistics_started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    category: Mapped[str | None] = mapped_column(String(50), nullable=True)
    extra_info: Mapped[str | None] = mapped_column(Text, nullable=True)
    wifi_metadata: Mapped[str | None] = mapped_column(Text, nullable=True)
    probe_signal_dbm: Mapped[float | None] = mapped_column(Float, nullable=True)
    probe_signal_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    is_whitelisted: Mapped[bool] = mapped_column(default=False, nullable=False)
    # Operator assessment shown as an icon in the device table: see src/device_status.py.
    trust_status: Mapped[str] = mapped_column(String(20), default="not_set", server_default="not_set", nullable=False)
    # The first tag remains in trust_status for sorting and legacy clients.
    # Delimit additional keys on both sides for exact matches on SQLite and PostgreSQL.
    extra_tags: Mapped[str] = mapped_column(Text, default="", server_default="", nullable=False)
    reconnect_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    # Comma-separated "port/service" pairs, e.g. "22/ssh,80/http,443/https".
    # Populated by the optional port scanner; None means not yet scanned.
    open_ports: Mapped[str | None] = mapped_column(Text, nullable=True)
    port_scan_requested_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # When the configured short port list (quick scan) and all 65,535 TCP ports (full scan) were last
    # scanned. open_ports holds the newer result; an automatic rescan keeps ports it did not probe.
    quick_port_scan_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    full_port_scan_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # UDP ports apart from the TCP ones: "53/dns,123/ntp,5353/mdns?" (a ? marks a silent, open|filtered port).
    # What answered on each open TCP port, by port number: {"22": {"service": "ssh", "product": "OpenSSH_9.2", ...}}
    # (see src/service_probe.py), and when it was read.
    service_info: Mapped[dict[str, Any] | None] = mapped_column(JSON(none_as_null=True), nullable=True)
    services_probed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    open_udp_ports: Mapped[str | None] = mapped_column(Text, nullable=True)
    quick_udp_scan_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    full_udp_scan_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # Subnet/VLAN label from ping_sweep config, e.g. "office", "IoT".
    network_segment: Mapped[str | None] = mapped_column(String(100), nullable=True)
    # MAC address of the canonical device this record was merged into.
    # Set when a randomized MAC is identified as belonging to a known device.
    # The record is kept for audit purposes; the canonical device holds the
    # aggregated visibility history.
    merged_into: Mapped[str | None] = mapped_column(String(17), nullable=True)
    # Hidden from the device table by the operator at this time, until the device appears again: hidden while its
    # latest visibility window started at or before this time (see src/device_filter.py).
    hidden_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # Human-readable label / alias for the device set by the operator.
    label: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # Free-form operator notes about this device.
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Authenticated media URL for a photo stored under the configured data directory.
    photo_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    # Fingerprint confidence score (0.0–1.0) from the fingerprinting subsystem.
    # None means fingerprinting has not been run on this device.
    fingerprint_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    # Identification evidence per source (JSON, see src/identity.py) and what it adds up to.
    identity: Mapped[str | None] = mapped_column(Text, nullable=True)
    os_guess: Mapped[str | None] = mapped_column(String(60), nullable=True)
    model: Mapped[str | None] = mapped_column(String(100), nullable=True)
    # TTL of the last ping reply: about 64 for Linux/Android/Apple, 128 for Windows, 255 for network gear.
    ping_ttl: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, server_default=func.now(), onupdate=func.now(), nullable=False
    )

    @property
    def tags(self) -> list[str]:
        extra = self.extra_tags.strip(",").split(",") if self.extra_tags else []
        return [self.trust_status or DEFAULT_TRUST_STATUS, *extra]

    @tags.setter
    def tags(self, keys: Iterable[str]) -> None:
        selected = list(dict.fromkeys(key for key in keys if key != DEFAULT_TRUST_STATUS))
        if any(key not in TRUST_STATUS_KEYS for key in selected):
            raise ValueError("Unknown device tag")
        self.trust_status = selected[0] if selected else DEFAULT_TRUST_STATUS
        self.extra_tags = "," + ",".join(selected[1:]) + "," if len(selected) > 1 else ""

    @classmethod
    def has_any_tag(cls, keys: Iterable[str]) -> ColumnElement[bool]:
        wanted = tuple(keys)
        match: ColumnElement[bool] = cls.trust_status.in_(wanted)
        for key in wanted:
            match = match | cls.extra_tags.contains(f",{key},", autoescape=True)
        return match

    def keep_activity_time(self) -> None:
        """Keep ``updated_at`` for this flush: operator edits and manual port scans are not device activity.

        ``updated_at`` drives the dashboard's default "most recent first" order, so without this, setting a
        status or a note would move the device to the top of the table.
        """
        flag_modified(self, "updated_at")  # the column is then written as is, so onupdate does not apply

    @property
    def ping_loss_percent(self) -> float | None:
        """Percentage of recorded ICMP checks without an echo reply."""
        if not self.ping_attempts:
            return None
        return round(100 * (self.ping_attempts - self.ping_replies) / self.ping_attempts, 1)

    def __repr__(self) -> str:
        """Return string representation of Device."""
        name = self.device_name or self.ssid or self.mac_address
        return f"<Device(mac={self.mac_address}, type={self.device_type}, name={name})>"


class DeviceAddress(Base):
    """An IP address seen for a device; ``Device.ip_address`` is the one used for pings and scans."""

    __tablename__ = "device_addresses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    mac_address: Mapped[str] = mapped_column(String(17), nullable=False)
    address: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    # What reported it last: arp, dhcp, mdns, ssdp, ndp, ping, plugin, or stored (copied on upgrade).
    source: Mapped[str] = mapped_column(String(10), nullable=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime, nullable=False)

    __table_args__ = (UniqueConstraint("mac_address", "address", name="uq_device_addresses_mac_address"),)


class VisibilityWindow(Base):
    """A time window during which a device was continuously visible.

    Instead of storing every scan result, we store the start and end
    of each continuous visibility period along with signal statistics.
    """

    __tablename__ = "visibility_windows"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    mac_address: Mapped[str] = mapped_column(String(17), nullable=False, index=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    last_seen: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    signal_strength_dbm: Mapped[float | None] = mapped_column(Float, nullable=True)
    min_signal_dbm: Mapped[float | None] = mapped_column(Float, nullable=True)
    max_signal_dbm: Mapped[float | None] = mapped_column(Float, nullable=True)
    scan_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    ping_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    ping_replies: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    ping_statistics_started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    # Composite index for the most common query: mac + time range
    __table_args__ = (Index("ix_visibility_windows_mac_last_seen", "mac_address", "last_seen"),)

    @property
    def ping_loss_percent(self) -> float | None:
        """Loss among the ICMP checks recorded for this window."""
        if not self.ping_attempts:
            return None
        return round(100 * (self.ping_attempts - self.ping_replies) / self.ping_attempts, 1)

    def __repr__(self) -> str:
        """Return string representation of VisibilityWindow."""
        return (
            f"<VisibilityWindow(mac={self.mac_address}, "
            f"first={self.first_seen}, last={self.last_seen}, "
            f"signal={self.signal_strength_dbm}dBm)>"
        )


class CollectorRun(Base):
    """A continuous period during which the scan collector was running.

    A new row starts when the collector starts or resumes after a gap longer
    than the scan interval allows (process stopped, host asleep). Periods not
    covered by any run are shown as "collector not running" in the calendar.
    """

    __tablename__ = "collector_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    last_heartbeat_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    interval_seconds: Mapped[int] = mapped_column(Integer, nullable=False)


class PresenceWatch(Base):
    """Operator request to be notified when a device leaves or arrives."""

    __tablename__ = "presence_watches"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    mac_address: Mapped[str] = mapped_column(String(17), unique=True, nullable=False, index=True)
    notify_leave: Mapped[bool] = mapped_column(default=True, nullable=False)
    # Observed absence (collector running) before a present device counts as gone.
    leave_after_minutes: Mapped[int] = mapped_column(Integer, default=15, nullable=False)
    notify_arrive: Mapped[bool] = mapped_column(default=True, nullable=False)
    # Observed absence required before a new sighting counts as an arrival.
    arrive_after_minutes: Mapped[int] = mapped_column(Integer, default=60, nullable=False)
    # Minimum time between notifications for this device; extra changes are counted, not shown.
    cooldown_minutes: Mapped[int] = mapped_column(Integer, default=30, nullable=False)
    # Comma-separated delivery channels: toast, ntfy, webhook, mqtt (see src/notification_channels.py).
    channels: Mapped[str] = mapped_column(String(100), default="toast", server_default="toast", nullable=False)
    ntfy_topic: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # IANA time zone of the browser that saved the settings; used for times in phone/webhook text.
    timezone: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # A manually saved watch has no expiry.
    automatic_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # Evaluation state.
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    leave_notified: Mapped[bool] = mapped_column(default=False, nullable=False)
    last_notified_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    suppressed_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), nullable=False)


class DeviceGroup(Base):
    """A presence rule over several devices (see src/device_groups.py)."""

    __tablename__ = "device_groups"
    __table_args__ = ({"sqlite_autoincrement": True},)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    members: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    rule: Mapped[str] = mapped_column(String(10), nullable=False)
    at_least: Mapped[int] = mapped_column(Integer, default=2, nullable=False)
    away_after_minutes: Mapped[int] = mapped_column(Integer, default=15, nullable=False)
    notify_on: Mapped[bool] = mapped_column(default=True, nullable=False)
    notify_off: Mapped[bool] = mapped_column(default=True, nullable=False)
    cooldown_minutes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    channels: Mapped[str] = mapped_column(String(100), default="toast", nullable=False)
    timezone: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # {"members": {mac: {"seen": iso, "away": bool}}, "active": bool}; None until first checked.
    state: Mapped[dict[str, Any] | None] = mapped_column(JSON(none_as_null=True), nullable=True)
    last_notified_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class Notification(Base):
    """A message shown to the operator as a toast on the web UI."""

    __tablename__ = "notifications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    # When the change actually happened (e.g. last sighting before leaving).
    event_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # Notifications produced in the same evaluation share a batch and are shown together.
    batch_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    kind: Mapped[str] = mapped_column(String(30), nullable=False)  # left, arrived, collector_offline, collector_online
    mac_address: Mapped[str | None] = mapped_column(String(17), nullable=True, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    read_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    # Where to deliver, e.g. "toast,ntfy:my-topic"; delivery results once attempted.
    channels: Mapped[str] = mapped_column(Text, default="toast", server_default="toast", nullable=False)
    timezone: Mapped[str | None] = mapped_column(String(64), nullable=True)
    delivery: Mapped[str | None] = mapped_column(Text, nullable=True)
    # ntfy priority 1 (lowest) to 5 (urgent); None = the kind's usual priority.
    priority: Mapped[int | None] = mapped_column(Integer, nullable=True)


class EventSetting(Base):
    """An alert's settings (see src/events/catalogue.py); key "*" holds those for all alerts."""

    __tablename__ = "event_settings"

    key: Mapped[str] = mapped_column(String(30), primary_key=True)
    enabled: Mapped[bool] = mapped_column(default=False, nullable=False)
    options: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    # None = the default channels of the "*" row.
    channels: Mapped[str | None] = mapped_column(String(100), nullable=True)
    timezone: Mapped[str | None] = mapped_column(String(64), nullable=True)


class EventState(Base):
    """What an alert remembers about one subject between scans, as JSON."""

    __tablename__ = "event_states"

    key: Mapped[str] = mapped_column(String(30), primary_key=True)
    subject: Mapped[str] = mapped_column(String(128), primary_key=True)
    data: Mapped[str] = mapped_column(Text, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)


class LinkQuality(Base):
    """One connectivity check or a compact UTC hour of counts and latency distributions."""

    __tablename__ = "link_quality"
    at: Mapped[datetime] = mapped_column(DateTime, primary_key=True)
    hourly: Mapped[bool] = mapped_column(Boolean, nullable=False)
    data: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)


class ConnectivityPeriod(Base):
    """Consecutive checks with the same reachable destinations."""

    __tablename__ = "connectivity_periods"
    id: Mapped[int] = mapped_column(primary_key=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    checked_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    checks: Mapped[int] = mapped_column(Integer, nullable=False)
    readings: Mapped[dict[str, float | None]] = mapped_column(JSON, nullable=False)


class RadioCapture(Base):
    """One compact summary per monitor capture; never stores packet payloads."""

    __tablename__ = "radio_captures"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    interface: Mapped[str] = mapped_column(String(100), nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    completed_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    frames: Mapped[int] = mapped_column(Integer, nullable=False)
    data_management_frames: Mapped[int] = mapped_column(Integer, nullable=False)
    retry_frames: Mapped[int] = mapped_column(Integer, nullable=False)
    flags_reported_frames: Mapped[int] = mapped_column(Integer, nullable=False)
    bad_fcs_frames: Mapped[int] = mapped_column(Integer, nullable=False)
    signal_samples: Mapped[int] = mapped_column(Integer, nullable=False)
    noise_samples: Mapped[int] = mapped_column(Integer, nullable=False)
    signal_avg_dbm: Mapped[float | None] = mapped_column(Float, nullable=True)
    noise_avg_dbm: Mapped[float | None] = mapped_column(Float, nullable=True)
    snr_avg_db: Mapped[float | None] = mapped_column(Float, nullable=True)
    frequencies_mhz: Mapped[str | None] = mapped_column(String(200), nullable=True)
    probe_stats: Mapped[dict[str, Any] | None] = mapped_column(JSON(none_as_null=True), nullable=True)


class NearbyDevice(Base):
    """An OS discovery endpoint; its identity is not assumed to be a MAC address."""

    __tablename__ = "nearby_devices"
    identity: Mapped[str] = mapped_column(String(64), primary_key=True)
    source: Mapped[str] = mapped_column(String(20), nullable=False)
    name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    address: Mapped[str | None] = mapped_column(String(255), nullable=True)
    manufacturer: Mapped[str | None] = mapped_column(String(255), nullable=True)
    model: Mapped[str | None] = mapped_column(String(255), nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    scan_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class NearbyWatch(Base):
    """Notification settings for nearby devices; the row exists while they are switched on."""

    __tablename__ = "nearby_watches"

    # A NearbyDevice identity (its own setting replaces the general one), or "*" for any nearby device.
    # Both notify flags off = never notify about this device.
    identity: Mapped[str] = mapped_column(String(64), primary_key=True)
    notify_new: Mapped[bool] = mapped_column(default=True, nullable=False)
    notify_return: Mapped[bool] = mapped_column(default=True, nullable=False)
    # Discovery time without the device before seeing it again counts as becoming visible.
    away_minutes: Mapped[int] = mapped_column(Integer, default=5, nullable=False)
    cooldown_minutes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    channels: Mapped[str] = mapped_column(String(100), default="toast", server_default="toast", nullable=False)
    timezone: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_notified_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    suppressed_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)


class NearbyScan(Base):
    """Discovery health, including successful scans that found no present endpoints."""

    __tablename__ = "nearby_scans"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    completed_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    protocols_started: Mapped[int] = mapped_column(Integer, nullable=False)
    device_count: Mapped[int] = mapped_column(Integer, nullable=False)
    error: Mapped[str | None] = mapped_column(String(600), nullable=True)


class LineSample(Base):
    """The internet line at one poll (see src/history)."""

    __tablename__ = "line_samples"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    router: Mapped[str] = mapped_column(String(128), nullable=False)
    at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    # False = no connection or no answer from the router; None = not reported.
    online: Mapped[bool | None] = mapped_column(nullable=True)
    dsl_up: Mapped[bool | None] = mapped_column(nullable=True)
    rate_down_kbit: Mapped[int | None] = mapped_column(Integer, nullable=True)
    rate_up_kbit: Mapped[int | None] = mapped_column(Integer, nullable=True)
    rate_max_down_kbit: Mapped[int | None] = mapped_column(Integer, nullable=True)
    rate_max_up_kbit: Mapped[int | None] = mapped_column(Integer, nullable=True)
    retrains: Mapped[int | None] = mapped_column(Integer, nullable=True)
    uptime: Mapped[int | None] = mapped_column(Integer, nullable=True)
    connection_uptime: Mapped[int | None] = mapped_column(Integer, nullable=True)
    crc_errors: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    crc_exchange: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    fec_errors: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    errored_seconds: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    severe_seconds: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    fec_exchange: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    used_down_bps: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    used_up_bps: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    # Upload by priority class; together they are used_up_bps. There is no such split for the download.
    prio_realtime_bps: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    prio_high_bps: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    prio_default_bps: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    prio_low_bps: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    margin_down_db: Mapped[float | None] = mapped_column(Float, nullable=True)
    margin_up_db: Mapped[float | None] = mapped_column(Float, nullable=True)
    attenuation_down_db: Mapped[float | None] = mapped_column(Float, nullable=True)
    attenuation_up_db: Mapped[float | None] = mapped_column(Float, nullable=True)
    firmware: Mapped[str | None] = mapped_column(String(120), nullable=True)
    wan_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    cpu_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    memory_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    mesh_online: Mapped[int | None] = mapped_column(Integer, nullable=True)
    mesh_total: Mapped[int | None] = mapped_column(Integer, nullable=True)
    ethernet_ports: Mapped[dict[str, Any] | None] = mapped_column(JSON(none_as_null=True), nullable=True)
    wired_clients: Mapped[dict[str, str | None] | None] = mapped_column(JSON(none_as_null=True), nullable=True)
    wifi_sample_count: Mapped[int | None] = mapped_column(Integer, nullable=True)

    __table_args__ = (Index("ix_line_samples_router_at", "router", "at"),)


class WifiSample(Base):
    """A Wi-Fi client as the router saw it at one poll."""

    __tablename__ = "wifi_samples"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    mac_address: Mapped[str] = mapped_column(String(17), nullable=False)
    router: Mapped[str] = mapped_column(String(128), nullable=False)
    at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    signal_dbm: Mapped[int | None] = mapped_column(Integer, nullable=True)
    strength_percent: Mapped[int | None] = mapped_column(Integer, nullable=True)
    band: Mapped[str | None] = mapped_column(String(32), nullable=True)
    speed_down_kbit: Mapped[int | None] = mapped_column(Integer, nullable=True)
    speed_up_kbit: Mapped[int | None] = mapped_column(Integer, nullable=True)
    via: Mapped[str | None] = mapped_column(String(80), nullable=True)
    ssid: Mapped[str | None] = mapped_column(String(64), nullable=True)
    connected_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    standards: Mapped[str | None] = mapped_column(String(24), nullable=True)
    security: Mapped[str | None] = mapped_column(String(24), nullable=True)
    width_mhz: Mapped[int | None] = mapped_column(Integer, nullable=True)
    streams: Mapped[int | None] = mapped_column(Integer, nullable=True)
    features: Mapped[str | None] = mapped_column(String(32), nullable=True)

    __table_args__ = (
        Index("ix_wifi_samples_mac_address_at", "mac_address", "at"),
        Index("ix_wifi_samples_router_at", "router", "at"),
    )


class AccessPointSample(Base):
    """One radio of an access point as the router or a Wi-Fi scan saw it: what it supports and how busy it is.

    A FRITZ!Box and its repeaters report each of their radios (``source`` "router", one row per band); the scan of
    nearby networks reports one row per BSSID (``source`` "scan"). Rows are written when something changed or now
    and then, not on every poll (see ``src/ap_samples.py``).
    """

    __tablename__ = "ap_samples"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    mac_address: Mapped[str] = mapped_column(String(17), nullable=False)
    source: Mapped[str] = mapped_column(String(8), nullable=False)
    at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    band: Mapped[str | None] = mapped_column(String(8), nullable=True)
    channel: Mapped[int | None] = mapped_column(Integer, nullable=True)
    width_mhz: Mapped[int | None] = mapped_column(Integer, nullable=True)
    standards: Mapped[str | None] = mapped_column(String(24), nullable=True)
    security: Mapped[str | None] = mapped_column(String(24), nullable=True)
    features: Mapped[str | None] = mapped_column(String(48), nullable=True)
    streams: Mapped[int | None] = mapped_column(Integer, nullable=True)
    signal_dbm: Mapped[int | None] = mapped_column(Integer, nullable=True)  # scans only
    noise_dbm: Mapped[int | None] = mapped_column(Integer, nullable=True)  # router radios only
    utilization_percent: Mapped[int | None] = mapped_column(Integer, nullable=True)
    stations: Mapped[int | None] = mapped_column(Integer, nullable=True)

    __table_args__ = (Index("ix_ap_samples_mac_address_at", "mac_address", "at"),)


class RouterLatencySample(Base):
    """A router's own latency measurement to a device (FRITZ!Box mesh ``rt_latency``), at the router's time.

    AVM does not document the unit, so the raw value is kept as reported.
    """

    __tablename__ = "router_latency_samples"

    mac_address: Mapped[str] = mapped_column(String(17), primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime, primary_key=True)  # when the router measured, UTC
    router: Mapped[str] = mapped_column(String(128), primary_key=True)
    raw: Mapped[int] = mapped_column(Integer, nullable=False)

    __table_args__ = (Index("ix_router_latency_samples_at", "at"),)


class SavedFilter(Base):
    """A named filter of the device table; at most one is the default the table opens with."""

    __tablename__ = "saved_filters"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(80), nullable=False, unique=True)
    query: Mapped[str] = mapped_column(Text, nullable=False)  # canonical query string, see src/device_filter.py
    is_default: Mapped[bool] = mapped_column(default=False, server_default="0", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.now())


class PingSample(Base):
    """A device's pings in one interval: 5 minutes, merged into hours after a week (src/history/pings.py)."""

    __tablename__ = "ping_samples"

    # The key in this order also serves the charts, which read one device's rows by time.
    mac_address: Mapped[str] = mapped_column(String(17), primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime, primary_key=True)  # start of the interval, UTC
    seconds: Mapped[int] = mapped_column(Integer, primary_key=True)  # 300 or 3600
    attempts: Mapped[int] = mapped_column(Integer, nullable=False)
    replies: Mapped[int] = mapped_column(Integer, nullable=False)
    # Reply times, for the average and the highest; a "<1 ms" reply counts as 1 ms.
    rtt_count: Mapped[int] = mapped_column(Integer, nullable=False)
    rtt_sum_ms: Mapped[float] = mapped_column(Float, nullable=False)
    rtt_max_ms: Mapped[float | None] = mapped_column(Float, nullable=True)

    __table_args__ = (Index("ix_ping_samples_seconds_at", "seconds", "at"),)  # for merging and purging


class ScanSample(Base):
    """One scan cycle of the collector: how long it took, what it found and which scanners failed."""

    __tablename__ = "scan_samples"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)  # when the cycle started, UTC
    duration_seconds: Mapped[float] = mapped_column(Float, nullable=False)
    wifi: Mapped[int] = mapped_column(Integer, nullable=False, default=0)  # results per scanner
    bluetooth: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    network: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    operations: Mapped[dict[str, Any] | None] = mapped_column(JSON(none_as_null=True), nullable=True)
    # Scanner name -> reason, for the scanners that failed in this cycle.
    failures: Mapped[dict[str, str] | None] = mapped_column(JSON(none_as_null=True), nullable=True)


class TrafficCounter(Base):
    """The last reading of a byte counter; ``subject`` is a MAC, or "*" for the router's total."""

    __tablename__ = "traffic_counters"

    router: Mapped[str] = mapped_column(String(128), primary_key=True)
    subject: Mapped[str] = mapped_column(String(17), primary_key=True)
    name: Mapped[str | None] = mapped_column(String(80), nullable=True)
    down_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    up_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    at: Mapped[datetime] = mapped_column(DateTime, nullable=False)


class TrafficHour(Base):
    """Bytes of one hour (UTC), from the differences between counter readings."""

    __tablename__ = "traffic_hours"

    router: Mapped[str] = mapped_column(String(128), primary_key=True)
    subject: Mapped[str] = mapped_column(String(17), primary_key=True)
    hour: Mapped[datetime] = mapped_column(DateTime, primary_key=True, index=True)
    down_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    up_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)

    __table_args__ = (Index("ix_traffic_hours_subject_hour", "subject", "hour"),)


class PriorityPeriod(Base):
    """When a router prioritized a device. ``kind`` is "rule" or "active"; no end = still so."""

    __tablename__ = "priority_periods"

    router: Mapped[str] = mapped_column(String(128), primary_key=True)
    mac_address: Mapped[str] = mapped_column(String(17), primary_key=True)
    kind: Mapped[str] = mapped_column(String(8), primary_key=True)
    start: Mapped[datetime] = mapped_column(DateTime, primary_key=True)
    end: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    name: Mapped[str | None] = mapped_column(String(80), nullable=True)

    __table_args__ = (Index("ix_priority_periods_router_end", "router", "end"),)


class RadioEvent(Base):
    """An explicit radar detection reported in an imported router log."""

    __tablename__ = "radio_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    source: Mapped[str] = mapped_column(String(64), nullable=False)
    imported_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    reported_time: Mapped[str | None] = mapped_column(String(80), nullable=True)
    channel: Mapped[int | None] = mapped_column(Integer, nullable=True)
    message: Mapped[str] = mapped_column(Text, nullable=False)


class BatterySample(Base):
    __tablename__ = "battery_samples"
    mac_address: Mapped[str] = mapped_column(String(17), primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime, primary_key=True)
    level: Mapped[int] = mapped_column(Integer)


class VpnSnapshot(Base):
    __tablename__ = "vpn_snapshots"
    router: Mapped[str] = mapped_column(String(128), primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime)
    peers: Mapped[list[str]] = mapped_column(JSON)
