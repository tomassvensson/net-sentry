"""Saved alert settings and what each alert remembers between scans."""

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from src.events.catalogue import BY_KEY, DAILY_DIGEST, GENERAL, LONG_RETURN, EventSpec
from src.events.catalogue import EVIL_TWIN as _EVIL_TWIN
from src.models import Device, EventSetting, EventState, Notification, PresenceWatch
from src.notification_channels import HELD_FOR_DIGEST, TOAST, decode_channels
from src.notifications import NotificationBatch
from src.presence_calendar import as_naive_utc, as_utc

SENT = "sent|"
_UNSAFE = str.maketrans("", "", "{}<>")


def safe(text: object, limit: int = 80) -> str:
    """Text from the network, without time markers, Slack mentions or line breaks, and not too long."""
    return " ".join(str(text or "").translate(_UNSAFE).split())[:limit]


def bounded(subject: str) -> str:
    """A state subject that fits the column; long ones become a hash."""
    return subject if len(subject) <= 128 else hashlib.sha256(subject.encode()).hexdigest()


@dataclass(frozen=True)
class Resolved:
    """An alert's settings with the defaults filled in."""

    spec: EventSpec
    enabled: bool
    options: dict[str, Any]
    channels: str
    own_channels: str | None
    timezone: str | None


def general_setting(session: Session) -> tuple[bool, str, str | None]:
    """Whether alerts run at all, their default channels and the time zone for message text."""
    row = session.get(EventSetting, GENERAL)
    if row is None:
        return True, TOAST, None
    return row.enabled, row.channels or TOAST, row.timezone


def resolve(session: Session, key: str) -> Resolved:
    """One alert's effective settings."""
    spec = BY_KEY[key]
    _, channels, timezone = general_setting(session)
    row = session.get(EventSetting, key)
    options = spec.defaults()
    if row is not None:
        options.update({name: value for name, value in json.loads(row.options or "{}").items() if name in options})
    own = row.channels if row else None
    zone = (row.timezone if row else None) or timezone
    return Resolved(spec, bool(row and row.enabled), options, own or channels, own, zone)


def active_option(session: Session, key: str, name: str) -> Any:
    """An option of an alert that is running, else None."""
    if not general_setting(session)[0]:
        return None
    setting = resolve(session, key)
    return setting.options[name] if setting.enabled else None


def forget(session: Session, key: str) -> None:
    """Drop what an alert has learned, so it starts again from the current state."""
    session.query(EventState).filter_by(key=key).delete(synchronize_session=False)


def save_general(session: Session, enabled: bool, channels: str, timezone: str | None) -> None:
    """Pause or resume all alerts and set their default channels."""
    was_enabled, _, _ = general_setting(session)
    row = session.get(EventSetting, GENERAL)
    if row is None:
        row = EventSetting(key=GENERAL, options="{}")
        session.add(row)
    row.enabled, row.channels = enabled, channels
    row.timezone = timezone or row.timezone
    if enabled and not was_enabled:
        for spec in BY_KEY.values():
            if not spec.keeps_memory:
                forget(session, spec.key)
        if resolve(session, LONG_RETURN).enabled:
            from src.events.returns import start_from_now

            start_from_now(session)


def save_event(
    session: Session, key: str, enabled: bool, options: dict[str, Any], channels: str | None, timezone: str | None
) -> Resolved:
    """Validate and save one alert. ``channels`` None = the default channels."""
    current = resolve(session, key)
    values = current.spec.clean(options, current.options)
    if key == "network_security":
        from src.security_feed import settings

        settings(values)
    if enabled and "networks" in values and not values["networks"]:
        raise ValueError("Choose or type at least one network")
    if key == _EVIL_TWIN:
        _forget_changed_networks(session, current.options["networks"], values["networks"])
    row = session.get(EventSetting, key)
    if row is None:
        row = EventSetting(key=key)
        session.add(row)
    if enabled and not current.enabled and not current.spec.keeps_memory:
        forget(session, key)
    if key == LONG_RETURN:
        from src.events.returns import start_from_now

        if enabled and not current.enabled:
            start_from_now(session)
        if not enabled or not values["follow"]:
            session.query(PresenceWatch).filter(PresenceWatch.automatic_until.is_not(None)).delete()
    row.enabled, row.options, row.channels = enabled, json.dumps(values), channels
    row.timezone = timezone or row.timezone
    session.flush()
    return resolve(session, key)


def network_subject(ssid: str) -> str:
    """Where the trusted access points of a network name are remembered."""
    return "ssid|" + hashlib.sha256(ssid.encode()).hexdigest()


def _forget_changed_networks(session: Session, before: list[dict[str, Any]], after: list[dict[str, Any]]) -> None:
    """A removed network, or one whose MAC list was emptied, must learn again instead of reusing old trust."""
    kept = {item["ssid"]: item["aps"] for item in after}
    for item in before:
        ssid = item["ssid"]
        if ssid not in kept or (item["aps"] and not kept[ssid]):
            session.query(EventState).filter_by(key=_EVIL_TWIN, subject=network_subject(ssid)).delete(
                synchronize_session=False
            )


def table_name(device: Device | None) -> str | None:
    """The name shown in the Name column of the device table."""
    return (device.device_name or device.ssid or device.hostname) if device else None


class Alerting:
    """What one detector works with during one evaluation: options, memory and a way to alert."""

    def __init__(self, session: Session, setting: Resolved, now: datetime) -> None:
        self.session = session
        self.setting = setting
        self.options = setting.options
        self.now = as_naive_utc(as_utc(now))
        self._rows = {row.subject: row for row in session.query(EventState).filter_by(key=setting.spec.key)}
        self._batch = NotificationBatch(session, as_utc(now))
        # Priorities up to this wait for the digest; 0 = none do.
        self._hold_up_to, self._hold_popups = 0, True
        if setting.spec.key != DAILY_DIGEST and general_setting(session)[0]:
            digest = resolve(session, DAILY_DIGEST)
            if digest.enabled:
                self._hold_up_to, self._hold_popups = digest.options["up_to"], digest.options["popups"]

    @property
    def created(self) -> list[Notification]:
        """The alerts raised so far."""
        return self._batch.created

    def get(self, subject: str) -> dict[str, Any] | None:
        """A copy of what is remembered about ``subject``."""
        row = self._rows.get(bounded(subject))
        return json.loads(row.data) if row else None

    def put(self, subject: str, data: dict[str, Any]) -> None:
        """Remember ``data``; writes only when it changed."""
        subject, text = bounded(subject), json.dumps(data, sort_keys=True)
        if (row := self._rows.get(subject)) is None:
            row = EventState(key=self.setting.spec.key, subject=subject, data=text, updated_at=self.now)
            self.session.add(row)
            self._rows[subject] = row
        elif row.data != text:
            row.data, row.updated_at = text, self.now

    def drop(self, subject: str) -> None:
        """Forget ``subject``."""
        if row := self._rows.pop(bounded(subject), None):
            self.session.delete(row)

    def subjects(self, prefix: str = "") -> list[str]:
        """Everything remembered, apart from the record of sent alerts."""
        return [s for s in self._rows if s.startswith(prefix) and not s.startswith(SENT)]

    def prune(self, days: int) -> None:
        """Forget what has not changed for ``days``."""
        cutoff = self.now - timedelta(days=days)
        for subject in [s for s, row in self._rows.items() if row.updated_at < cutoff]:
            self.drop(subject)

    def stamp(self) -> str:
        """Now, as stored in memory."""
        return self.now.isoformat()

    def since(self, stamp: str) -> timedelta:
        """Time passed since a stored stamp."""
        return self.now - datetime.fromisoformat(stamp)

    def device(self, mac: str) -> Device | None:
        """The device with this MAC."""
        return self.session.query(Device).filter_by(mac_address=mac).first()

    def who(self, mac: str, name_hint: str | None = None) -> str:
        """``Name (MAC)``, or the MAC if the device has no name."""
        name = safe(table_name(self.device(mac)) or name_hint)
        return f"{name} ({mac})" if name else mac

    def title_name(self, mac: str) -> str:
        """The Name column's text, with the MAC if another device has the same name."""
        device = self.device(mac)
        name = table_name(device)
        if not name:
            return mac
        others = (
            self.session.query(Device)
            .filter(
                (Device.device_name == name) | (Device.ssid == name) | (Device.hostname == name),
                Device.mac_address != mac,
                Device.merged_into.is_(None),
            )
            .all()
        )
        ambiguous = any(table_name(other) == name for other in others)
        return f"{safe(name)} ({mac})" if ambiguous else safe(name)

    def alert(
        self,
        subject: str,
        title: str,
        message: str,
        *,
        mac: str | None = None,
        channels: str | None = None,
        priority: int | None = None,
    ) -> bool:
        """Send, unless the same alert went out within its "do not repeat" time."""
        cooldown = timedelta(minutes=self.options["cooldown_minutes"])
        if cooldown:
            key = SENT + hashlib.sha256(subject.encode()).hexdigest()
            last = self.get(key)
            if last and self.since(last["at"]) < cooldown:
                return False
            self.put(key, {"at": self.stamp()})
        chosen = channels or self.setting.channels
        level = priority or self.options["priority"]
        held = level <= self._hold_up_to
        if held:
            popup = self._hold_popups and TOAST in decode_channels(chosen)[0]
            chosen = TOAST if popup else "history"  # no such channel: kept in the history only
        self._batch.add(
            self.setting.spec.kind,
            title[:255],
            message[:1500],  # ntfy turns longer messages into attachments
            mac=mac,
            event_at=as_utc(self.now),
            channels=chosen,
            timezone=self.setting.timezone,
            priority=level,
        )
        if held:
            self.created[-1].delivery = HELD_FOR_DIGEST
        return True


def channels_in_use(session: Session) -> list[str]:
    """Channels of the running alerts, which also want to hear when the collector stops."""
    running, default, _ = general_setting(session)
    if not running:
        return []
    rows = session.query(EventSetting).filter(EventSetting.key.in_(list(BY_KEY)), EventSetting.enabled).all()
    return list(dict.fromkeys(row.channels or default for row in rows if decode_channels(row.channels or default)[0]))
