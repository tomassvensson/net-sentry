"""Capture quality indicators and explicit router-reported radar events."""

import hashlib
import re
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from src.models import RadioCapture, RadioEvent


def capture_series(captures: list[RadioCapture]) -> dict[str, list[Any]]:
    """Use exactly the visible rows, oldest first. Missing driver readings stay missing."""
    from src.presence_calendar import as_utc

    rows = captures[::-1]
    return {
        "times": [as_utc(c.started_at).isoformat() for c in rows],
        "frames": [c.frames for c in rows],
        "frequencies": [len(c.frequencies_mhz.split(",")) if c.frequencies_mhz else None for c in rows],
        "retry": [100 * c.retry_frames / c.data_management_frames if c.data_management_frames else None for c in rows],
        "fcs": [100 * c.bad_fcs_frames / c.flags_reported_frames if c.flags_reported_frames else None for c in rows],
        "signal": [c.signal_avg_dbm for c in rows],
        "noise": [c.noise_avg_dbm for c in rows],
        "snr": [c.snr_avg_db for c in rows],
    }


class CaptureDiagnostics:
    """Count observed flags, preserving absent driver measurements as unknown."""

    def __init__(self, interface: str, started_at: datetime) -> None:
        self.summary = RadioCapture(
            interface=interface,
            started_at=started_at,
            completed_at=started_at,
            status="complete",
            frames=0,
            data_management_frames=0,
            retry_frames=0,
            flags_reported_frames=0,
            bad_fcs_frames=0,
            signal_samples=0,
            noise_samples=0,
        )
        self._signal_sum = 0.0
        self._noise_sum = 0.0
        self._snr_sum = 0.0
        self._snr_samples = 0
        self._frequencies: set[int] = set()

    def observe(self, packet: Any) -> None:
        """Inspect headers only, including corrupt frames excluded from device discovery."""
        from scapy.all import Dot11, RadioTap

        self.summary.frames += 1
        if not hasattr(packet, "haslayer"):
            return
        bad_fcs = False
        if packet.haslayer(RadioTap):
            radio = packet.getlayer(RadioTap)
            present = int(radio.present or 0)
            if present & (1 << 1):
                self.summary.flags_reported_frames += 1
                bad_fcs = bool(int(radio.Flags or 0) & 0x40)
                self.summary.bad_fcs_frames += int(bad_fcs)
            signal = self._reading(radio, present, 5, "dBm_AntSignal")
            noise = self._reading(radio, present, 6, "dBm_AntNoise")
            if signal is not None:
                self.summary.signal_samples += 1
                self._signal_sum += signal
            if noise is not None:
                self.summary.noise_samples += 1
                self._noise_sum += noise
            if signal is not None and noise is not None:
                self._snr_samples += 1
                self._snr_sum += signal - noise
            frequency = getattr(radio, "ChannelFrequency", None)
            if present & (1 << 3) and isinstance(frequency, int) and 2000 <= frequency <= 7200:
                self._frequencies.add(frequency)
        if packet.haslayer(Dot11):
            dot11 = packet.getlayer(Dot11)
            if dot11.type in (0, 2) and not bad_fcs:
                self.summary.data_management_frames += 1
                self.summary.retry_frames += int(bool(int(dot11.FCfield) & 8))

    @staticmethod
    def _reading(radio: object, present: int, bit: int, name: str) -> float | None:
        value = getattr(radio, name, None)
        if present & (1 << bit) and isinstance(value, (int, float)) and -127 <= value < 0:
            return float(value)
        return None

    def finish(self, failed: bool = False) -> RadioCapture:
        """Finalize means using only samples where the relevant field was supplied."""
        row = self.summary
        row.completed_at = datetime.now(UTC)
        row.status = "failed" if failed else "complete"
        row.signal_avg_dbm = self._signal_sum / row.signal_samples if row.signal_samples else None
        row.noise_avg_dbm = self._noise_sum / row.noise_samples if row.noise_samples else None
        row.snr_avg_db = self._snr_sum / self._snr_samples if self._snr_samples else None
        row.frequencies_mhz = ", ".join(str(f) for f in sorted(self._frequencies)) or None
        return row


_RADAR_EVENT = re.compile(
    r"\bradar[-_\s]+(?:signal[-_\s]+)?(?:was[-_\s]+)?detected\b|\bdetected\s+(?:a\s+)?radar\b",
    re.IGNORECASE,
)
_NEGATIVE_RADAR = re.compile(
    r"\bno\s+radar\b|\bradar\s+not\s+detected\b|\bgame\s+radar\b|"
    r"radar[-_\s]+detected\s*[:=]\s*(?:0|false|no|off)\b",
    re.IGNORECASE,
)
_REPORTED_TIME = re.compile(
    r"^(?:<\d{1,3}>)?((?:\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)?|"
    r"[A-Za-z]{3}\s+\d{1,2}\s+\d\d:\d\d:\d\d))"
)
_REPORTED_CHANNEL = re.compile(r"\bchannel ?(?:[:=] ?)?(\d{1,3})\b", re.IGNORECASE)


def import_radar_events(session: Session, log_text: str, source: str) -> int:
    """Import explicit detections, never inferring radar from channel changes or retry rates."""
    imported = 0
    known = {row[0] for row in session.query(RadioEvent.event_hash).filter(RadioEvent.source == source).all()}
    for raw in log_text.splitlines():
        line = raw.strip()
        if len(line) > 2000 or not _RADAR_EVENT.search(line) or _NEGATIVE_RADAR.search(line):
            continue
        fingerprint = hashlib.sha256((source + "\n" + line).encode()).hexdigest()
        if fingerprint in known:
            continue
        known.add(fingerprint)
        timestamp = _REPORTED_TIME.match(line)
        channel = _REPORTED_CHANNEL.search(" ".join(line.split()))
        number = int(channel[1]) if channel else None
        try:
            with session.begin_nested():
                session.add(
                    RadioEvent(
                        event_hash=fingerprint,
                        source=source,
                        imported_at=datetime.now(UTC),
                        reported_time=timestamp[1][:80] if timestamp else None,
                        channel=number if number and 1 <= number <= 233 else None,
                        message=line,
                    )
                )
                session.flush()
        except IntegrityError:
            continue
        imported += 1
    return imported
