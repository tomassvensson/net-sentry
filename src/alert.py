"""Alert system for new/unknown device detection.

Logs alerts when new devices are discovered that are not in the
whitelist. Optionally writes alerts to a dedicated log file.

Alert deduplication is controlled by ``AlertConfig.cooldown_seconds`` (default
300 s). The same MAC address will not trigger a second alert within that window,
preventing log spam when a device flaps on/off.
"""

import logging
import threading
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Any

from src.config import AlertConfig, AlertRule
from src.http_json import is_http_url, post_json, url_scheme

if TYPE_CHECKING:
    from collections.abc import Callable

logger = logging.getLogger(__name__)

# Dedicated alert logger
_alert_logger = logging.getLogger("net_sentry.alerts")


class WebhookDispatcher:
    """Send alert notifications to a configured webhook URL.

    Supports Slack-compatible payloads (default) and PagerDuty Events API v2.
    """

    def __init__(self, url: str, payload_format: str = "slack") -> None:
        """Initialize dispatcher.

        Args:
            url: Webhook URL to POST alerts to.
            payload_format: Payload format — "slack" or "pagerduty".
        """
        self._url = url
        self._format = payload_format

    def dispatch(self, message: str, mac_address: str = "", device_type: str = "") -> None:
        """Send an alert payload to the webhook URL.

        Failures are logged as warnings and never re-raised so they cannot
        disrupt the main scan loop.

        Args:
            message: Human-readable alert message.
            mac_address: MAC address of the triggering device (used in PD payload).
            device_type: Device type string (used in PD payload).
        """
        if not self._url:
            return

        # Validate URL scheme to prevent SSRF — only http/https are permitted.
        if not is_http_url(self._url):
            logger.error("Webhook URL has disallowed scheme %r; skipping dispatch", url_scheme(self._url))
            return
        try:
            payload = self._build_payload(message, mac_address, device_type)
            # URL scheme and hostname are validated centrally by validate_config.
            status = post_json(self._url, payload)
            if status not in (200, 201, 202):
                logger.warning("Webhook returned non-success status %d", status)
            else:
                logger.debug("Webhook dispatched successfully (status=%d)", status)
        except Exception:
            logger.warning("Failed to dispatch webhook alert", exc_info=True)

    def build_payload(self, message: str, mac_address: str = "", device_type: str = "") -> dict[str, Any]:
        """Public form of :meth:`_build_payload` for other notification senders."""
        return self._build_payload(message, mac_address, device_type)

    def _build_payload(self, message: str, mac_address: str, device_type: str) -> dict[str, Any]:
        """Build the format-specific payload dict.

        Args:
            message: Alert message text.
            mac_address: MAC address for PagerDuty dedup key.
            device_type: Device type label.

        Returns:
            Dictionary ready for JSON serialisation.
        """
        if self._format == "pagerduty":
            return {
                "routing_key": "",  # must be set by operator at the URL level
                "event_action": "trigger",
                "dedup_key": f"net-sentry:{mac_address}",
                "payload": {
                    "summary": message,
                    "severity": "warning",
                    "source": "net-sentry",
                    "custom_details": {"mac_address": mac_address, "device_type": device_type},
                },
            }
        # Slack-compatible by default
        return {"text": message}


class PendingDiscoveries:
    """One transaction's new devices. Deliver after commit, outside the storage lock."""

    def __init__(self, alerts: "AlertManager") -> None:
        self._alerts = alerts
        self._pending: list[Callable[[], None]] = []

    def on_new_device(
        self,
        mac_address: str,
        device_type: str,
        vendor: str | None = None,
        device_name: str | None = None,
        is_whitelisted: bool = False,
    ) -> None:
        self._pending.append(
            partial(self._alerts.on_new_device, mac_address, device_type, vendor, device_name, is_whitelisted)
        )

    def deliver(self) -> None:
        for notify in self._pending:
            notify()
        self._pending.clear()


class AlertManager:
    """Manages alerts for new device discoveries."""

    def __init__(self, config: AlertConfig) -> None:
        """Initialize alert manager from configuration.

        Args:
            config: Alert configuration settings.
        """
        self._config = config
        self._rules: list[AlertRule] = list(config.rules)
        self._alert_count = 0
        self._cooldown_lock = threading.Lock()
        self._unseen: set[str] = set()
        self._log = _alert_logger
        # MAC address -> timestamp of last alert for deduplication
        self._last_alerted: dict[str, datetime] = {}
        self._webhook = WebhookDispatcher(config.webhook_url, config.webhook_format) if config.webhook_url else None

        if config.log_file:
            self._setup_file_handler(config.log_file)

    def close(self) -> None:
        """Release only this collector's private alert file."""
        if self._log is not _alert_logger:
            for handler in self._log.handlers[:]:
                self._log.removeHandler(handler)
                handler.close()
            self._log = _alert_logger

    def _setup_file_handler(self, log_file: str) -> None:
        """Set up a file handler for alert logging.

        Args:
            log_file: Path to the alert log file.
        """
        try:
            path = Path(log_file)
            path.parent.mkdir(parents=True, exist_ok=True)
            handler = logging.FileHandler(str(path), encoding="utf-8")
            handler.setFormatter(logging.Formatter("%(asctime)s [ALERT] %(message)s", datefmt="%Y-%m-%d %H:%M:%S"))
            # A global handler would duplicate output on restart and write into other collectors' files.
            self._log = logging.Logger(_alert_logger.name, logging.INFO)
            self._log.parent = _alert_logger
            self._log.addHandler(handler)
            logger.info("Alert log file: %s", log_file)
        except OSError:
            logger.exception("Failed to set up alert log file: %s", log_file)

    def on_new_device(
        self,
        mac_address: str,
        device_type: str,
        vendor: str | None = None,
        device_name: str | None = None,
        is_whitelisted: bool = False,
    ) -> None:
        """Handle a new device discovery.

        Alerts are deduplicated: if the same MAC address was already alerted
        within ``cooldown_seconds``, the call is a no-op.

        Args:
            mac_address: MAC address of the new device.
            device_type: Type of device (wifi_ap, bluetooth, network, etc.).
            vendor: Vendor name.
            device_name: Human-readable device name.
            is_whitelisted: Whether the device is in the whitelist.
        """
        if not self._config.enabled:
            return

        now_dt = datetime.now(UTC)

        if not self._claim(mac_address, now_dt):
            return

        now = now_dt.strftime("%Y-%m-%d %H:%M:%S UTC")

        status = "TRUSTED" if is_whitelisted else "UNKNOWN"
        # Include presence-only indicators for device name / vendor so the log
        # entry is more informative without leaking PII values directly.
        extra_parts: list[str] = []
        if device_name is not None:
            extra_parts.append("named device")
        if vendor is not None:
            extra_parts.append("known vendor")
        extra = f" ({', '.join(extra_parts)})" if extra_parts else ""
        message = f"[{status}] New {device_type} device{extra} detected at {now}"

        self._log_new_device(device_type, is_whitelisted, message)
        self._check_time_window_rules(mac_address, device_type, now_dt)

    def on_returning_device(
        self,
        mac_address: str,
        device_type: str,
        days_absent: float,
        is_whitelisted: bool = False,
    ) -> None:
        """Handle a device that reappears after a long absence.

        Fires a console warning when a device that has not been seen for at
        least ``warn_returning_after_days`` days is detected again.
        Alerts are deduplicated using the same cooldown window as new-device
        alerts.

        Args:
            mac_address: MAC address of the returning device.
            device_type: Type of device.
            days_absent: Number of days since the device was last seen.
            is_whitelisted: Whether the device is in the whitelist.
        """
        if not self._config.enabled or self._config.warn_returning_after_days <= 0:
            return

        now_dt = datetime.now(UTC)
        cooldown_key = f"returning:{mac_address}"
        if not self._claim(cooldown_key, now_dt):
            return

        status = "trusted" if is_whitelisted else "unknown"
        logger.warning(
            "Returning %s device (%s) reappeared after %.1f day(s) absent.",
            device_type,
            status,
            days_absent,
        )
        self._log.info(
            "[RETURNING] %s device reappeared after %.1f day(s) absent",
            device_type,
            days_absent,
        )

    def _claim(self, key: str, now_dt: datetime) -> bool:
        """Reserve an alert across collector and radio threads. Never lock during delivery."""
        with self._cooldown_lock:
            if self._is_in_cooldown(key, now_dt):
                return False
            self._last_alerted[key] = now_dt
            self._alert_count += 1
            return True

    def _is_in_cooldown(self, key: str, now_dt: datetime) -> bool:
        """Return True if ``key`` was alerted within the cooldown window."""
        last = self._last_alerted.get(key)
        if last is None:
            return False
        elapsed = (now_dt - last).total_seconds()
        if elapsed < self._config.cooldown_seconds:
            logger.debug(
                "Alert suppressed by cooldown (%.0f / %d s)",
                elapsed,
                self._config.cooldown_seconds,
            )
            return True
        return False

    def _log_new_device(self, device_type: str, is_whitelisted: bool, message: str) -> None:
        """Log a new-device alert to the main logger and alert logger."""
        if self._config.log_new_devices:
            if is_whitelisted:
                logger.info("New trusted %s device detected.", device_type)
            else:
                logger.warning("New unknown %s device detected.", device_type)
        self._log.info(message)
        if self._webhook:
            self._webhook.dispatch(message)

    def _check_time_window_rules(self, mac_address: str, device_type: str, now_dt: datetime) -> None:
        """Evaluate time-window alert rules for a newly detected device."""
        now_hour = now_dt.hour
        for rule in self._rules:
            if rule.rule_type != "time_window":
                continue
            if rule.device_type_filter and device_type != rule.device_type_filter:
                continue
            self._maybe_fire_time_window_rule(mac_address, device_type, now_dt, now_hour, rule)

    def _maybe_fire_time_window_rule(
        self,
        mac_address: str,
        device_type: str,
        now_dt: datetime,
        now_hour: int,
        rule: AlertRule,
    ) -> None:
        """Fire a time-window rule alert if the device is within the time window."""
        s, e = rule.start_hour, rule.end_hour
        in_window = (s <= e and s <= now_hour < e) or (s > e and (now_hour >= s or now_hour < e))
        if not in_window:
            return
        rule_key = f"time_window:{mac_address}:{s}-{e}"
        if not self._claim(rule_key, now_dt):
            return
        rule_number = self._rules.index(rule) + 1
        logger.warning(
            "Rule #%d: new %s device detected at hour %02d:xx",
            rule_number,
            device_type,
            now_hour,
        )
        self._log.info("[RULE #%d] New %s device at %02d:xx", rule_number, device_type, now_hour)

    def check_disappearance(self, last_seen_by_mac: dict[str, datetime]) -> None:
        """Check disappearance rules and fire alerts as needed.

        Args:
            last_seen_by_mac: Mapping of MAC address to the datetime it was last seen.
        """
        if not self._config.enabled:
            return
        now_dt = datetime.now(UTC)
        for rule in self._rules:
            if rule.rule_type != "disappearance" or not rule.mac_address:
                continue
            self._evaluate_disappearance_rule(rule, last_seen_by_mac, now_dt)

    def _evaluate_disappearance_rule(
        self,
        rule: AlertRule,
        last_seen_by_mac: dict[str, datetime],
        now_dt: datetime,
    ) -> None:
        """Evaluate a single disappearance rule and fire alert if threshold exceeded."""
        if rule.mac_address is None:
            return
        last_seen = last_seen_by_mac.get(rule.mac_address)
        elapsed_minutes = self._calc_elapsed_minutes(last_seen, now_dt)
        if elapsed_minutes < rule.threshold_minutes:
            return
        rule_key = f"disappearance:{rule.mac_address}"
        if not self._claim(rule_key, now_dt):
            return
        self._fire_disappearance_alert(rule, elapsed_minutes)

    @staticmethod
    def _calc_elapsed_minutes(last_seen: datetime | None, now_dt: datetime) -> float:
        """Return minutes since last_seen, or inf when last_seen is None."""
        if last_seen is None:
            return float("inf")
        if last_seen.tzinfo is None:
            last_seen = last_seen.replace(tzinfo=UTC)
        return (now_dt - last_seen).total_seconds() / 60.0

    def _fire_disappearance_alert(self, rule: AlertRule, elapsed_minutes: float) -> None:
        """Log disappearance alert messages."""
        rule_number = self._rules.index(rule) + 1
        if elapsed_minutes == float("inf"):
            logger.warning("Rule #%d: configured device has never been seen", rule_number)
            self._log.info("[RULE #%d] Configured device never seen", rule_number)
        else:
            logger.warning(
                "Rule #%d: configured device absent for %.1f min (threshold: %d min)",
                rule_number,
                elapsed_minutes,
                rule.threshold_minutes,
            )
            self._log.info(
                "[RULE #%d] Configured device absent %.1f min",
                rule_number,
                elapsed_minutes,
            )

    def check_unseen_devices(self, all_devices: list[tuple[str, datetime | None, str, str | None]]) -> None:
        """Check for devices that have not been seen in 2 weeks or never.

        Args:
            all_devices: List of tuples (mac_address, last_seen, device_type, device_name).
        """
        if not self._config.enabled:
            return

        now_dt = datetime.now(UTC)
        # The input is a complete snapshot. Forget recovered, merged and removed devices.
        absent: set[str] = set()
        for mac_address, last_seen, device_type, device_name in all_devices:
            if last_seen is not None:
                if last_seen.tzinfo is None:
                    last_seen = last_seen.replace(tzinfo=UTC)
                seconds = int((now_dt - last_seen).total_seconds())
                if seconds <= 14 * 86400:
                    continue
                reason = f"has not been seen for {seconds / 86400:.1f} days"
            else:
                reason = "has never been seen in the network"
            if mac_address in absent:
                continue
            absent.add(mac_address)
            if mac_address in self._unseen and not self._config.repeat_unseen:
                continue
            key = f"unseen:{mac_address}"
            if not self._claim(key, now_dt):
                absent.discard(mac_address)
                continue
            # As for new devices, keep names and addresses out of both local logs.
            self._log.warning("[UNSEEN] Device (%s) %s", device_type, reason)
            if self._webhook:
                message = f"Device {device_name or mac_address} ({device_type}) {reason}"
                self._webhook.dispatch(message, mac_address=mac_address, device_type=device_type)

        self._unseen = absent
        # Randomized addresses would otherwise accumulate for the lifetime of the service.
        with self._cooldown_lock:
            self._last_alerted = {
                key: at
                for key, at in self._last_alerted.items()
                if (now_dt - at).total_seconds() < self._config.cooldown_seconds
            }

    @property
    def alert_count(self) -> int:
        """Get the total number of alerts raised."""
        return self._alert_count
