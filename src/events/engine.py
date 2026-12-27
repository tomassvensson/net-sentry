"""Run the enabled alerts."""

import logging
from collections.abc import Callable
from datetime import datetime

from sqlalchemy import Engine

from src.database import get_session
from src.events import arp, catalogue, digest, health, internet, lan, nearby, ports, returns, router, security, wifi
from src.events.facts import CycleFacts, PortScanObservation
from src.events.store import Alerting, general_setting, resolve
from src.models import EventSetting
from src.routers import status

logger = logging.getLogger(__name__)


def check_inbound(alerting: Alerting, facts: CycleFacts) -> None:
    if not facts.inbound:
        return
    alerting.prune(8)
    sent = 0
    for subject, title, detail in facts.inbound:
        if alerting.alert(subject, title, detail):
            sent += 1
            if sent >= 5:
                break


DETECTORS: dict[str, Callable[[Alerting, CycleFacts], None]] = {
    catalogue.SECURITY: security.check_security,
    catalogue.INBOUND: check_inbound,
    catalogue.NEW_PORT: ports.check_new_ports,
    catalogue.UNKNOWN_JOINS: lan.check_unknown_joins,
    catalogue.ARP_SPOOFING: arp.check_arp_spoofing,
    catalogue.EVIL_TWIN: wifi.check_evil_twin,
    catalogue.SUSPICIOUS_VISIBLE: lan.check_suspicious_visible,
    catalogue.NEARBY_LINGERS: nearby.check_nearby_lingers,
    catalogue.NEARBY_LEAVES: nearby.check_nearby_leaves,
    catalogue.SCANNER_FAILING: health.check_scanners,
    catalogue.PING_DEGRADED: health.check_ping,
    catalogue.LINK_QUALITY: internet.check_quality,
    catalogue.INTERNET_DOWN: internet.check_internet,
    catalogue.DSL_SYNC: internet.check_dsl_sync,
    catalogue.DSL_QUALITY: internet.check_dsl_quality,
    catalogue.PUBLIC_IP: internet.check_public_ip,
    catalogue.PORT_OPENING: router.check_exposure,
    catalogue.DNS_CHANGED: router.check_dns,
    catalogue.SECOND_DHCP: router.check_dhcp_servers,
    catalogue.ROUTER_CHANGED: router.check_router_changes,
    catalogue.ROUTER_RESOURCES: router.check_router_resources,
    catalogue.MESH_OFFLINE: router.check_mesh,
    catalogue.GUEST_JOINS: router.check_guests,
    catalogue.LONG_RETURN: returns.check_returns,
    catalogue.IMPORTANT_OFFLINE: health.check_important_offline,
    catalogue.DAILY_DIGEST: digest.check_digest,
}
# The part of the router's state that each alert needs.
ROUTER_PARTS = {
    catalogue.INTERNET_DOWN: status.INTERNET,
    catalogue.PUBLIC_IP: status.INTERNET,
    catalogue.DSL_SYNC: status.DSL,
    catalogue.DSL_QUALITY: status.DSL,
    catalogue.SECURITY: status.AUDIT,
    catalogue.PORT_OPENING: status.EXPOSURE,
    catalogue.DNS_CHANGED: status.DNS,
    catalogue.ROUTER_CHANGED: status.DEVICE,
    catalogue.ROUTER_RESOURCES: status.RESOURCES,
    catalogue.MESH_OFFLINE: status.MESH,
    catalogue.GUEST_JOINS: status.GUESTS,
}


def evaluate_events(engine: Engine, facts: CycleFacts, only: str | None = None) -> int:
    """Evaluate in a transaction per alert: one failing can stop neither scanning nor the others."""
    try:
        with get_session(engine) as session:
            if not general_setting(session)[0]:
                return 0
            rows = session.query(EventSetting).filter(EventSetting.enabled, EventSetting.key.in_(list(DETECTORS)))
            keys = [row.key for row in rows if only in (None, row.key)]
    except Exception:
        logger.exception("Could not read the alert settings.")
        return 0
    count = 0
    keys.sort(key=lambda key: key == catalogue.DAILY_DIGEST)  # last, to include what this cycle held back
    for key in keys:
        try:
            with get_session(engine) as session:
                alerting = Alerting(session, resolve(session, key), facts.finished)
                DETECTORS[key](alerting, facts)
                session.flush()
                created = len(alerting.created)
            count += created
            if facts.config.metrics.enabled and created:
                from src.metrics import ALERTS_TOTAL

                for notification in alerting.created:
                    priority = notification.priority or 3
                    severity = "high" if priority >= 4 else "low" if priority <= 2 else "normal"
                    ALERTS_TOTAL.labels(severity=severity).inc()
        except Exception:
            logger.exception("The %s alert could not be evaluated.", key)
    return count


def wanted_router_parts(engine: Engine) -> set[str]:
    """What to ask the routers this cycle; nothing while no router alert is on."""
    try:
        with get_session(engine) as session:
            if not general_setting(session)[0]:
                return set()
            rows = session.query(EventSetting).filter(EventSetting.enabled, EventSetting.key.in_(list(ROUTER_PARTS)))
            return {ROUTER_PARTS[row.key] for row in rows}
    except Exception:
        logger.exception("Could not read which router alerts are on.")
        return set()


def evaluate_port_scan(engine: Engine, observation: PortScanObservation, finished: datetime) -> int:
    """For port scans started from the web UI, which happen outside scan cycles."""
    from src.config import AppConfig

    facts = CycleFacts(started=finished, finished=finished, config=AppConfig(), port_scans=[observation])
    return evaluate_events(engine, facts, only=catalogue.NEW_PORT)
