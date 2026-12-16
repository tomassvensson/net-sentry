"""Run the enabled alerts."""

import logging
from collections.abc import Callable
from datetime import datetime

from sqlalchemy import Engine

from src.database import get_session
from src.events import catalogue, health, lan, nearby, ports, wifi
from src.events.facts import CycleFacts, PortScanObservation
from src.events.store import Alerting, general_setting, resolve
from src.models import EventSetting

logger = logging.getLogger(__name__)

DETECTORS: dict[str, Callable[[Alerting, CycleFacts], None]] = {
    catalogue.NEW_PORT: ports.check_new_ports,
    catalogue.UNKNOWN_JOINS: lan.check_unknown_joins,
    catalogue.ARP_SPOOFING: lan.check_arp_spoofing,
    catalogue.EVIL_TWIN: wifi.check_evil_twin,
    catalogue.SUSPICIOUS_VISIBLE: lan.check_suspicious_visible,
    catalogue.NEARBY_LINGERS: nearby.check_nearby_lingers,
    catalogue.NEARBY_LEAVES: nearby.check_nearby_leaves,
    catalogue.SCANNER_FAILING: health.check_scanners,
    catalogue.PING_DEGRADED: health.check_ping,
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
    for key in keys:
        try:
            with get_session(engine) as session:
                alerting = Alerting(session, resolve(session, key), facts.finished)
                DETECTORS[key](alerting, facts)
                session.flush()
                created = len(alerting.created)
            count += created
        except Exception:
            logger.exception("The %s alert could not be evaluated.", key)
    return count


def evaluate_port_scan(engine: Engine, observation: PortScanObservation, finished: datetime) -> int:
    """For port scans started from the web UI, which happen outside scan cycles."""
    from src.config import AppConfig

    facts = CycleFacts(started=finished, finished=finished, config=AppConfig(), port_scans=[observation])
    return evaluate_events(engine, facts, only=catalogue.NEW_PORT)
