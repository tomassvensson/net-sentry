"""Single receiver's durable history. Never replay stored entries into alert detectors."""

import asyncio
import logging
import threading
from datetime import datetime

from sqlalchemy import Engine, delete, insert, select
from sqlalchemy.orm import Session

from src import security_feed
from src.database import get_session
from src.events.catalogue import SECURITY
from src.events.store import resolve
from src.models import SyslogEntry
from src.operations import monitor

logger = logging.getLogger(__name__)


class History:
    def __init__(self, engine: Engine):
        self.engine = engine
        self.lock = threading.Lock()
        self.cursor = ""
        self.limit = 0

    def restore(self) -> None:
        with get_session(self.engine) as session:
            limit = resolve(session, SECURITY).options["syslog_rows"]
            self._trim(session, limit)
            rows = list(session.scalars(select(SyslogEntry.data).order_by(SyslogEntry.id.desc()).limit(limit)))
        security_feed.restore(rows, limit)
        self.cursor = rows[0]["id"] if rows else ""
        self.limit = limit

    @staticmethod
    def _trim(session: Session, limit: int) -> None:
        cutoff = session.scalar(select(SyslogEntry.id).order_by(SyslogEntry.id.desc()).offset(limit).limit(1))
        if cutoff is not None:
            session.execute(delete(SyslogEntry).where(SyslogEntry.id <= cutoff))

    def flush(self) -> None:
        with self.lock:
            rows, limit, _ = security_feed.updates(self.cursor)
            if not rows and limit == self.limit:
                return
            if rows:
                try:
                    oldest = datetime.fromisoformat(rows[-1]["at"])
                except (ValueError, KeyError, TypeError):
                    oldest = None
                monitor.queue("syslog", len(rows), oldest)
            with monitor.track("syslog"), get_session(self.engine) as session:
                if rows:
                    session.execute(insert(SyslogEntry), [{"data": row} for row in reversed(rows)])
                self._trim(session, limit)
            if rows:
                self.cursor = rows[0]["id"]
                monitor.queue("syslog", 0)
                monitor.add("syslog_rows", len(rows))
            self.limit = limit

    async def run(self) -> None:
        while True:
            await asyncio.sleep(1)
            try:
                await asyncio.to_thread(self.flush)
            except Exception:
                logger.exception("Could not save syslog history. Retrying.")
                await asyncio.sleep(5)
