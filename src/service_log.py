"""Windows service entry point. Own the log handle so Windows lets us rotate it."""

import logging
import os
import sys
import time
import traceback
from contextlib import redirect_stderr, redirect_stdout, suppress
from logging.handlers import RotatingFileHandler
from pathlib import Path

from src.operations import monitor


class ServiceLog(RotatingFileHandler):
    """Serialize stdout and stderr including messages from third-party libraries."""

    def __init__(self, path: Path, size: int, backups: int) -> None:
        super().__init__(path, maxBytes=size, backupCount=backups, encoding="utf-8", errors="backslashreplace")
        self.terminator = ""
        self._retry_after = 0.0
        self._report_after = 0.0

    def isatty(self) -> bool:
        return False

    def write(self, text: str) -> int:
        if text:
            self.handle(logging.LogRecord("service", logging.INFO, "", 0, text, (), None))
        return len(text)

    def emit(self, record: logging.LogRecord) -> None:
        # A failed rename (for instance an open log viewer) must not silence the collector.
        try:
            if time.monotonic() >= self._retry_after and self.shouldRollover(record):
                self.doRollover()
        except OSError:
            # Repeated rotation attempts can evict older backups when a viewer holds the active file.
            self._retry_after = time.monotonic() + 60
            self.handleError(record)
        try:
            if self.stream is None:
                self.stream = self._open()
            self.stream.write(record.msg)
            self.stream.flush()
        except OSError:
            self.handleError(record)
        else:
            written = record.msg.replace("\n", os.linesep)
            monitor.add("log_bytes", len(written.encode("utf-8", "backslashreplace")))

    def handleError(self, record: logging.LogRecord) -> None:  # noqa: N802
        # The default error reporter writes to sys.stderr, which is this same handler.
        monitor.add("log_errors")
        if sys.__stderr__ and time.monotonic() >= self._report_after:
            self._report_after = time.monotonic() + 60
            with suppress(OSError):
                sys.__stderr__.write("Net Sentry could not write or rotate the service log.\n")


def main() -> None:
    size = int(os.environ.get("NET_SENTRY_LOG_MIB", "10"))
    backups = int(os.environ.get("NET_SENTRY_LOG_BACKUPS", "5"))
    if not (1 <= size <= 1024 and 1 <= backups <= 100):
        raise SystemExit("Set NET_SENTRY_LOG_MIB to 1–1024 and NET_SENTRY_LOG_BACKUPS to 1–100.")
    stream = ServiceLog(Path("service.log"), size * 1024 * 1024, backups)
    try:
        with redirect_stdout(stream), redirect_stderr(stream):
            try:
                from src.main import main as run

                run()
            except Exception:
                traceback.print_exc()
                raise SystemExit(1) from None
    finally:
        stream.close()


if __name__ == "__main__":
    main()
