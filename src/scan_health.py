"""Let a scanner say that it failed while it still returns an empty result.

Scanners swallow their errors so that one cannot stop a cycle, which makes failure look like a quiet
network. ``report_failure`` records the reason for whoever is collecting; without a collector it does nothing.
"""

from collections.abc import Generator
from contextlib import contextmanager
from contextvars import ContextVar

_reasons: ContextVar[list[str] | None] = ContextVar("scanner_failures", default=None)


def report_failure(reason: str) -> None:
    """Call from the scanner's own thread where it gives up."""
    if (reasons := _reasons.get()) is not None:
        reasons.append(" ".join(str(reason).split())[:200] or "unknown error")


@contextmanager
def collect_failures() -> Generator[list[str]]:
    """The failures reported inside the block."""
    reasons: list[str] = []
    token = _reasons.set(reasons)
    try:
        yield reasons
    finally:
        _reasons.reset(token)
