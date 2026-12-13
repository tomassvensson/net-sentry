"""Collect JavaScript line coverage from the browser tests (for SonarCloud).

Set ``NET_SENTRY_JS_COVERAGE=<path/lcov.info>`` to enable. Chromium's built-in precise
coverage is recorded for every test that uses the Playwright ``page`` fixture, mapped to
the files in ``src/static/js`` (also scripts that pages inline, matched by their source),
summed over all tests and written as lcov at the end of the session.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

_STATIC_JS = Path(__file__).resolve().parents[2] / "src" / "static" / "js"
_SKIP = {"htmx.min.js"}  # vendored third-party code
_hits: dict[str, dict[int, int]] = {}


def _sources() -> dict[str, tuple[str, str]]:
    """Map file content -> (repo-relative path, content) for our own scripts."""
    result = {}
    for path in sorted(_STATIC_JS.glob("*.js")):
        if path.name not in _SKIP:
            text = path.read_text(encoding="utf-8")
            result[text] = (f"src/static/js/{path.name}", text)
    return result


def _is_code(line: str) -> bool:
    stripped = line.strip()
    return bool(stripped) and not stripped.startswith(("//", "/*", "*")) and stripped.strip("{}()[];,") != ""


def _line_hits(source: str, functions: list[dict[str, Any]]) -> dict[int, int]:
    """Per-line execution counts from V8 block coverage (innermost range wins)."""
    counts = [0] * len(source)
    ranges = [r for function in functions for r in function["ranges"]]
    for r in sorted(ranges, key=lambda r: r["endOffset"] - r["startOffset"], reverse=True):
        start, end = r["startOffset"], min(r["endOffset"], len(source))
        counts[start:end] = [r["count"]] * max(0, end - start)
    hits: dict[int, int] = {}
    offset = 0
    for number, line in enumerate(source.split("\n"), start=1):
        if _is_code(line):
            first = offset + (len(line) - len(line.lstrip()))
            hits[number] = counts[first] if first < len(counts) else 0
        offset += len(line) + 1
    return hits


@pytest.fixture(autouse=True)
def _js_coverage(request: pytest.FixtureRequest):
    if not os.environ.get("NET_SENTRY_JS_COVERAGE") or "page" not in request.fixturenames:
        yield
        return
    page = request.getfixturevalue("page")
    cdp = page.context.new_cdp_session(page)
    scripts: dict[str, str] = {}
    cdp.on("Debugger.scriptParsed", lambda event: scripts.__setitem__(event["scriptId"], event.get("url", "")))
    cdp.send("Debugger.enable")
    cdp.send("Profiler.enable")
    cdp.send("Profiler.startPreciseCoverage", {"callCount": True, "detailed": True})
    yield
    try:
        result = cdp.send("Profiler.takePreciseCoverage")["result"]
    except Exception:  # page already closed
        return
    known = _sources()
    for script in result:
        name = script["url"].rsplit("/", 1)[-1].split("?")[0]
        if name in _SKIP or not script["url"].startswith("http"):
            continue
        try:
            source = cdp.send("Debugger.getScriptSource", {"scriptId": script["scriptId"]})["scriptSource"]
        except Exception:
            continue
        match = known.get(source)
        if match is None:
            continue
        path, text = match
        merged = _hits.setdefault(path, {})
        for line, count in _line_hits(text, script["functions"]).items():
            merged[line] = merged.get(line, 0) + count


def pytest_sessionfinish(session: pytest.Session) -> None:
    target = os.environ.get("NET_SENTRY_JS_COVERAGE")
    if not target or not _hits:
        return
    lines = []
    for path in sorted(_hits):
        hits = _hits[path]
        lines += ["TN:", f"SF:{path}"]
        lines += [f"DA:{line},{count}" for line, count in sorted(hits.items())]
        lines += [f"LF:{len(hits)}", f"LH:{sum(1 for count in hits.values() if count)}", "end_of_record"]
    Path(target).parent.mkdir(parents=True, exist_ok=True)
    Path(target).write_text("\n".join(lines) + "\n", encoding="utf-8")
