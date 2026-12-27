"""Regression coverage for collector diagnostics and the Windows log writer."""

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from src import api, database, operations_routes, service_log
from src.config import AppConfig
from src.connectivity import record
from src.database import get_session
from src.history.pings import record_scan
from src.models import ScanSample
from src.operations import Monitor
from src.operations_report import rollup
from src.operations_routes import _streams
from src.service_log import ServiceLog


def test_phase_failure_is_recorded_and_live_snapshot_is_independent():
    metrics = Monitor()
    times = {}

    def failing_commit():
        with metrics.phase(times, "storage"), metrics.track("observations"):
            assert metrics.live()["active"] == "Save sightings"
            raise RuntimeError("failed commit")

    with pytest.raises(RuntimeError, match="failed commit"):
        failing_commit()
    old = metrics.live()
    assert old["active"] is None
    assert times["storage"] >= 0
    assert old["counts"] == {"observations_failed": 1}
    with metrics.track("observations"):
        pass
    assert "ok" not in old["streams"]["observations"]
    assert metrics.live()["counts"]["observations_ok"] == 1


def test_ages_retries_disabled_and_stalled_streams():
    metrics = Monitor()
    now = datetime.now(UTC)
    metrics.queue("connectivity", 2, now - timedelta(seconds=50))
    metrics.mark("connectivity", False)
    metrics.mark("delivery")
    metrics.mark("observations")
    rows = {r["key"]: r for r in _streams(metrics.live(), now.timestamp() + 200, AppConfig(), "Cannot bind test")}
    assert rows["connectivity"]["status"] == "Retrying"
    assert rows["connectivity"]["waiting"] == "4m 10s"
    assert rows["delivery"]["status"] == "Sent"
    assert rows["radio"]["status"] == "Off"
    assert rows["observations"]["status"] == "Overdue"
    assert rows["syslog"]["status"] == "Bind failed"


def test_history_rolls_over_restarts_and_does_not_count_old_baseline(db_session):
    now = datetime(2026, 12, 22)
    old = Monitor()
    old.started = (now - timedelta(days=3)).replace(tzinfo=UTC).timestamp()
    old.add("locks", 500)

    def cycle(hours, duration, metrics):
        before = metrics.worker_totals() if metrics else None
        if metrics:
            metrics.mark("connectivity", amount=duration // 10)
        sample = metrics.sample({"scanners": duration - 1, "storage": 1}, before) if metrics else None
        record_scan(db_session, now - timedelta(hours=hours), duration, {}, {}, sample)

    cycle(47, 2, old)
    old.add("locks", 1)
    cycle(40, 4, old)
    cycle(36, 10, None)
    old.add("locks", 1)
    cycle(10, 50, old)
    new = Monitor()
    new.started = (now - timedelta(hours=3)).replace(tzinfo=UTC).timestamp()
    new.add("syslog_rows", 32)
    new.mark("syslog")
    new.add("log_bytes", 128)
    cycle(2, 8, new)
    new.add("syslog_rows", 9)
    new.mark("syslog")
    cycle(1, 4, new)
    for seconds in (70, 60, 25, 15):
        record(db_session, now - timedelta(seconds=seconds), {"Router": None})
    db_session.flush()
    summary = rollup(db_session, now)
    assert summary["day_recorded"]
    assert summary["workers"]["Internet checks"] == 5
    assert summary["previous"]["cycles"] == 3
    assert summary["previous"]["measured"] == 1
    assert summary["previous"]["locks_per_100"] == 100
    assert summary["previous"]["gaps"] is None
    today = summary["today"]
    assert today["locks_per_100"] == 33.33
    assert today["syslog_rows"] == 41 and today["syslog_flushes"] == 2
    assert today["log_bytes"] == 128
    assert today["gaps"] == 1
    assert today["median"] == 8 and today["p95"] == 50
    assert summary["phases"][0]["latest"] == 3
    assert summary["phases"][0]["slowest"] == 49


def test_real_sqlite_lock_is_counted_once(monkeypatch, tmp_path):
    metrics = Monitor()
    monkeypatch.setattr(database, "monitor", metrics)
    engine = database.create_db_engine("sqlite:///" + (tmp_path / "lock.db").as_posix())
    with engine.connect() as first, engine.connect() as second:
        first.exec_driver_sql("BEGIN IMMEDIATE")
        second.exec_driver_sql("PRAGMA busy_timeout=1")
        with pytest.raises(OperationalError):
            second.exec_driver_sql("BEGIN IMMEDIATE")
    assert metrics.live()["counts"] == {"locks": 1}


def test_collector_writes_timings_without_recording_identifiers(in_memory_engine):
    from src.main import _record_scan, _ScanData

    data = _ScanData()
    data.scanner_failures["Private router"] = "Private error"
    _record_scan(in_memory_engine, datetime.now(UTC).timestamp(), 3, data, {"storage": 0.125})
    with get_session(in_memory_engine) as session:
        sample = session.query(ScanSample).one()
        assert sample.operations["seconds"] == {"storage": 0.125}
        assert "Private" not in str(sample.operations)


def test_page_json_and_degraded_mode(in_memory_engine, monkeypatch):
    monkeypatch.setattr(api.app.state, "engine", in_memory_engine, raising=False)
    monkeypatch.setattr(operations_routes, "monitor", Monitor())
    client = TestClient(api.app, base_url="http://localhost")
    url = "/api/v1/operations"
    response = client.get(url)
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    assert response.json()["history"]["today"]["locks_per_100"] is None
    assert "Phase times appear" in client.get("/operations").text
    with get_session(in_memory_engine) as session:
        record_scan(
            session,
            datetime.now(UTC) - timedelta(seconds=30),
            4,
            {},
            {"Private": "Private error"},
            Monitor().sample({"scanners": 2}),
        )
    for route in [url, "/operations?partial=1"]:
        output = client.get(route).text
        assert "Parallel discovery" in output and "Private" not in output

    def unavailable(*_):
        raise OperationalError("private query", None, ValueError("private detail"))

    monkeypatch.setattr(operations_routes, "rollup", unavailable)
    assert client.get(url).json()["history"] is None
    html = client.get("/operations").text
    assert "Database history is unavailable" in html and "private detail" not in html


def test_service_log_rotation_and_encoding(tmp_path, monkeypatch):
    metrics = Monitor()
    monkeypatch.setattr(service_log, "monitor", metrics)
    path = tmp_path / "service.log"
    log = ServiceLog(path, 64, 2)
    try:
        for i in range(10):
            log.write(f"{i} • " + "x" * 36 + "\n")
    finally:
        log.close()
    assert len(list(tmp_path.iterdir())) == 3
    assert path.read_text(encoding="utf-8").startswith("9 •")
    assert (tmp_path / "service.log.2").read_text(encoding="utf-8").startswith("7 •")
    assert metrics.live()["counts"]["log_bytes"] > 400


def test_service_launcher_captures_output_and_traceback(tmp_path, monkeypatch):
    import sys

    from src import main

    def crash():
        print("starting")
        print("warning", file=sys.stderr)
        raise ValueError("simulated failure")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(main, "main", crash)
    with pytest.raises(SystemExit) as exc:
        service_log.main()
    assert exc.value.code == 1
    content = (tmp_path / "service.log").read_text(encoding="utf-8")
    assert "starting" in content and "warning" in content and "ValueError: simulated failure" in content


def test_locked_service_log_continues_writing_and_limits_retries(tmp_path, monkeypatch):
    metrics = Monitor()
    monkeypatch.setattr(service_log, "monitor", metrics)
    path = tmp_path / "service.log"
    log = ServiceLog(path, 64, 2)

    def blocked():
        raise PermissionError("open log viewer")

    monkeypatch.setattr(log, "doRollover", blocked)
    try:
        log.write("x" * 80)
        log.write("still writing")
        log.write("!")
    finally:
        log.close()
    assert path.read_text(encoding="utf-8").endswith("still writing!")
    assert metrics.live()["counts"]["log_errors"] == 1
