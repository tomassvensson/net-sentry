"""Regression coverage for collector writes, alert delivery and log volume."""

import inspect
import json
import logging
import sqlite3
from datetime import UTC, datetime, timedelta
from io import BytesIO
from unittest.mock import Mock, patch

import pytest
from fastapi import HTTPException, UploadFile
from sqlalchemy import create_engine
from sqlalchemy.exc import IntegrityError

from src import api, connectivity, main
from src.alert import AlertManager
from src.bluetooth_scanner import BluetoothDevice
from src.config import AlertConfig, AlertRule, AppConfig, _parse_raw_config
from src.database import create_db_engine, get_session
from src.logging_setup import _build_json_formatter
from src.models import Base, ConnectivityPeriod, Device
from src.network_discovery import NetworkDevice
from src.port_scanner import OpenPort
from src.whitelist import WhitelistManager

MAC = "00:11:22:33:44:55"
IP = "192.0.2.1"


@pytest.fixture
def disk_db(tmp_path):
    path = tmp_path / "test.db"
    engine = create_engine(f"sqlite:///{path.as_posix()}", connect_args={"timeout": 0.05})
    Base.metadata.create_all(engine)
    try:
        yield engine, path
    finally:
        engine.dispose()


@pytest.mark.parametrize("concurrent", ["address", "newer", "unchanged"])
def test_writers_progress_during_remote_work(disk_db, concurrent):
    engine, path = disk_db
    config = AppConfig()
    config.metrics.enabled = False
    config.scan.continuous = True
    config.port_scan.enabled = True
    config.port_scan.ports = [443]
    data = main._ScanData()
    data.arp_devices = [NetworkDevice(IP, MAC)]
    completed = []

    def other_writer(stage):
        assert not main.continuous_radio.storage_lock.locked()
        with sqlite3.connect(path, timeout=0) as writer:
            writer.execute("BEGIN IMMEDIATE")
            assert writer.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 1
            if stage == "ports":
                if concurrent == "address":
                    writer.execute("UPDATE devices SET ip_address = '192.0.2.2'")
                elif concurrent == "newer":
                    writer.execute(
                        "UPDATE devices SET open_ports = '22/ssh', quick_port_scan_at = ?",
                        (datetime.now(UTC).replace(tzinfo=None),),
                    )
        writer.close()
        completed.append(stage)

    def ports(*args, **kwargs):
        other_writer("ports")
        return [OpenPort(443, "https")]

    alerts = AlertManager(config.alert)
    alerts._webhook = Mock()
    alerts._webhook.dispatch.side_effect = lambda *a, **kw: other_writer("webhook")
    with (
        patch("src.main._execute_all_scanners", return_value=data),
        patch("src.main.scan_host_ports", side_effect=ports),
        patch("src.identification.get_identifier") as identifier,
        patch("src.main.sys.stdout.isatty", return_value=False),
        patch("src.main._display_results") as display,
    ):
        identifier.return_value.collect.side_effect = lambda targets: other_writer("identify") or {}
        main._run_single_scan(engine, config, WhitelistManager(config), alerts, Mock())
        display.assert_not_called()
    assert completed == ["webhook", "ports", "identify"]
    with get_session(engine) as session:
        expected = {"unchanged": "443/https", "newer": "22/ssh", "address": None}
        assert session.query(Device).one().open_ports == expected[concurrent]
    assert len(data.port_scans) == int(concurrent == "unchanged")


def test_failed_storage_never_dispatches_discoveries(in_memory_engine):
    data = main._ScanData()
    data.arp_devices = [NetworkDevice(IP, MAC)]
    config = AppConfig()
    alerts = Mock()
    with (
        patch("src.main._execute_all_scanners", return_value=data),
        patch("src.main.record_addresses", side_effect=RuntimeError("rollback")),
        pytest.raises(RuntimeError, match="rollback"),
    ):
        main._run_single_scan(in_memory_engine, config, WhitelistManager(config), alerts, Mock())
    alerts.on_new_device.assert_not_called()
    with get_session(in_memory_engine) as session:
        assert session.query(Device).count() == 0


def test_new_device_uses_insert_not_equal_timestamps(in_memory_engine):
    config = AppConfig()
    config.alert.cooldown_seconds = 0
    alerts = AlertManager(config.alert)
    whitelist = WhitelistManager(config)
    data = main._ScanData()
    data.bt_devices = [BluetoothDevice(mac_address=MAC)]
    for _ in range(2):
        with get_session(in_memory_engine) as session:
            inserted = main.observe_inserts(session)
            plan = main._store_scan_results(session, data, whitelist, alerts, 300, config)
        main._alert_new_tracked_devices(plan, set(inserted), whitelist, alerts)
    assert alerts.alert_count == 1


def test_connectivity_replays_outage_once_after_lock(disk_db):
    engine, path = disk_db
    pending = connectivity._PendingChecks()
    start = datetime(2026, 1, 1)
    up = {"Google": 3.0}
    down = {"Google": None}
    with sqlite3.connect(path) as writer:
        writer.execute("BEGIN IMMEDIATE")
        pending.save(engine, start, down)
        pending.save(engine, start + timedelta(seconds=10), down)
    writer.close()
    assert len(pending.rows) == 2
    pending.save(engine, start + timedelta(seconds=20), up)
    pending.save(engine, start + timedelta(seconds=30), up)
    assert not pending.rows
    with get_session(engine) as session:
        rows = session.query(ConnectivityPeriod).order_by(ConnectivityPeriod.id).all()
        assert [(r.readings, r.checks) for r in rows] == [(down, 2), (up, 2)]
        assert rows[0].started_at == start
        assert rows[0].checked_at == start + timedelta(seconds=10)


def test_absences_rearm_on_recovery_and_redact_logs(tmp_path, caplog):
    path = tmp_path / "alerts.log"
    manager = AlertManager(AlertConfig(log_file=str(path), cooldown_seconds=0))
    now = datetime.now(UTC)
    absent = [(MAC, now - timedelta(days=15), "network", "Private name")]
    manager.check_unseen_devices(absent)
    manager.check_unseen_devices(absent)
    assert manager.alert_count == 1
    manager.check_unseen_devices([(MAC, now, "network", None)])
    manager.check_unseen_devices(absent)
    assert manager.alert_count == 2
    manager.close()
    for output in (caplog.text, path.read_text(encoding="utf-8")):
        assert MAC not in output and "Private name" not in output
        assert output.count("has not been seen") == 2


def test_repeat_opt_in_and_disabled_rules():
    config = _parse_raw_config({"alert": {"repeat_unseen": True, "cooldown_seconds": 0}})
    manager = AlertManager(config.alert)
    manager.check_unseen_devices([(MAC, None, "network", None)])
    manager.check_unseen_devices([(MAC, None, "network", None)])
    assert manager.alert_count == 2
    disabled = AlertManager(AlertConfig(enabled=False, rules=[AlertRule("disappearance", mac_address=MAC)]))
    disabled.check_disappearance({})
    assert disabled.alert_count == 0


def test_private_alert_files_are_isolated(tmp_path):
    path = tmp_path / "one.log"
    one = AlertManager(AlertConfig(log_file=str(path)))
    two = AlertManager(AlertConfig(log_file=str(tmp_path / "two.log")))
    two.on_new_device(MAC, "network")
    one.close()
    two.close()
    assert not path.read_text(encoding="utf-8")


def test_json_timestamp_is_utc():
    record = logging.LogRecord("test", logging.INFO, "", 1, "sample", (), None)
    record.created = 0
    assert json.loads(_build_json_formatter().format(record))["timestamp"] == "1970-01-01T00:00:00+00:00"


def test_database_errors_do_not_render_parameter_values():
    engine = create_db_engine("sqlite://")
    Base.metadata.create_all(engine)
    with pytest.raises(IntegrityError) as error, get_session(engine) as session:
        session.add_all([Device(mac_address=MAC, device_type="network") for _ in range(2)])
    assert MAC not in str(error.value)
    engine.dispose()


@pytest.mark.parametrize("outcome", ["success", "commit_error", "too_large"])
def test_photo_replacement_is_rollback_safe(outcome, tmp_path, monkeypatch, db_session):
    monkeypatch.setattr(api, "_PHOTOS_DIR", tmp_path)
    monkeypatch.setattr(api, "_MAX_PHOTO_BYTES", 65536)
    old = tmp_path / "00000000-0000-0000-0000-000000000001.png"
    old.write_bytes(b"previous")
    device = Device(mac_address=MAC, device_type="network", photo_path="/media/photos/" + old.name)
    db_session.add(device)
    db_session.commit()
    data = b"\x89PNG\r\n\x1a\n" + (bytes(65536) if outcome == "too_large" else b"new")
    photo = UploadFile(BytesIO(data), filename="sample.png")

    def upload():
        return inspect.unwrap(api.upload_device_photo)(Mock(), MAC, photo, db_session)

    if outcome == "success":
        result = upload()
        assert not old.exists()
        assert (tmp_path / result["photo_url"].split("/")[-1]).read_bytes() == data
        return
    if outcome == "commit_error":
        with (
            patch.object(db_session, "commit", side_effect=RuntimeError("failed")),
            pytest.raises(RuntimeError, match="failed"),
        ):
            upload()
        db_session.rollback()
    else:
        with pytest.raises(HTTPException) as exc:
            upload()
        assert exc.value.status_code == 413
    assert list(tmp_path.iterdir()) == [old]
    assert old.read_bytes() == b"previous"


def test_late_radio_data_preserves_bounds_and_latest_signal(db_session):
    from src.device_tracker import update_visibility
    from src.presence_calendar import as_utc

    now = datetime.now(UTC)
    window, _, _ = update_visibility(db_session, MAC, now, -41)
    db_session.commit()
    db_session.expire_all()
    late, created, _ = update_visibility(db_session, MAC, now - timedelta(seconds=10), -78)
    assert late is window and not created
    assert as_utc(window.first_seen) == now - timedelta(seconds=10)
    assert as_utc(window.last_seen) == now
    assert (window.scan_count, window.signal_strength_dbm, window.min_signal_dbm) == (2, -41, -78)
    old, created, previous = update_visibility(db_session, MAC, now - timedelta(minutes=10), -90)
    assert old is not window and created and previous is None
    joined, created, _ = update_visibility(db_session, MAC, now - timedelta(minutes=9), -80)
    assert joined is old and not created
    assert as_utc(window.last_seen) == now


def test_window_migration_preserves_both_observations_and_counts(disk_db):
    from alembic import command

    from src.database import _alembic_config, _upgrade_database_schema
    from src.models import VisibilityWindow

    engine, _ = disk_db
    url = str(engine.url)
    early = datetime(2026, 1, 1)
    late = early + timedelta(seconds=60)
    with engine.begin() as conn:
        config = _alembic_config(url)
        config.attributes["connection"] = conn
        # disk_db uses today's metadata. Reproduce the pre-046 schema for this upgrade.
        conn.exec_driver_sql("ALTER TABLE scan_samples DROP COLUMN operations")
        conn.exec_driver_sql("ALTER TABLE presence_watches DROP COLUMN automatic_until")
        conn.exec_driver_sql("DROP TABLE link_quality")
        command.stamp(config, "044_syslog")
    with get_session(engine) as session:
        for first, last in [(late, early), (early, late), (early, early)]:
            session.add(
                VisibilityWindow(
                    mac_address=MAC, first_seen=first, last_seen=last, scan_count=4, ping_attempts=3, ping_replies=1
                )
            )
    _upgrade_database_schema(engine, url)
    _upgrade_database_schema(engine, url)
    with get_session(engine) as session:
        rows = session.query(VisibilityWindow).order_by(VisibilityWindow.id).all()
        assert [(w.first_seen, w.last_seen) for w in rows] == [(early, late), (early, late), (early, early)]
        assert all((w.scan_count, w.ping_attempts, w.ping_replies) == (4, 3, 1) for w in rows)


def test_device_report_uses_one_query_and_preserves_empty_devices(in_memory_engine):
    from sqlalchemy import event

    from src.device_tracker import get_all_devices_with_latest_window, update_visibility

    with get_session(in_memory_engine) as session:
        session.add_all([Device(mac_address=f"00:11:22:33:44:{i:02X}", device_type="network") for i in range(100)])
        update_visibility(session, MAC, datetime.now(UTC))
    seen = []
    event.listen(in_memory_engine, "before_cursor_execute", lambda *args: seen.append(args[2]))
    with get_session(in_memory_engine) as session:
        rows = get_all_devices_with_latest_window(session)
    assert len(rows) == 100 and sum(w is not None for _, w in rows) == 1
    assert len(seen) == 1


def test_cycle_metrics_match_inventory_and_reported_failures(in_memory_engine):
    from src.metrics import DEVICES_CURRENTLY_VISIBLE, DEVICES_TOTAL, NEW_DEVICES_TOTAL, SCAN_ERRORS

    config = AppConfig()
    config.scan.continuous = True
    config.alert.enabled = False
    config.port_scan.enabled = False
    alerts = AlertManager(config.alert)
    whitelist = WhitelistManager(config)
    data = main._ScanData()
    data.bt_devices = [BluetoothDevice(mac_address=MAC)]
    data.scanner_failures = {"WiFi": "reported without exception", "Router Example": "unreachable"}
    wifi = SCAN_ERRORS.labels(scanner_type="WiFi")
    routers = SCAN_ERRORS.labels(scanner_type="Router")
    new = NEW_DEVICES_TOTAL.labels(device_type="bluetooth")
    before = [counter._value.get() for counter in (wifi, routers, new)]
    with (
        patch("src.main._execute_all_scanners", return_value=data),
        patch("src.main.sys.stdout.isatty", return_value=False),
    ):
        for _ in range(2):
            main._run_single_scan(in_memory_engine, config, whitelist, alerts, Mock())
    assert [counter._value.get() - value for counter, value in zip((wifi, routers, new), before, strict=True)] == [
        2,
        2,
        1,
    ]
    total = DEVICES_TOTAL.labels(device_type="bluetooth")
    visible = DEVICES_CURRENTLY_VISIBLE.labels(device_type="bluetooth")
    assert total._value.get() == visible._value.get() == 1
    with get_session(in_memory_engine) as session:
        session.query(Device).delete()
    main._review_inventory(in_memory_engine, config, alerts)
    assert total._value.get() == visible._value.get() == 0


def test_radio_and_collector_claim_one_alert_without_locking_delivery():
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    manager = AlertManager(AlertConfig(cooldown_seconds=60))
    manager._webhook = Mock()
    sending, release = Event(), Event()

    def deliver(*args, **kwargs):
        sending.set()
        release.wait(5)

    manager._webhook.dispatch.side_effect = deliver
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(manager.on_new_device, MAC, "network")
        try:
            assert sending.wait(3)
            pool.submit(manager.on_new_device, MAC, "network").result(timeout=2)
            assert manager.alert_count == 1
        finally:
            release.set()
        first.result()
    manager._webhook.dispatch.assert_called_once()


def test_known_ping_reply_is_committed_before_slow_discovery_finishes(disk_db):
    from threading import Event

    from src.models import VisibilityWindow
    from src.network_latency import PingResult

    engine, _ = disk_db
    config = AppConfig()
    config.scan.network_ping_enabled = True
    config.scan.netbios_enabled = False
    config.port_scan.enabled = False
    config.metrics.enabled = False
    with get_session(engine) as session:
        session.add(Device(mac_address=MAC, ip_address=IP, device_type="network"))

    saved = Event()
    persist = main._measure_and_save

    def notify_saved(devices, engine, gap_seconds):
        persist(devices, engine, gap_seconds)
        if devices:
            saved.set()

    def slow_scan():
        assert saved.wait(10)
        with get_session(engine) as session:
            assert session.query(VisibilityWindow).filter_by(mac_address=MAC).one().ping_replies == 1
        return ["finished"]

    with (
        patch(
            "src.main._build_scanner_tasks", return_value={"mDNS": slow_scan, "ARP": lambda: [NetworkDevice(IP, MAC)]}
        ),
        patch("src.main._measure_and_save", side_effect=notify_saved),
        patch("src.network_latency.ping_latency", return_value=PingResult(2)) as ping,
    ):
        result = main._execute_all_scanners(config, engine=engine)
    assert result.mdns_devices == ["finished"]
    assert ping.call_count == 1
    with get_session(engine) as session:
        item = main._upsert_network_device(session, result.arp_devices[0], Mock(), Mock(), {}, config.scan.gap_seconds)
        assert item.ping_replies == 1
        assert session.query(VisibilityWindow).filter_by(mac_address=MAC).one().scan_count == 1
