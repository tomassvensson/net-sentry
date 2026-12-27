"""Integration tests for the database layer using TestContainers (PostgreSQL).

These tests spin up a real PostgreSQL container and verify that:
- SQLAlchemy models map correctly to a non-SQLite database.
- Alembic migrations apply cleanly from scratch.
- CRUD operations work end-to-end.
- The _migrate_missing_columns helper is a no-op when columns already exist.

Tests are skipped automatically when Docker is unavailable (local Windows
without Docker Desktop, Windows CI runners, etc.).
"""

from __future__ import annotations

import logging
from datetime import UTC

import pytest

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Availability guards — skip entire module if testcontainers or Docker is
# missing rather than failing hard.
# ---------------------------------------------------------------------------
testcontainers = pytest.importorskip(
    "testcontainers.postgres",
    reason="testcontainers[postgres] not installed — integration tests skipped",
)

try:
    import docker

    _docker_client = docker.from_env()
    _docker_client.ping()
    _DOCKER_AVAILABLE = True
except Exception:
    _DOCKER_AVAILABLE = False

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not _DOCKER_AVAILABLE, reason="Docker daemon not available"),
]

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def pg_container():
    """Start a PostgreSQL container for the test module and tear it down after."""
    from testcontainers.postgres import PostgresContainer

    with PostgresContainer(
        image="postgres:16-alpine",
        driver="pg8000",
    ) as pg:
        yield pg


@pytest.fixture
def pg_engine(pg_container):
    """Create a fresh SQLAlchemy engine + schema for each test function."""
    from sqlalchemy import create_engine

    from src.models import Base

    engine = create_engine(pg_container.get_connection_url(), echo=False)
    Base.metadata.create_all(engine)
    yield engine
    Base.metadata.drop_all(engine)
    engine.dispose()


# ---------------------------------------------------------------------------
# Table creation tests
# ---------------------------------------------------------------------------


class TestPostgresTableCreation:
    """Verify that all ORM tables are created correctly on PostgreSQL."""

    @pytest.mark.timeout(120)
    def test_devices_table_exists(self, pg_engine) -> None:
        from sqlalchemy import inspect

        inspector = inspect(pg_engine)
        assert "devices" in inspector.get_table_names()

    @pytest.mark.timeout(120)
    def test_visibility_windows_table_exists(self, pg_engine) -> None:
        from sqlalchemy import inspect

        inspector = inspect(pg_engine)
        assert "visibility_windows" in inspector.get_table_names()

    @pytest.mark.timeout(120)
    def test_devices_columns(self, pg_engine) -> None:
        from sqlalchemy import inspect

        inspector = inspect(pg_engine)
        cols = {c["name"] for c in inspector.get_columns("devices")}
        required = {
            "id",
            "mac_address",
            "device_type",
            "vendor",
            "device_name",
            "ssid",
            "hostname",
            "ip_address",
            "category",
            "is_whitelisted",
            "reconnect_count",
            "created_at",
            "updated_at",
        }
        assert required.issubset(cols), f"Missing columns: {required - cols}"


# ---------------------------------------------------------------------------
# CRUD tests
# ---------------------------------------------------------------------------


class TestPostgresCRUD:
    """Basic create-read-update-delete operations against PostgreSQL."""

    @pytest.mark.timeout(120)
    def test_insert_and_query_device(self, pg_engine) -> None:
        from src.database import get_session
        from src.models import Device

        with get_session(pg_engine) as session:
            device = Device(
                mac_address="AA:BB:CC:DD:EE:01",
                device_type="wifi_ap",
                vendor="Test Vendor",
                ssid="IntegrationNet",
            )
            session.add(device)
            session.flush()

            loaded = session.query(Device).filter_by(mac_address="AA:BB:CC:DD:EE:01").first()
            assert loaded is not None
            assert loaded.vendor == "Test Vendor"
            assert loaded.ssid == "IntegrationNet"

    @pytest.mark.timeout(120)
    def test_mac_uniqueness_enforced(self, pg_engine) -> None:
        from sqlalchemy.exc import IntegrityError

        from src.database import get_session
        from src.models import Device

        with pytest.raises(IntegrityError), get_session(pg_engine) as session:  # noqa: PT012  # the error comes from the flush inside the session
            session.add(Device(mac_address="AA:BB:CC:DD:EE:02", device_type="wifi_ap"))
            session.add(Device(mac_address="AA:BB:CC:DD:EE:02", device_type="bluetooth"))
            session.flush()

    @pytest.mark.timeout(120)
    def test_insert_visibility_window(self, pg_engine) -> None:
        from datetime import datetime

        from src.database import get_session
        from src.models import Device, VisibilityWindow

        with get_session(pg_engine) as session:
            session.add(Device(mac_address="AA:BB:CC:DD:EE:03", device_type="bluetooth"))
            session.flush()

            now = datetime.now(UTC)
            window = VisibilityWindow(
                mac_address="AA:BB:CC:DD:EE:03",
                first_seen=now,
                last_seen=now,
                signal_strength_dbm=-65.0,
                scan_count=1,
            )
            session.add(window)
            session.flush()

            loaded = session.query(VisibilityWindow).filter_by(mac_address="AA:BB:CC:DD:EE:03").first()
            assert loaded is not None
            assert loaded.signal_strength_dbm == pytest.approx(-65.0)
            assert loaded.scan_count == 1

    @pytest.mark.timeout(120)
    def test_multiple_windows_per_device(self, pg_engine) -> None:
        from datetime import datetime, timedelta

        from src.database import get_session
        from src.models import Device, VisibilityWindow

        with get_session(pg_engine) as session:
            session.add(Device(mac_address="AA:BB:CC:DD:EE:04", device_type="wifi_ap"))
            session.flush()

            base = datetime.now(UTC)
            for i in range(3):
                session.add(
                    VisibilityWindow(
                        mac_address="AA:BB:CC:DD:EE:04",
                        first_seen=base + timedelta(hours=i),
                        last_seen=base + timedelta(hours=i, minutes=30),
                        signal_strength_dbm=-70.0 - i,
                    )
                )
            session.flush()

            count = session.query(VisibilityWindow).filter_by(mac_address="AA:BB:CC:DD:EE:04").count()
            assert count == 3

    @pytest.mark.timeout(120)
    def test_reconnect_count_default_zero(self, pg_engine) -> None:
        from src.database import get_session
        from src.models import Device

        with get_session(pg_engine) as session:
            device = Device(mac_address="AA:BB:CC:DD:EE:05", device_type="wifi_ap")
            session.add(device)
            session.flush()

            loaded = session.query(Device).filter_by(mac_address="AA:BB:CC:DD:EE:05").first()
            assert loaded is not None
            assert loaded.reconnect_count == 0

    @pytest.mark.timeout(120)
    def test_update_reconnect_count(self, pg_engine) -> None:
        from src.database import get_session
        from src.models import Device

        with get_session(pg_engine) as session:
            device = Device(mac_address="AA:BB:CC:DD:EE:06", device_type="wifi_ap")
            session.add(device)
            session.flush()

        with get_session(pg_engine) as session:
            device = session.query(Device).filter_by(mac_address="AA:BB:CC:DD:EE:06").first()
            assert device is not None
            device.reconnect_count = 3
            session.flush()

        with get_session(pg_engine) as session:
            device = session.query(Device).filter_by(mac_address="AA:BB:CC:DD:EE:06").first()
            assert device is not None
            assert device.reconnect_count == 3


# ---------------------------------------------------------------------------
# Migration helper tests
# ---------------------------------------------------------------------------


class TestMigrateColumnsPostgres:
    """Verify _migrate_missing_columns is a no-op when columns already exist."""

    @pytest.mark.timeout(120)
    def test_no_op_when_schema_up_to_date(self, pg_engine) -> None:
        """_migrate_missing_columns must not crash or alter an up-to-date schema."""
        from src.database import _migrate_missing_columns

        # Should complete without error
        _migrate_missing_columns(pg_engine)

    @pytest.mark.timeout(120)
    def test_device_count_unchanged_after_migration(self, pg_engine) -> None:
        from src.database import _migrate_missing_columns, get_session
        from src.models import Device

        with get_session(pg_engine) as session:
            session.add(Device(mac_address="AA:BB:CC:DD:EE:07", device_type="wifi_ap"))
            session.flush()

        _migrate_missing_columns(pg_engine)

        with get_session(pg_engine) as session:
            count = session.query(Device).count()
        assert count == 1


# ---------------------------------------------------------------------------
# Alembic migration tests
# ---------------------------------------------------------------------------


class TestAlembicMigrationsPostgres:
    """Run Alembic migrations against PostgreSQL from scratch."""

    @pytest.fixture(autouse=True)
    def isolated_migrations(self, monkeypatch):
        # Alembic prioritizes DATABASE_URL over its configuration, even for downgrade.
        monkeypatch.delenv("DATABASE_URL", raising=False)

    @pytest.mark.timeout(120)
    def test_out_of_order_window_repair(self, pg_container) -> None:
        from datetime import datetime

        from alembic import command
        from sqlalchemy import create_engine
        from sqlalchemy.orm import Session

        from src.database import _alembic_config
        from src.models import ScanSample, VisibilityWindow
        from src.operations import Monitor
        from src.operations_report import rollup

        url = pg_container.get_connection_url()
        engine = create_engine(url)
        cfg = _alembic_config(url)
        try:
            command.upgrade(cfg, "044_syslog")
            start, end = datetime(2026, 1, 1), datetime(2026, 1, 2)
            with Session(engine) as session:
                session.add(
                    VisibilityWindow(mac_address="02:00:5E:00:00:10", first_seen=end, last_seen=start, scan_count=2)
                )
                session.commit()
            command.upgrade(cfg, "head")
            with Session(engine) as session:
                row = session.query(VisibilityWindow).one()
                assert (row.first_seen, row.last_seen, row.scan_count) == (start, end, 2)
                metrics = Monitor()
                metrics.add("locks")
                session.add(ScanSample(at=end, duration_seconds=1, operations=metrics.sample({"storage": 0.1})))
                session.commit()
                assert rollup(session, end)["today"]["locks_per_100"] == 100
        finally:
            self._drop_migrated_tables(engine)
            engine.dispose()

    @staticmethod
    def _drop_migrated_tables(engine) -> None:
        from sqlalchemy import text

        from src.models import Base

        Base.metadata.drop_all(engine)
        with engine.begin() as conn:
            conn.execute(text("DROP TABLE IF EXISTS alembic_version"))

    @pytest.mark.timeout(120)
    def test_alembic_upgrade_head(self, pg_container) -> None:
        """Alembic migrations should apply cleanly to a fresh PostgreSQL DB."""
        from alembic import command
        from alembic.config import Config
        from sqlalchemy import create_engine, inspect

        # Point Alembic at the container URL
        alembic_cfg = Config("alembic.ini")
        alembic_cfg.set_main_option("sqlalchemy.url", pg_container.get_connection_url())

        # Fresh engine (no tables yet)
        engine = create_engine(pg_container.get_connection_url(), echo=False)
        try:
            command.upgrade(alembic_cfg, "head")

            inspector = inspect(engine)
            tables = inspector.get_table_names()
            assert "devices" in tables, "Alembic upgrade did not create 'devices' table"
        finally:
            self._drop_migrated_tables(engine)
            engine.dispose()

    @pytest.mark.timeout(120)
    def test_alembic_downgrade_base(self, pg_container) -> None:
        """Alembic downgrade to base should remove all managed tables."""
        from alembic import command
        from alembic.config import Config
        from sqlalchemy import create_engine, inspect

        alembic_cfg = Config("alembic.ini")
        alembic_cfg.set_main_option("sqlalchemy.url", pg_container.get_connection_url())

        engine = create_engine(pg_container.get_connection_url(), echo=False)
        try:
            command.upgrade(alembic_cfg, "head")
            command.downgrade(alembic_cfg, "base")

            inspector = inspect(engine)
            tables = inspector.get_table_names()
            assert "devices" not in tables
            assert "radio_captures" not in tables
            assert "nearby_devices" not in tables
        finally:
            self._drop_migrated_tables(engine)
            engine.dispose()


# ---------------------------------------------------------------------------
# Ping history and device filters on PostgreSQL
# ---------------------------------------------------------------------------


class TestPostgresPingHistory:
    """5-minute ping rows are counted with an upsert; PostgreSQL must agree with SQLite."""

    @pytest.mark.timeout(120)
    def test_parallel_checks_count_into_one_row(self, pg_engine) -> None:
        from concurrent.futures import ThreadPoolExecutor
        from datetime import datetime

        from sqlalchemy.orm import Session

        from src.history import pings
        from src.models import PingSample

        at = datetime(2030, 3, 20, 12, 1)

        def check(index: int) -> None:
            with Session(pg_engine) as session:
                pings.add_ping(session, "02:00:5E:00:00:31", at, 1, index % 2, float(index) if index % 2 else None)
                session.commit()

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(check, range(40)))
        with Session(pg_engine) as session:
            row = session.query(PingSample).one()
            assert (row.attempts, row.replies, row.rtt_count, row.rtt_sum_ms, row.rtt_max_ms) == (
                40,
                20,
                20,
                400.0,
                39.0,
            )

    @pytest.mark.timeout(120)
    def test_compact_and_purge(self, pg_engine) -> None:
        from datetime import datetime, timedelta

        from sqlalchemy.orm import Session

        from src.history import pings
        from src.models import PingSample

        now = datetime(2030, 3, 20, 12, 34)
        with Session(pg_engine) as session:
            for days, minutes in ((8, 0), (8, 30), (1, 0), (200, 0)):
                pings.add_ping(session, "02:00:5E:00:00:32", now - timedelta(days=days, minutes=minutes), 1, 1, 2.0)
            session.commit()
            pings.purge(session, 180, now)
            assert pings.compact(session, now) == 2
            session.commit()
            assert sorted((row.seconds, row.attempts) for row in session.query(PingSample)) == [(300, 1), (3600, 2)]


class TestPostgresDeviceFilter:
    @pytest.mark.timeout(120)
    def test_filter_query(self, pg_engine) -> None:
        from datetime import datetime

        from sqlalchemy.orm import Session

        from src.device_filter import DeviceFilter
        from src.models import Device

        with Session(pg_engine) as session:
            session.add(
                Device(mac_address="02:00:5E:00:00:41", device_type="network", device_name="TV_1", open_ports="")
            )
            session.add(Device(mac_address="02:00:5E:00:00:42", device_type="bluetooth", vendor="Simulated"))
            session.commit()
            query = session.query(Device, Device)  # the second entity stands in for the latest window
            found = DeviceFilter.from_query_string("q=-simulated+tv_&ports=none&ip=no&category=unknown")

            class Latest:
                first_seen = last_seen = Device.updated_at

            names = [device.device_name for device, _ in found.apply(query, Latest, datetime.now()).all()]
            assert names == ["TV_1"]
