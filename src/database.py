"""Database session management for Net Sentry."""

import logging
import os
import sqlite3
from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from alembic import command
from alembic.config import Config
from sqlalchemy import Column, Engine, create_engine, event, inspect, text
from sqlalchemy.engine import ExceptionContext
from sqlalchemy.orm import Session, sessionmaker

from src.models import Base
from src.operations import monitor

# ---------------------------------------------------------------------------
# Python 3.12+ SQLite datetime adapter (I: compatibility fix)
# ---------------------------------------------------------------------------
# The built-in sqlite3 datetime adapter is deprecated in Python 3.12.
# Register explicit ISO 8601 adapters so SQLAlchemy works without warnings.


def _adapt_datetime_iso(dt: datetime) -> str:
    """Serialise a datetime to an ISO 8601 string for SQLite storage."""
    return dt.isoformat()


def _convert_datetime_iso(value: bytes) -> datetime:
    """Deserialise an ISO 8601 byte string back to a datetime."""
    return datetime.fromisoformat(value.decode())


sqlite3.register_adapter(datetime, _adapt_datetime_iso)
sqlite3.register_converter("datetime", _convert_datetime_iso)

logger = logging.getLogger(__name__)

_DEFAULT_DB_URL = "sqlite:///net-sentry.db"


def get_database_url() -> str:
    """Get database URL from environment or use default."""
    return os.environ.get("DATABASE_URL", _DEFAULT_DB_URL)


def create_db_engine(database_url: str | None = None) -> Engine:
    """Create a SQLAlchemy engine.

    Args:
        database_url: Database connection string. Defaults to env var or SQLite.

    Returns:
        SQLAlchemy Engine instance.
    """
    url = database_url or get_database_url()
    engine = create_engine(url, echo=False, hide_parameters=True)
    if engine.dialect.name == "sqlite":
        event.listen(engine, "handle_error", _count_contention)
    logger.info("Connecting to %s database.", engine.dialect.name)
    return engine


def _count_contention(context: ExceptionContext) -> None:
    """Count driver errors once before exceptions are re-raised through application layers."""
    code = getattr(context.original_exception, "sqlite_errorcode", None)
    if code is not None and (code & 255) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
        monitor.add("locks")


def init_database(database_url: str | None = None) -> Engine:
    """Initialize the database and upgrade it to the latest Alembic revision.

    For SQLite databases, enables WAL (Write-Ahead Logging) journal mode
    which allows concurrent readers while a writer is active, improving
    performance when the API and scanner run simultaneously.

    Args:
        database_url: Database connection string.

    Returns:
        SQLAlchemy Engine instance with tables created.
    """
    engine = create_db_engine(database_url)

    # Enable WAL mode for SQLite to allow concurrent readers/writers
    url = (database_url or get_database_url()).lower()
    if url.startswith("sqlite"):
        with engine.connect() as conn:
            conn.execute(text("PRAGMA journal_mode=WAL"))
            conn.commit()
        logger.info("SQLite WAL journal mode enabled.")

    _upgrade_database_schema(engine, database_url or get_database_url())
    logger.info("Database schema is at the latest Alembic revision.")
    return engine


def _alembic_config(database_url: str) -> Config:
    """Build a package-safe Alembic configuration for the requested database."""
    migrations_dir = Path(__file__).resolve().parent / "migrations"
    config = Config()
    config.set_main_option("script_location", str(migrations_dir))
    config.set_main_option("sqlalchemy.url", database_url.replace("%", "%%"))
    return config


def _upgrade_database_schema(engine: Engine, database_url: str) -> None:
    """Upgrade a versioned schema, or bootstrap an older unversioned database once."""
    inspector = inspect(engine)
    has_application_tables = inspector.has_table("devices") or inspector.has_table("visibility_windows")
    has_alembic_version = inspector.has_table("alembic_version")
    config = _alembic_config(database_url)

    if has_application_tables and not has_alembic_version:
        logger.warning(
            "Legacy unversioned database detected; aligning it with current models "
            "and stamping the Alembic head revision."
        )
        _bootstrap_legacy_schema(engine)
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.stamp(config, "head")
        return

    with engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "head")


def _bootstrap_legacy_schema(engine: Engine) -> None:
    """One-time compatibility bridge for databases created before Alembic was authoritative."""
    Base.metadata.create_all(engine)
    _migrate_missing_columns(engine)

    for table in Base.metadata.sorted_tables:
        for index in table.indexes:
            index.create(bind=engine, checkfirst=True)

    # Older installations did not always retain the model-level unique
    # constraint. Fail loudly on duplicate identities instead of stamping a
    # schema that cannot uphold the application's core invariant.
    with engine.begin() as connection:
        connection.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS uq_devices_mac_address ON devices (mac_address)"))
        # This path stamps head directly, so apply the data repair from 045_window_bounds too.
        connection.execute(
            text(
                "UPDATE visibility_windows SET first_seen = last_seen, last_seen = first_seen "
                "WHERE first_seen > last_seen"
            )
        )


def _build_default_clause(column: Column[Any], col_type: str) -> str:
    """Build the DEFAULT clause for a column being added via ALTER TABLE.

    Args:
        column: SQLAlchemy Column object.
        col_type: Compiled column type string.

    Returns:
        SQL DEFAULT clause string (e.g. " DEFAULT 0") or empty string.
    """
    # Explicit model-level default
    if column.default is not None and hasattr(column.default, "arg"):
        return f" DEFAULT {column.default.arg!r}"

    if column.nullable:
        return " DEFAULT NULL"

    # server_default is handled by the DB engine; nothing extra needed here
    if column.server_default is not None:
        return ""

    # SQLite requires a default for NOT NULL columns added via ALTER TABLE
    upper_type = col_type.upper()
    if "INT" in upper_type or "BOOL" in upper_type:
        return " DEFAULT 0"
    return " DEFAULT ''"


def _migrate_missing_columns(engine: Engine) -> None:
    """Add any columns defined in models but missing from the database.

    SQLAlchemy's create_all only creates new tables — it does NOT add
    columns to existing tables.  This function inspects each table and
    issues ALTER TABLE ADD COLUMN for any that are absent.
    """
    insp = inspect(engine)

    for table_name, table in Base.metadata.tables.items():
        if not insp.has_table(table_name):
            continue  # table doesn't exist yet; create_all will handle it

        existing_columns = {col["name"] for col in insp.get_columns(table_name)}
        missing = [c for c in table.columns if c.name not in existing_columns]

        for column in missing:
            col_type = column.type.compile(engine.dialect)
            nullable = "" if column.nullable else " NOT NULL"
            default_clause = _build_default_clause(column, col_type)

            ddl = f"ALTER TABLE {table_name} ADD COLUMN {column.name} {col_type}{nullable}{default_clause}"
            logger.info("Migrating schema: %s", ddl)
            with engine.begin() as conn:
                conn.execute(text(ddl))


def get_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Create a session factory bound to the given engine.

    Args:
        engine: SQLAlchemy Engine instance.

    Returns:
        Configured sessionmaker.
    """
    return sessionmaker(bind=engine, expire_on_commit=False)


@contextmanager
def get_session(engine: Engine) -> Generator[Session]:
    """Context manager for database sessions with automatic commit/rollback.

    Args:
        engine: SQLAlchemy Engine instance.

    Yields:
        SQLAlchemy Session.
    """
    session_factory = get_session_factory(engine)
    session = session_factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        # Leave traceback logging to the caller, which knows which operation failed.
        logger.debug("Database session rolled back.")
        raise
    finally:
        session.close()


def purge_old_windows(engine: Engine, retention_days: int) -> int:
    """Delete visibility windows older than ``retention_days`` days.

    When ``retention_days`` is 0 (the default), nothing is deleted.

    After deletion, VACUUM is run on SQLite databases to reclaim space.

    Args:
        engine: SQLAlchemy Engine instance.
        retention_days: Number of days to keep.  0 = keep forever.

    Returns:
        Number of rows deleted.
    """
    if retention_days <= 0:
        return 0

    # Stored values read "YYYY-MM-DD HH:MM:SS.ffffff" (naive UTC) and are compared as text, so the cutoff must use the
    # same format: the sqlite adapter would write a "T" that sorts after the space and delete a day too much.
    cutoff = (datetime.now(UTC) - timedelta(days=retention_days)).strftime("%Y-%m-%d %H:%M:%S.%f")
    deleted = 0

    with engine.begin() as conn:
        result = conn.execute(
            text("DELETE FROM visibility_windows WHERE last_seen < :cutoff"),
            {"cutoff": cutoff},
        )
        deleted = result.rowcount

    if deleted:
        logger.info("Purged %d visibility windows older than %d days", deleted, retention_days)

    # Reclaim space in SQLite only when rows were actually removed
    if deleted and "sqlite" in engine.dialect.name.lower():
        with engine.begin() as conn:
            conn.execute(text("VACUUM"))
        logger.debug("SQLite VACUUM completed after purge")

    return deleted
