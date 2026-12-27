"""Put reversed observation endpoints in chronological order without inventing timestamps."""

from alembic import op

revision = "045_window_bounds"
down_revision = "044_syslog"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # SQLite and PostgreSQL both evaluate the two right-hand sides against the original row.
    op.execute(
        "UPDATE visibility_windows SET first_seen = last_seen, last_seen = first_seen WHERE first_seen > last_seen"
    )


def downgrade() -> None:
    """No schema change. Preserve corrected history across downgrades."""
