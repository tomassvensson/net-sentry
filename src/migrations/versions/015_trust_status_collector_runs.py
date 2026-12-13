"""Add device trust status and collector run history.

Revision ID: 015_trust_status_collector_runs
Revises: 014_windows_nearby
"""

import sqlalchemy as sa
from alembic import op

revision = "015_trust_status_collector_runs"
down_revision = "014_windows_nearby"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Add the operator trust status and the collector uptime table."""
    op.add_column(
        "devices",
        sa.Column("trust_status", sa.String(20), nullable=False, server_default="not_set"),
    )
    op.create_table(
        "collector_runs",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("started_at", sa.DateTime(), nullable=False),
        sa.Column("last_heartbeat_at", sa.DateTime(), nullable=False),
        sa.Column("interval_seconds", sa.Integer(), nullable=False),
    )
    op.create_index("ix_collector_runs_started_at", "collector_runs", ["started_at"])
    op.create_index("ix_collector_runs_last_heartbeat_at", "collector_runs", ["last_heartbeat_at"])


def downgrade() -> None:
    """Remove the collector uptime table and trust status."""
    op.drop_table("collector_runs")
    with op.batch_alter_table("devices") as batch:
        batch.drop_column("trust_status")
