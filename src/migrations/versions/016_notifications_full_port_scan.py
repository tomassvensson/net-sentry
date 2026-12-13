"""Add presence watches, notifications and full port scan tracking.

Revision ID: 016_notifications_full_port_scan
Revises: 015_trust_status_collector_runs
"""

import sqlalchemy as sa
from alembic import op

revision = "016_notifications_full_port_scan"
down_revision = "015_trust_status_collector_runs"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Create notification tables and the full-scan timestamp."""
    op.add_column("devices", sa.Column("full_port_scan_at", sa.DateTime(), nullable=True))
    op.create_table(
        "presence_watches",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("mac_address", sa.String(17), nullable=False),
        sa.Column("notify_leave", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("leave_after_minutes", sa.Integer(), nullable=False, server_default="15"),
        sa.Column("notify_arrive", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("arrive_after_minutes", sa.Integer(), nullable=False, server_default="60"),
        sa.Column("cooldown_minutes", sa.Integer(), nullable=False, server_default="30"),
        sa.Column("last_seen_at", sa.DateTime(), nullable=True),
        sa.Column("leave_notified", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("last_notified_at", sa.DateTime(), nullable=True),
        sa.Column("suppressed_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_presence_watches_mac_address", "presence_watches", ["mac_address"], unique=True)
    op.create_table(
        "notifications",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("event_at", sa.DateTime(), nullable=True),
        sa.Column("batch_id", sa.String(32), nullable=False),
        sa.Column("kind", sa.String(30), nullable=False),
        sa.Column("mac_address", sa.String(17), nullable=True),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("read_at", sa.DateTime(), nullable=True),
    )
    for column in ("created_at", "batch_id", "mac_address", "read_at"):
        op.create_index(f"ix_notifications_{column}", "notifications", [column])


def downgrade() -> None:
    """Drop notification tables and the full-scan timestamp."""
    op.drop_table("notifications")
    op.drop_table("presence_watches")
    with op.batch_alter_table("devices") as batch:
        batch.drop_column("full_port_scan_at")
