"""Persist cumulative ping reply statistics.

Revision ID: 010_ping_statistics
Revises: 009_pending_port_scans
"""

import sqlalchemy as sa

from alembic import op

revision = "010_ping_statistics"
down_revision = "009_pending_port_scans"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Start counters at zero without inventing historical measurements."""
    op.add_column("devices", sa.Column("ping_attempts", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("devices", sa.Column("ping_replies", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("devices", sa.Column("ping_statistics_started_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    """Remove cumulative ping statistics."""
    op.drop_column("devices", "ping_statistics_started_at")
    op.drop_column("devices", "ping_replies")
    op.drop_column("devices", "ping_attempts")
