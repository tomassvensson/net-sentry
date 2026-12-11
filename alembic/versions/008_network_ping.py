"""Add latest network ping measurements.

Revision ID: 008_network_ping
Revises: 007_fingerprint_confidence
"""

import sqlalchemy as sa

from alembic import op

revision = "008_network_ping"
down_revision = "007_fingerprint_confidence"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Add nullable measurements without altering observation history."""
    op.add_column("devices", sa.Column("ping_rtt_ms", sa.Float(), nullable=True))
    op.add_column("devices", sa.Column("ping_rtt_upper_bound", sa.Boolean(), nullable=True))
    op.add_column("devices", sa.Column("ping_checked_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    """Remove latest ping measurements."""
    op.drop_column("devices", "ping_checked_at")
    op.drop_column("devices", "ping_rtt_upper_bound")
    op.drop_column("devices", "ping_rtt_ms")
