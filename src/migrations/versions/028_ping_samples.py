"""Ping time and packet loss over time, for the charts on a device's page.

One row per device and 5 minutes, merged into one row per hour after a week.

Revision ID: 028_ping_samples
Revises: 027_device_observations
"""

import sqlalchemy as sa
from alembic import op

revision = "028_ping_samples"
down_revision = "027_device_observations"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ping_samples",
        sa.Column("mac_address", sa.String(17), primary_key=True),
        sa.Column("at", sa.DateTime(), primary_key=True),
        sa.Column("seconds", sa.Integer(), primary_key=True),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("replies", sa.Integer(), nullable=False),
        sa.Column("rtt_count", sa.Integer(), nullable=False),
        sa.Column("rtt_sum_ms", sa.Float(), nullable=False),
        sa.Column("rtt_max_ms", sa.Float(), nullable=True),
    )
    op.create_index("ix_ping_samples_seconds_at", "ping_samples", ["seconds", "at"])


def downgrade() -> None:
    op.drop_table("ping_samples")
