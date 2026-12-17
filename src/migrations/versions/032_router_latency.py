"""The router's own latency measurements to each device, for the device page.

Revision ID: 032_router_latency
Revises: 031_scan_samples
"""

import sqlalchemy as sa
from alembic import op

revision = "032_router_latency"
down_revision = "031_scan_samples"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "router_latency_samples",
        sa.Column("mac_address", sa.String(17), primary_key=True),
        sa.Column("at", sa.DateTime(), primary_key=True),
        sa.Column("router", sa.String(128), primary_key=True),
        sa.Column("raw", sa.Integer(), nullable=False),
    )
    op.create_index("ix_router_latency_samples_at", "router_latency_samples", ["at"])


def downgrade() -> None:
    op.drop_table("router_latency_samples")
