"""Keep Windows discovery endpoints separately from MAC identities.

Revision ID: 014_windows_nearby
Revises: 013_wifi_metadata
"""

import sqlalchemy as sa

from alembic import op

revision = "014_windows_nearby"
down_revision = "013_wifi_metadata"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Add endpoint history and discovery health tables."""
    op.create_table(
        "nearby_devices",
        sa.Column("identity", sa.String(64), primary_key=True),
        sa.Column("source", sa.String(20), nullable=False),
        *(sa.Column(field, sa.String(255), nullable=True) for field in ("name", "address", "manufacturer", "model")),
        sa.Column("first_seen", sa.DateTime(), nullable=False),
        sa.Column("last_seen", sa.DateTime(), nullable=False),
        sa.Column("scan_count", sa.Integer(), nullable=False),
    )
    op.create_index("ix_nearby_devices_last_seen", "nearby_devices", ["last_seen"])
    op.create_table(
        "nearby_scans",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("started_at", sa.DateTime(), nullable=False),
        sa.Column("completed_at", sa.DateTime(), nullable=False),
        sa.Column("protocols_started", sa.Integer(), nullable=False),
        sa.Column("device_count", sa.Integer(), nullable=False),
        sa.Column("error", sa.String(600), nullable=True),
    )


def downgrade() -> None:
    """Remove only the Windows discovery tables."""
    op.drop_table("nearby_scans")
    op.drop_table("nearby_devices")
