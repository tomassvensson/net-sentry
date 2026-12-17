"""Duration, results and failed scanners of each scan cycle, for the statistics page.

Revision ID: 031_scan_samples
Revises: 030_device_hidden
"""

import sqlalchemy as sa
from alembic import op

revision = "031_scan_samples"
down_revision = "030_device_hidden"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "scan_samples",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("at", sa.DateTime(), nullable=False),
        sa.Column("duration_seconds", sa.Float(), nullable=False),
        sa.Column("wifi", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("bluetooth", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("network", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("failures", sa.JSON(none_as_null=True), nullable=True),
    )
    op.create_index("ix_scan_samples_at", "scan_samples", ["at"])


def downgrade() -> None:
    op.drop_table("scan_samples")
