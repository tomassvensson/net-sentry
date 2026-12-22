"""Store independent reachability intervals separately from WAN polling."""

import sqlalchemy as sa
from alembic import op

revision = "042_connectivity"
down_revision = "041_probe_stats"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "connectivity_periods",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("started_at", sa.DateTime(), nullable=False),
        sa.Column("checked_at", sa.DateTime(), nullable=False, index=True),
        sa.Column("checks", sa.Integer(), nullable=False),
        sa.Column("readings", sa.JSON(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("connectivity_periods")
