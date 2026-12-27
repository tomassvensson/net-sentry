"""Retain reachability and independent echo observations."""

import sqlalchemy as sa
from alembic import op

revision = "048_link_quality"
down_revision = "047_temporary_watches"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "link_quality",
        sa.Column("at", sa.DateTime(), primary_key=True),
        sa.Column("hourly", sa.Boolean(), nullable=False),
        sa.Column("data", sa.JSON(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("link_quality")
