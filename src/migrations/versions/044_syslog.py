"""Keep a bounded history of parsed syslog fields."""

import sqlalchemy as sa
from alembic import op

revision = "044_syslog"
down_revision = "043_device_groups"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "syslog_entries",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("data", sa.JSON(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("syslog_entries")
