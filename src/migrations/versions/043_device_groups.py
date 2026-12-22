"""Store presence rules over groups of devices."""

import sqlalchemy as sa
from alembic import op

revision = "043_device_groups"
down_revision = "042_connectivity"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "device_groups",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(80), nullable=False),
        sa.Column("members", sa.JSON(), nullable=False),
        sa.Column("rule", sa.String(10), nullable=False),
        sa.Column("at_least", sa.Integer(), nullable=False),
        sa.Column("away_after_minutes", sa.Integer(), nullable=False),
        sa.Column("notify_on", sa.Boolean(), nullable=False),
        sa.Column("notify_off", sa.Boolean(), nullable=False),
        sa.Column("cooldown_minutes", sa.Integer(), nullable=False),
        sa.Column("channels", sa.String(100), nullable=False),
        sa.Column("timezone", sa.String(64), nullable=True),
        sa.Column("state", sa.JSON(), nullable=True),
        sa.Column("last_notified_at", sa.DateTime(), nullable=True),
        sqlite_autoincrement=True,  # a deleted group's Home Assistant entity must not pass to a new group
    )


def downgrade() -> None:
    op.drop_table("device_groups")
