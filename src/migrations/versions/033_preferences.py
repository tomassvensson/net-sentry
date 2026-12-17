"""Per-device preferences, opt-in battery history and current VPN peers."""

import sqlalchemy as sa
from alembic import op

revision = "033_preferences"
down_revision = "032_router_latency"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("devices", sa.Column("preferences", sa.JSON(), nullable=True))
    op.create_table(
        "battery_samples",
        sa.Column("mac_address", sa.String(17), primary_key=True),
        sa.Column("at", sa.DateTime(), primary_key=True),
        sa.Column("level", sa.Integer(), nullable=False),
    )
    op.create_table(
        "vpn_snapshots",
        sa.Column("router", sa.String(128), primary_key=True),
        sa.Column("at", sa.DateTime(), nullable=False),
        sa.Column("peers", sa.JSON(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("vpn_snapshots")
    op.drop_table("battery_samples")
    op.drop_column("devices", "preferences")
