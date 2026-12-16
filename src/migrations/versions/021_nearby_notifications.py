"""Add notification settings for nearby devices.

Revision ID: 021_nearby_notifications
Revises: 020_device_addresses
"""

import sqlalchemy as sa
from alembic import op

revision = "021_nearby_notifications"
down_revision = "020_device_addresses"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Create the settings table and allow several ntfy topics per notification."""
    op.create_table(
        "nearby_watches",
        sa.Column("identity", sa.String(64), primary_key=True),
        sa.Column("notify_new", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("notify_return", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("away_minutes", sa.Integer(), nullable=False, server_default="5"),
        sa.Column("cooldown_minutes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("channels", sa.String(100), nullable=False, server_default="toast"),
        sa.Column("timezone", sa.String(64), nullable=True),
        sa.Column("last_notified_at", sa.DateTime(), nullable=True),
        sa.Column("suppressed_count", sa.Integer(), nullable=False, server_default="0"),
    )
    if op.get_context().dialect.name != "sqlite":  # SQLite ignores the length; spare it the table rebuild
        op.alter_column(
            "notifications",
            "channels",
            existing_type=sa.String(200),
            type_=sa.Text(),
            existing_nullable=False,
            existing_server_default="toast",
        )


def downgrade() -> None:
    """Drop the settings table."""
    if op.get_context().dialect.name != "sqlite":
        op.alter_column(
            "notifications",
            "channels",
            existing_type=sa.Text(),
            type_=sa.String(200),
            existing_nullable=False,
            existing_server_default="toast",
            postgresql_using="left(channels, 200)",
        )
    op.drop_table("nearby_watches")
