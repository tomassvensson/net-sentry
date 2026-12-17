"""Add configurable event alerts and a priority per notification.

Revision ID: 022_event_alerts
Revises: 021_nearby_notifications
"""

import sqlalchemy as sa
from alembic import op

revision = "022_event_alerts"
down_revision = "021_nearby_notifications"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Create the alert tables."""
    op.create_table(
        "event_settings",
        sa.Column("key", sa.String(30), primary_key=True),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("options", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("channels", sa.String(100), nullable=True),
        sa.Column("timezone", sa.String(64), nullable=True),
    )
    op.create_table(
        "event_states",
        sa.Column("key", sa.String(30), primary_key=True),
        sa.Column("subject", sa.String(128), primary_key=True),
        sa.Column("data", sa.Text(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    )
    op.add_column("notifications", sa.Column("priority", sa.Integer(), nullable=True))


def downgrade() -> None:
    """Drop the alert tables."""
    op.drop_column("notifications", "priority")
    op.drop_table("event_states")
    op.drop_table("event_settings")
