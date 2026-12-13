"""Add per-device notification channels and delivery results.

Revision ID: 017_notification_channels
Revises: 016_notifications_full_port_scan
"""

import sqlalchemy as sa
from alembic import op

revision = "017_notification_channels"
down_revision = "016_notifications_full_port_scan"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Add channel selection to watches and delivery tracking to notifications."""
    with op.batch_alter_table("presence_watches") as batch:
        batch.add_column(sa.Column("channels", sa.String(100), nullable=False, server_default="toast"))
        batch.add_column(sa.Column("ntfy_topic", sa.String(64), nullable=True))
        batch.add_column(sa.Column("timezone", sa.String(64), nullable=True))
    with op.batch_alter_table("notifications") as batch:
        batch.add_column(sa.Column("channels", sa.String(200), nullable=False, server_default="toast"))
        batch.add_column(sa.Column("timezone", sa.String(64), nullable=True))
        batch.add_column(sa.Column("delivery", sa.Text(), nullable=True))


def downgrade() -> None:
    """Remove channel selection and delivery tracking."""
    with op.batch_alter_table("notifications") as batch:
        batch.drop_column("delivery")
        batch.drop_column("timezone")
        batch.drop_column("channels")
    with op.batch_alter_table("presence_watches") as batch:
        batch.drop_column("timezone")
        batch.drop_column("ntfy_topic")
        batch.drop_column("channels")
