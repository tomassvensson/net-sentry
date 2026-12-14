"""Record when the last quick port scan ran, and keep the last full scan time after quick scans.

Revision ID: 018_quick_port_scan_time
Revises: 017_notification_channels
"""

import sqlalchemy as sa
from alembic import op

revision = "018_quick_port_scan_time"
down_revision = "017_notification_channels"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Add the quick port scan timestamp."""
    op.add_column("devices", sa.Column("quick_port_scan_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    """Remove the quick port scan timestamp."""
    with op.batch_alter_table("devices") as batch:
        batch.drop_column("quick_port_scan_at")
