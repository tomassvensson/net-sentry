"""Persist deferred manual port-scan requests.

Revision ID: 009_pending_port_scans
Revises: 008_network_ping
"""

import sqlalchemy as sa

from alembic import op

revision = "009_pending_port_scans"
down_revision = "008_network_ping"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Keep pending requests across scanner restarts."""
    op.add_column("devices", sa.Column("port_scan_requested_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    """Remove pending request timestamps."""
    op.drop_column("devices", "port_scan_requested_at")
