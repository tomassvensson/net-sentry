"""Store bounded Wi-Fi header evidence.

Revision ID: 013_wifi_metadata
Revises: 012_radio_diagnostics
"""

import sqlalchemy as sa

from alembic import op

revision = "013_wifi_metadata"
down_revision = "012_radio_diagnostics"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Add optional metadata without inventing evidence for historical sightings."""
    op.add_column("devices", sa.Column("wifi_metadata", sa.Text(), nullable=True))


def downgrade() -> None:
    """Remove monitor metadata."""
    op.drop_column("devices", "wifi_metadata")
