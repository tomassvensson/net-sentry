"""Devices hidden from the device table until they appear again.

Revision ID: 030_device_hidden
Revises: 029_saved_filters
"""

import sqlalchemy as sa
from alembic import op

revision = "030_device_hidden"
down_revision = "029_saved_filters"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("devices", sa.Column("hidden_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("devices") as batch:
        batch.drop_column("hidden_at")
