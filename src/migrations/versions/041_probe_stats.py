"""Aggregate probe activity for each monitor interval."""

import sqlalchemy as sa
from alembic import op

revision = "041_probe_stats"
down_revision = "040_device_tags"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("radio_captures", sa.Column("probe_stats", sa.JSON(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("radio_captures") as batch:
        batch.drop_column("probe_stats")
