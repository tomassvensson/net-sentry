"""Preserve existing device statuses as the first tag."""

import sqlalchemy as sa
from alembic import op

revision = "040_device_tags"
down_revision = "039_service_info"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("devices", sa.Column("extra_tags", sa.Text(), nullable=False, server_default=""))


def downgrade() -> None:
    with op.batch_alter_table("devices") as batch:
        batch.drop_column("extra_tags")
