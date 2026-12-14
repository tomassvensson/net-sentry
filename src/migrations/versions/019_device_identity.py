"""Store identification evidence, OS guess, model and ping TTL per device.

Revision ID: 019_device_identity
Revises: 018_quick_port_scan_time
"""

import sqlalchemy as sa
from alembic import op

revision = "019_device_identity"
down_revision = "018_quick_port_scan_time"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Add identification columns."""
    with op.batch_alter_table("devices") as batch:
        batch.add_column(sa.Column("identity", sa.Text(), nullable=True))
        batch.add_column(sa.Column("os_guess", sa.String(60), nullable=True))
        batch.add_column(sa.Column("model", sa.String(100), nullable=True))
        batch.add_column(sa.Column("ping_ttl", sa.Integer(), nullable=True))


def downgrade() -> None:
    """Remove identification columns."""
    with op.batch_alter_table("devices") as batch:
        batch.drop_column("ping_ttl")
        batch.drop_column("model")
        batch.drop_column("os_guess")
        batch.drop_column("identity")
