"""Keep a timestamped monitor-mode RSSI separate from router readings.

Revision ID: 026_probe_signal
Revises: 025_router_links
"""

import sqlalchemy as sa
from alembic import op

revision = "026_probe_signal"
down_revision = "025_router_links"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("devices") as batch:
        batch.add_column(sa.Column("probe_signal_dbm", sa.Float(), nullable=True))
        batch.add_column(sa.Column("probe_signal_at", sa.DateTime(), nullable=True))
    with op.batch_alter_table("line_samples") as batch:
        batch.add_column(sa.Column("wired_clients", sa.JSON(none_as_null=True), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("line_samples") as batch:
        batch.drop_column("wired_clients")
    with op.batch_alter_table("devices") as batch:
        batch.drop_column("probe_signal_at")
        batch.drop_column("probe_signal_dbm")
