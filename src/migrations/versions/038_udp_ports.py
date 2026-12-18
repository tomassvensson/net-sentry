"""UDP port scan results, kept apart from the TCP ports."""

import sqlalchemy as sa
from alembic import op

revision = "038_udp_ports"
down_revision = "037_access_point_samples"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("devices") as batch:
        batch.add_column(sa.Column("open_udp_ports", sa.Text(), nullable=True))
        batch.add_column(sa.Column("quick_udp_scan_at", sa.DateTime(), nullable=True))
        batch.add_column(sa.Column("full_udp_scan_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("devices") as batch:
        batch.drop_column("full_udp_scan_at")
        batch.drop_column("quick_udp_scan_at")
        batch.drop_column("open_udp_ports")
