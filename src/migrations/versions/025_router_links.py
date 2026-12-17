"""Store router Ethernet states and Wi-Fi client connection details.

Revision ID: 025_router_links
Revises: 024_router_health
"""

import sqlalchemy as sa
from alembic import op

revision = "025_router_links"
down_revision = "024_router_health"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("line_samples") as batch:
        batch.add_column(sa.Column("ethernet_ports", sa.JSON(none_as_null=True), nullable=True))
        batch.add_column(sa.Column("wifi_sample_count", sa.Integer(), nullable=True))
    with op.batch_alter_table("wifi_samples") as batch:
        batch.add_column(sa.Column("ssid", sa.String(64), nullable=True))
        batch.add_column(sa.Column("connected_seconds", sa.Integer(), nullable=True))
        batch.create_index("ix_wifi_samples_router_at", ["router", "at"])


def downgrade() -> None:
    with op.batch_alter_table("wifi_samples") as batch:
        batch.drop_index("ix_wifi_samples_router_at")
        batch.drop_column("connected_seconds")
        batch.drop_column("ssid")
    with op.batch_alter_table("line_samples") as batch:
        batch.drop_column("ethernet_ports")
        batch.drop_column("wifi_sample_count")
