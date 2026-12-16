"""Store router firmware, WAN type, and resource samples.

Revision ID: 024_router_health
Revises: 023_router_history
"""

import sqlalchemy as sa
from alembic import op

revision = "024_router_health"
down_revision = "023_router_history"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("line_samples") as batch:
        batch.add_column(sa.Column("firmware", sa.String(120), nullable=True))
        batch.add_column(sa.Column("wan_type", sa.String(32), nullable=True))
        batch.add_column(sa.Column("cpu_percent", sa.Float(), nullable=True))
        batch.add_column(sa.Column("memory_percent", sa.Float(), nullable=True))
        batch.add_column(sa.Column("mesh_online", sa.Integer(), nullable=True))
        batch.add_column(sa.Column("mesh_total", sa.Integer(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("line_samples") as batch:
        for column in ("mesh_total", "mesh_online", "memory_percent", "cpu_percent", "wan_type", "firmware"):
            batch.drop_column(column)
