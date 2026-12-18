"""Named filters of the device table, one of them optionally the default.

Revision ID: 029_saved_filters
Revises: 028_ping_samples
"""

import sqlalchemy as sa
from alembic import op

revision = "029_saved_filters"
down_revision = "028_ping_samples"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "saved_filters",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("name", sa.String(80), nullable=False, unique=True),
        sa.Column("query", sa.Text(), nullable=False),
        sa.Column("is_default", sa.Boolean(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(), nullable=False, server_default=sa.func.now()),
    )


def downgrade() -> None:
    op.drop_table("saved_filters")
