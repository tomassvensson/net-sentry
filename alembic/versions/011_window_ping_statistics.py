"""Store aggregated ping results for each visibility window.

Revision ID: 011_window_ping_statistics
Revises: 010_ping_statistics
"""

import sqlalchemy as sa

from alembic import op

revision = "011_window_ping_statistics"
down_revision = "010_ping_statistics"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Leave historical windows without measurements unmeasured."""
    op.add_column("visibility_windows", sa.Column("ping_attempts", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("visibility_windows", sa.Column("ping_replies", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("visibility_windows", sa.Column("ping_statistics_started_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    """Remove window-specific ping statistics."""
    op.drop_column("visibility_windows", "ping_statistics_started_at")
    op.drop_column("visibility_windows", "ping_replies")
    op.drop_column("visibility_windows", "ping_attempts")
