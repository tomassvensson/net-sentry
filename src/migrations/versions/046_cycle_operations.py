"""Store anonymous phase timings and counter snapshots with each scan."""

import sqlalchemy as sa
from alembic import op

revision = "046_cycle_operations"
down_revision = "045_window_bounds"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("scan_samples", sa.Column("operations", sa.JSON(), nullable=True))


def downgrade() -> None:
    op.drop_column("scan_samples", "operations")
