"""Mark temporary presence watches without changing existing subscriptions."""

import sqlalchemy as sa
from alembic import op

revision = "047_temporary_watches"
down_revision = "046_cycle_operations"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("presence_watches", sa.Column("automatic_until", sa.DateTime(), nullable=True))


def downgrade() -> None:
    # Never turn an expiring notification into an indefinite subscription.
    op.execute("DELETE FROM presence_watches WHERE automatic_until IS NOT NULL")
    op.drop_column("presence_watches", "automatic_until")
