"""More of the DSL line's error counters: severely errored seconds and corrected errors at the exchange."""

import sqlalchemy as sa
from alembic import op

revision = "035_dsl_error_counters"
down_revision = "034_inspection_allowed"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("line_samples", sa.Column("severe_seconds", sa.BigInteger(), nullable=True))
    op.add_column("line_samples", sa.Column("fec_exchange", sa.BigInteger(), nullable=True))


def downgrade() -> None:
    op.drop_column("line_samples", "fec_exchange")
    op.drop_column("line_samples", "severe_seconds")
