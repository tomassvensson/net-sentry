"""Wi-Fi standards, security and features of each client reading.

Revision ID: 036_wifi_traits
Revises: 035_dsl_error_counters
"""

import sqlalchemy as sa
from alembic import op

revision = "036_wifi_traits"
down_revision = "035_dsl_error_counters"
branch_labels = None
depends_on = None

_COLUMNS = (
    ("standards", sa.String(24)),
    ("security", sa.String(24)),
    ("width_mhz", sa.Integer()),
    ("streams", sa.Integer()),
    ("features", sa.String(32)),
)


def upgrade() -> None:
    with op.batch_alter_table("wifi_samples") as batch:
        for name, kind in _COLUMNS:
            batch.add_column(sa.Column(name, kind, nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("wifi_samples") as batch:
        for name, _ in reversed(_COLUMNS):
            batch.drop_column(name)
