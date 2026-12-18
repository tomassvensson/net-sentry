"""Remember per device whether Bluetooth inspection is allowed."""

import sqlalchemy as sa
from alembic import op

revision = "034_inspection_allowed"
down_revision = "033_preferences"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("devices", sa.Column("inspection_allowed", sa.Boolean(), nullable=True))


def downgrade() -> None:
    op.drop_column("devices", "inspection_allowed")
