"""Last observations by source and decoded Bluetooth advertisement metadata."""

import sqlalchemy as sa
from alembic import op

revision = "027_device_observations"
down_revision = "026_probe_signal"
branch_labels = None
depends_on = None


def upgrade() -> None:
    for name in ("observations", "ble_metadata"):
        op.add_column("devices", sa.Column(name, sa.JSON(none_as_null=True), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("devices") as batch:
        batch.drop_column("ble_metadata")
        batch.drop_column("observations")
