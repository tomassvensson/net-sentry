"""What answered on each open TCP port (banners, product versions, TLS certificates)."""

import sqlalchemy as sa
from alembic import op

revision = "039_service_info"
down_revision = "038_udp_ports"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("devices") as batch:
        batch.add_column(sa.Column("service_info", sa.JSON(none_as_null=True), nullable=True))
        batch.add_column(sa.Column("services_probed_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("devices") as batch:
        batch.drop_column("services_probed_at")
        batch.drop_column("service_info")
