"""History of what access points support and how busy they are (router radios and scanned networks)."""

import sqlalchemy as sa
from alembic import op

revision = "037_access_point_samples"
down_revision = "036_wifi_traits"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ap_samples",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("mac_address", sa.String(17), nullable=False),
        sa.Column("source", sa.String(8), nullable=False),
        sa.Column("at", sa.DateTime(), nullable=False),
        sa.Column("band", sa.String(8), nullable=True),
        sa.Column("channel", sa.Integer(), nullable=True),
        sa.Column("width_mhz", sa.Integer(), nullable=True),
        sa.Column("standards", sa.String(24), nullable=True),
        sa.Column("security", sa.String(24), nullable=True),
        sa.Column("features", sa.String(48), nullable=True),
        sa.Column("streams", sa.Integer(), nullable=True),
        sa.Column("signal_dbm", sa.Integer(), nullable=True),
        sa.Column("noise_dbm", sa.Integer(), nullable=True),
        sa.Column("utilization_percent", sa.Integer(), nullable=True),
        sa.Column("stations", sa.Integer(), nullable=True),
    )
    op.create_index("ix_ap_samples_at", "ap_samples", ["at"])
    op.create_index("ix_ap_samples_mac_address_at", "ap_samples", ["mac_address", "at"])


def downgrade() -> None:
    op.drop_index("ix_ap_samples_mac_address_at", table_name="ap_samples")
    op.drop_index("ix_ap_samples_at", table_name="ap_samples")
    op.drop_table("ap_samples")
