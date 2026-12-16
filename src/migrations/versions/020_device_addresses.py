"""Store every IP address seen per device.

Revision ID: 020_device_addresses
Revises: 019_device_identity
"""

from datetime import UTC, datetime
from ipaddress import ip_address

import sqlalchemy as sa
from alembic import op

revision = "020_device_addresses"
down_revision = "019_device_identity"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Create the address table, starting from the one address each device had."""
    table = op.create_table(
        "device_addresses",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("mac_address", sa.String(17), nullable=False),
        sa.Column("address", sa.String(45), nullable=False),
        sa.Column("source", sa.String(10), nullable=False),
        sa.Column("first_seen", sa.DateTime(), nullable=False),
        sa.Column("last_seen", sa.DateTime(), nullable=False),
        sa.UniqueConstraint("mac_address", "address", name="uq_device_addresses_mac_address"),
    )
    op.create_index("ix_device_addresses_address", "device_addresses", ["address"])
    if op.get_context().as_sql:
        return  # offline SQL cannot read the rows to copy
    devices = sa.table(
        "devices",
        sa.column("mac_address", sa.String()),
        sa.column("ip_address", sa.String()),
        sa.column("updated_at", sa.DateTime()),
    )
    rows = []
    for mac, text, updated in op.get_bind().execute(sa.select(devices).where(devices.c.ip_address.is_not(None))):
        try:
            address = str(ip_address(text.partition("%")[0]))
        except ValueError:
            continue
        seen = updated or datetime.now(UTC).replace(tzinfo=None)
        rows.append({"mac_address": mac, "address": address, "source": "stored", "first_seen": seen, "last_seen": seen})
    if rows:
        op.bulk_insert(table, rows)


def downgrade() -> None:
    """Drop the address table."""
    op.drop_table("device_addresses")
