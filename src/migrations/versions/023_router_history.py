"""History from the router: line, Wi-Fi, traffic and traffic prioritization.

Revision ID: 023_router_history
Revises: 022_event_alerts
"""

import sqlalchemy as sa
from alembic import op

revision = "023_router_history"
down_revision = "022_event_alerts"
branch_labels = None
depends_on = None

_LINE_INTEGERS = (
    "rate_down_kbit",
    "rate_up_kbit",
    "rate_max_down_kbit",
    "rate_max_up_kbit",
    "retrains",
    "uptime",
    "connection_uptime",
)
_LINE_BIG = (
    "crc_errors",
    "crc_exchange",
    "fec_errors",
    "errored_seconds",
    "used_down_bps",
    "used_up_bps",
    "prio_realtime_bps",
    "prio_high_bps",
    "prio_default_bps",
    "prio_low_bps",
)
_LINE_FLOATS = ("margin_down_db", "margin_up_db", "attenuation_down_db", "attenuation_up_db")


def upgrade() -> None:
    """Create the history tables."""
    op.create_table(
        "line_samples",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("router", sa.String(128), nullable=False),
        sa.Column("at", sa.DateTime(), nullable=False),
        sa.Column("online", sa.Boolean(), nullable=True),
        sa.Column("dsl_up", sa.Boolean(), nullable=True),
        *(sa.Column(name, sa.Integer(), nullable=True) for name in _LINE_INTEGERS),
        *(sa.Column(name, sa.BigInteger(), nullable=True) for name in _LINE_BIG),
        *(sa.Column(name, sa.Float(), nullable=True) for name in _LINE_FLOATS),
    )
    op.create_index("ix_line_samples_router_at", "line_samples", ["router", "at"])
    op.create_table(
        "wifi_samples",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("mac_address", sa.String(17), nullable=False),
        sa.Column("router", sa.String(128), nullable=False),
        sa.Column("at", sa.DateTime(), nullable=False),
        sa.Column("signal_dbm", sa.Integer(), nullable=True),
        sa.Column("strength_percent", sa.Integer(), nullable=True),
        sa.Column("band", sa.String(32), nullable=True),
        sa.Column("speed_down_kbit", sa.Integer(), nullable=True),
        sa.Column("speed_up_kbit", sa.Integer(), nullable=True),
        sa.Column("via", sa.String(80), nullable=True),
    )
    op.create_index("ix_wifi_samples_mac_address_at", "wifi_samples", ["mac_address", "at"])
    op.create_index("ix_wifi_samples_at", "wifi_samples", ["at"])
    op.create_table(
        "traffic_counters",
        sa.Column("router", sa.String(128), primary_key=True),
        sa.Column("subject", sa.String(17), primary_key=True),
        sa.Column("name", sa.String(80), nullable=True),
        sa.Column("down_bytes", sa.BigInteger(), nullable=False),
        sa.Column("up_bytes", sa.BigInteger(), nullable=False),
        sa.Column("at", sa.DateTime(), nullable=False),
    )
    op.create_table(
        "traffic_hours",
        sa.Column("router", sa.String(128), primary_key=True),
        sa.Column("subject", sa.String(17), primary_key=True),
        sa.Column("hour", sa.DateTime(), primary_key=True),
        sa.Column("down_bytes", sa.BigInteger(), nullable=False),
        sa.Column("up_bytes", sa.BigInteger(), nullable=False),
    )
    op.create_index("ix_traffic_hours_subject_hour", "traffic_hours", ["subject", "hour"])
    op.create_index("ix_traffic_hours_hour", "traffic_hours", ["hour"])
    op.create_table(
        "priority_periods",
        sa.Column("router", sa.String(128), primary_key=True),
        sa.Column("mac_address", sa.String(17), primary_key=True),
        sa.Column("kind", sa.String(8), primary_key=True),
        sa.Column("start", sa.DateTime(), primary_key=True),
        sa.Column("end", sa.DateTime(), nullable=True),
        sa.Column("name", sa.String(80), nullable=True),
    )
    op.create_index("ix_priority_periods_router_end", "priority_periods", ["router", "end"])


def downgrade() -> None:
    """Drop the history tables."""
    for table in ("priority_periods", "traffic_hours", "traffic_counters", "wifi_samples", "line_samples"):
        op.drop_table(table)
