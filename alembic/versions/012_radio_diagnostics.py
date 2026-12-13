"""Persist aggregate radio captures and router-reported radar events.

Revision ID: 012_radio_diagnostics
Revises: 011_window_ping_statistics
"""

import sqlalchemy as sa

from alembic import op

revision = "012_radio_diagnostics"
down_revision = "011_window_ping_statistics"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Create summary/event tables without modifying device history."""
    op.create_table(
        "radio_captures",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("interface", sa.String(100), nullable=False),
        sa.Column("started_at", sa.DateTime(), nullable=False),
        sa.Column("completed_at", sa.DateTime(), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("frames", sa.Integer(), nullable=False),
        sa.Column("data_management_frames", sa.Integer(), nullable=False),
        sa.Column("retry_frames", sa.Integer(), nullable=False),
        sa.Column("flags_reported_frames", sa.Integer(), nullable=False),
        sa.Column("bad_fcs_frames", sa.Integer(), nullable=False),
        sa.Column("signal_samples", sa.Integer(), nullable=False),
        sa.Column("noise_samples", sa.Integer(), nullable=False),
        sa.Column("signal_avg_dbm", sa.Float(), nullable=True),
        sa.Column("noise_avg_dbm", sa.Float(), nullable=True),
        sa.Column("snr_avg_db", sa.Float(), nullable=True),
        sa.Column("frequencies_mhz", sa.String(200), nullable=True),
    )
    op.create_index("ix_radio_captures_started_at", "radio_captures", ["started_at"])
    op.create_table(
        "radio_events",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("event_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("source", sa.String(64), nullable=False),
        sa.Column("imported_at", sa.DateTime(), nullable=False),
        sa.Column("reported_time", sa.String(80), nullable=True),
        sa.Column("channel", sa.Integer(), nullable=True),
        sa.Column("message", sa.Text(), nullable=False),
    )
    op.create_index("ix_radio_events_imported_at", "radio_events", ["imported_at"])


def downgrade() -> None:
    """Remove radio diagnostics tables."""
    op.drop_table("radio_events")
    op.drop_table("radio_captures")
