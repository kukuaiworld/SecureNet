"""Add device_baselines table for shared multi-replica host behavioural state.

Revision ID: 0003_device_baselines
Revises: 0002_indexes
Create Date: 2026-12-31
"""
from alembic import op
import sqlalchemy as sa

revision = "0003_device_baselines"
down_revision = "0002_indexes"
branch_labels = None
depends_on = None


def upgrade():
    inspector = sa.inspect(op.get_bind())
    if "device_baselines" not in inspector.get_table_names():
        op.create_table(
            "device_baselines",
            sa.Column("device_id", sa.String(), primary_key=True),
            sa.Column("version", sa.String(), nullable=False),
            sa.Column("state", sa.String(), nullable=False),
            sa.Column("sample_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("confidence", sa.Float(), nullable=False, server_default="0"),
            sa.Column("last_obs_ts", sa.Float(), nullable=True),
            sa.Column("updated_ts", sa.Float(), nullable=False),
            sa.Column("risk_score", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("classification", sa.String(), nullable=False, server_default="Normal"),
            sa.Column("baseline_json", sa.JSON(), nullable=False),
            sa.Column("assessment_json", sa.JSON(), nullable=True),
            sa.Column("cooldown_json", sa.JSON(), nullable=True),
        )
        op.create_index("ix_device_baselines_updated_ts", "device_baselines", ["updated_ts"])


def downgrade():
    inspector = sa.inspect(op.get_bind())
    if "device_baselines" in inspector.get_table_names():
        op.drop_index("ix_device_baselines_updated_ts", table_name="device_baselines")
        op.drop_table("device_baselines")
