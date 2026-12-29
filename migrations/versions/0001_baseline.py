"""Initial 15-table Sentinel IDS baseline schema (matches Task 04A.1).

Revision ID: 0001_baseline
Revises:
Create Date: 2026-12-29
"""
from alembic import op
import sqlalchemy as sa

revision = "0001_baseline"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "events",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("source", sa.String()),
        sa.Column("external", sa.String()),
        sa.Column("actor", sa.String()),
        sa.Column("context", sa.JSON()),
        sa.Column("ts", sa.Float()),
        sa.Column("kind", sa.String()),
        sa.Column("ip", sa.String()),
        sa.Column("size", sa.Integer()),
        sa.Column("target", sa.String()),
        sa.Column("authorized", sa.Integer()),
        sa.Column("sensitive", sa.Integer()),
        sa.Column("session", sa.String()),
        sa.Column("features", sa.JSON()),
        sa.Column("score", sa.Integer()),
        sa.Column("version", sa.String()),
        sa.UniqueConstraint("source", "external", name="uq_events_source_external"),
    )
    op.create_index("ix_events_actor", "events", ["actor"])
    op.create_index("ix_events_ts", "events", ["ts"])
    op.create_index("ix_events_session", "events", ["session"])

    op.create_table(
        "jobs",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("event", sa.String(), sa.ForeignKey("events.id"), unique=True),
        sa.Column("created", sa.Float()),
        sa.Column("attempts", sa.Integer()),
        sa.Column("error", sa.String()),
    )

    op.create_table(
        "incidents",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("session", sa.String(), unique=True),
        sa.Column("actor", sa.String()),
        sa.Column("source", sa.String()),
        sa.Column("ts", sa.Float()),
        sa.Column("score", sa.Integer()),
        sa.Column("title", sa.String()),
        sa.Column("status", sa.String()),
        sa.Column("evidence", sa.JSON()),
        sa.Column("features", sa.JSON()),
        sa.Column("version", sa.String()),
    )

    op.create_table(
        "audit",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("ts", sa.Float()),
        sa.Column("who", sa.String()),
        sa.Column("action", sa.String()),
        sa.Column("target", sa.String()),
        sa.Column("note", sa.String()),
    )

    op.create_table(
        "labels",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("incident", sa.String(), sa.ForeignKey("incidents.id"), unique=True),
        sa.Column("features", sa.JSON()),
        sa.Column("verdict", sa.String()),
        sa.Column("ts", sa.Float()),
    )

    op.create_table(
        "models",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("ts", sa.Float()),
        sa.Column("state", sa.String()),
        sa.Column("metrics", sa.JSON()),
        sa.Column("digest", sa.String()),
    )

    op.create_table(
        "tokens",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("who", sa.String()),
        sa.Column("expires", sa.Float()),
    )

    op.create_table(
        "model_bytes",
        sa.Column("id", sa.String(), sa.ForeignKey("models.id"), primary_key=True),
        sa.Column("payload", sa.LargeBinary(), nullable=False),
    )

    op.create_table(
        "users",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("password", sa.String()),
    )

    op.create_table(
        "worker_health",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("ts", sa.Float()),
    )

    op.create_table(
        "rate_limits",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("category", sa.String(), nullable=False),
        sa.Column("window_start", sa.Float(), nullable=False),
        sa.Column("hits", sa.Integer(), nullable=False),
        sa.Column("blocked_until", sa.Float(), nullable=False),
        sa.Column("expires", sa.Float(), nullable=False),
    )
    op.create_index("ix_rate_limits_category", "rate_limits", ["category"])
    op.create_index("ix_rate_limits_expires", "rate_limits", ["expires"])

    op.create_table(
        "rate_events",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("ts", sa.Float(), nullable=False),
        sa.Column("endpoint", sa.String(), nullable=False),
        sa.Column("category", sa.String(), nullable=False),
        sa.Column("client_ref", sa.String(), nullable=False),
        sa.Column("reason", sa.String(), nullable=False),
        sa.Column("retry_after", sa.Integer(), nullable=False),
        sa.Column("count", sa.Integer(), nullable=False),
        sa.Column("expires", sa.Float(), nullable=False),
    )
    op.create_index("ix_rate_events_ts", "rate_events", ["ts"])
    op.create_index("ix_rate_events_expires", "rate_events", ["expires"])

    op.create_table(
        "device_pairings",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("code_hash", sa.String(), unique=True, nullable=False),
        sa.Column("created_by", sa.String(), nullable=False),
        sa.Column("created_ts", sa.Float(), nullable=False),
        sa.Column("expires_ts", sa.Float(), nullable=False),
        sa.Column("used_ts", sa.Float(), nullable=True),
        sa.Column("device_id", sa.String(), nullable=True),
    )
    op.create_index("ix_device_pairings_expires_ts", "device_pairings", ["expires_ts"])

    op.create_table(
        "devices",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("label", sa.String(), nullable=False),
        sa.Column("status", sa.String(), nullable=False),
        sa.Column("key_version", sa.Integer(), nullable=False),
        sa.Column("paired_by", sa.String(), nullable=False),
        sa.Column("paired_origin", sa.String(), nullable=False),
        sa.Column("paired_ts", sa.Float(), nullable=False),
        sa.Column("last_seen_ts", sa.Float(), nullable=True),
        sa.Column("last_sync_ts", sa.Float(), nullable=True),
        sa.Column("pending_count", sa.Integer(), nullable=False),
        sa.Column("retry_count", sa.Integer(), nullable=False),
        sa.Column("failed_count", sa.Integer(), nullable=False),
        sa.Column("queue_capacity", sa.Integer(), nullable=False),
        sa.Column("security_log", sa.Integer(), nullable=False),
        sa.Column("defender_log", sa.Integer(), nullable=False),
        sa.Column("token_hash", sa.String(), nullable=True),
        sa.Column("session_expires_ts", sa.Float(), nullable=True),
    )

    op.create_table(
        "delivery_receipts",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("device_id", sa.String(), sa.ForeignKey("devices.id"), nullable=False),
        sa.Column("ts", sa.Float(), nullable=False),
        sa.Column("accepted_count", sa.Integer(), nullable=False),
        sa.Column("duplicate_count", sa.Integer(), nullable=False),
        sa.Column("failed_count", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(), nullable=False),
    )
    op.create_index("ix_delivery_receipts_device_id", "delivery_receipts", ["device_id"])
    op.create_index("ix_delivery_receipts_ts", "delivery_receipts", ["ts"])


def downgrade():
    raise RuntimeError("Automatic destructive downgrade of baseline schema is disabled.")
