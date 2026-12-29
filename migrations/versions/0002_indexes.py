"""Add query-plan-verified performance indexes and replace redundant ix_events_session.

Revision ID: 0002_indexes
Revises: 0001_baseline
Create Date: 2026-12-29
"""
from alembic import op
import sqlalchemy as sa

revision = "0002_indexes"
down_revision = "0001_baseline"
branch_labels = None
depends_on = None


def _existing_indexes(table_name):
    return {ix["name"] for ix in sa.inspect(op.get_bind()).get_indexes(table_name)}


def _create_if_missing(name, table_name, columns, **kw):
    if name not in _existing_indexes(table_name):
        op.create_index(name, table_name, columns, **kw)


def _drop_if_present(name, table_name):
    if name in _existing_indexes(table_name):
        op.drop_index(name, table_name=table_name)


def upgrade():
    # Partial index for worker pending job claiming (eliminates Seq Scan + top-N sort on jobs)
    _create_if_missing(
        "ix_jobs_pending_created",
        "jobs",
        ["created"],
        postgresql_where=sa.text("attempts < 5"),
        sqlite_where=sa.text("attempts < 5"),
    )
    # Dashboard newest incidents / audit ordering
    _create_if_missing("ix_incidents_ts", "incidents", ["ts"])
    _create_if_missing("ix_audit_ts", "audit", ["ts"])
    # Incident detail audit history lookup
    _create_if_missing("ix_audit_target_ts", "audit", ["target", "ts"])
    # Rate-cap & stale-worker audit lookups (flagged, login_failed, worker_stale)
    _create_if_missing("ix_audit_action_ts", "audit", ["action", "ts"])
    # Expired session token cleanup on login
    _create_if_missing("ix_tokens_expires", "tokens", ["expires"])
    # Worker correlation window + console incident-view cooldown lookup
    _create_if_missing("ix_events_source_actor_ts", "events", ["source", "actor", "ts", "external"])
    # Partial index for dashboard Windows sensor history (avoids filtering non-Windows events)
    _create_if_missing(
        "ix_events_windows_sensors_ts",
        "events",
        ["ts"],
        postgresql_where=sa.text("source = 'windows' AND kind IN ('flow', 'snapshot')"),
        sqlite_where=sa.text("source = 'windows' AND kind IN ('flow', 'snapshot')"),
    )
    # Composite index covers session detail ordering AND leftmost prefix session lookups
    _create_if_missing("ix_events_session_ts_ext", "events", ["session", "ts", "external"])
    _drop_if_present("ix_events_session", "events")


def downgrade():
    _create_if_missing("ix_events_session", "events", ["session"])
    for name, tbl in (
        ("ix_events_session_ts_ext", "events"),
        ("ix_events_windows_sensors_ts", "events"),
        ("ix_events_source_actor_ts", "events"),
        ("ix_tokens_expires", "tokens"),
        ("ix_audit_action_ts", "audit"),
        ("ix_audit_target_ts", "audit"),
        ("ix_audit_ts", "audit"),
        ("ix_incidents_ts", "incidents"),
        ("ix_jobs_pending_created", "jobs"),
    ):
        _drop_if_present(name, tbl)
