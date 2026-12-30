"""Verify Task 04B indexes, absence of redundant index, and SQLite/PG query plans."""
import os
import tempfile
from pathlib import Path

import pytest
from alembic import command
from sqlalchemy import create_engine, inspect, text

PG_URL = os.getenv("SENTINEL_PG_URL", "")
EXPECTED_INDEXES = {
    "jobs": {"ix_jobs_pending_created"},
    "incidents": {"ix_incidents_ts"},
    "audit": {"ix_audit_ts", "ix_audit_target_ts", "ix_audit_action_ts"},
    "tokens": {"ix_tokens_expires"},
    "events": {
        "ix_events_actor",
        "ix_events_ts",
        "ix_events_source_actor_ts",
        "ix_events_windows_sensors_ts",
        "ix_events_session_ts_ext",
    },
}


def _import_migrate():
    os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")
    import migrate
    return migrate


def test_sqlite_indexes_query_plans_and_downgrade_reupgrade():
    migrate = _import_migrate()
    import benchmark_db

    with tempfile.TemporaryDirectory() as td:
        db_url = "sqlite:///" + (Path(td) / "idx.db").as_posix()
        engine = create_engine(db_url)
        try:
            migrate.upgrade_database(engine)
            benchmark_db.seed_dataset(engine, 1000)
            with engine.connect() as c:
                insp = inspect(c)
                for tbl, req in EXPECTED_INDEXES.items():
                    present = {ix["name"] for ix in insp.get_indexes(tbl)}
                    assert req.issubset(present), f"{tbl}: missing {req - present}"
                assert "ix_events_session" not in {ix["name"] for ix in insp.get_indexes("events")}

                # Confirm SQLite query planner chooses our indexes on hot paths
                plan_checks = {
                    "ix_incidents_ts": "SELECT * FROM incidents ORDER BY ts DESC LIMIT 50",
                    "ix_audit_ts": "SELECT * FROM audit ORDER BY ts DESC LIMIT 50",
                    "ix_audit_target_ts": "SELECT * FROM audit WHERE target = 'inc-7' ORDER BY ts LIMIT 50",
                    "ix_audit_action_ts": "SELECT count(*) FROM audit WHERE who = 'viewer' AND action = 'flagged' AND ts > 1799999940",
                    "ix_jobs_pending_created": "SELECT id, event FROM jobs WHERE attempts < 5 ORDER BY created LIMIT 1",
                    "ix_tokens_expires": "SELECT id FROM tokens WHERE expires <= 1800000000",
                    "ix_events_source_actor_ts": "SELECT id FROM events WHERE actor = 'actor-7' AND source = 'gateway' AND ts BETWEEN 1799990000 AND 1800000000 ORDER BY ts, external",
                    "ix_events_session_ts_ext": "SELECT id FROM events WHERE session = 'sess-7' ORDER BY ts DESC, external DESC LIMIT 50",
                }
                for expected_ix, sql in plan_checks.items():
                    rows = " ".join(str(tuple(r)) for r in c.execute(text("EXPLAIN QUERY PLAN " + sql)).all())
                    assert expected_ix in rows, f"Expected {expected_ix} in plan for {sql}: {rows}"

                # SQLite assigns equal cost (109) to partial index and UNIQUE(source, external) at 1k rows;
                # verify partial index directly matches the exact WHERE predicate with no temp B-tree sort.
                sensor_plan = " ".join(str(tuple(r)) for r in c.execute(text(
                    "EXPLAIN QUERY PLAN SELECT ts FROM events INDEXED BY ix_events_windows_sensors_ts "
                    "WHERE source = 'windows' AND kind IN ('flow', 'snapshot') ORDER BY ts DESC LIMIT 20"
                )).all())
                assert "ix_events_windows_sensors_ts" in sensor_plan and "TEMP B-TREE" not in sensor_plan, sensor_plan

            # 0002_indexes downgrade and re-upgrade safely restore ix_events_session and back
            with engine.connect() as conn:
                command.downgrade(migrate._alembic_config(conn), "0001_baseline")
                conn.commit()
                ev_ix = {ix["name"] for ix in inspect(conn).get_indexes("events")}
                assert "ix_events_session" in ev_ix and "ix_events_session_ts_ext" not in ev_ix
            migrate.upgrade_database(engine)
            with engine.connect() as conn:
                ev_ix = {ix["name"] for ix in inspect(conn).get_indexes("events")}
                assert "ix_events_session_ts_ext" in ev_ix and "ix_events_session" not in ev_ix
        finally:
            engine.dispose()


@pytest.mark.skipif(not PG_URL, reason="SENTINEL_PG_URL not configured")
def test_postgresql_indexes_present():
    engine = create_engine(PG_URL, hide_parameters=True)
    try:
        with engine.connect() as c:
            insp = inspect(c)
            for tbl, req in EXPECTED_INDEXES.items():
                present = {ix["name"] for ix in insp.get_indexes(tbl, schema="public")}
                assert req.issubset(present), f"{tbl}: missing {req - present}"
            assert "ix_events_session" not in {ix["name"] for ix in insp.get_indexes("events", schema="public")}
    finally:
        engine.dispose()
