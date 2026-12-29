"""Live PostgreSQL schema, revision, constraint, index, privilege, and latency verification (Task 04A/04B)."""
import os
import sys
import time
from sqlalchemy import create_engine, inspect, text

EXPECTED_TABLES = {
    "events", "jobs", "incidents", "audit", "labels", "models", "model_bytes",
    "tokens", "users", "worker_health", "rate_limits", "rate_events",
    "devices", "device_pairings", "delivery_receipts",
}

EXPECTED_INDEXES = {
    "jobs": {"ix_jobs_pending_created"},
    "incidents": {"ix_incidents_ts"},
    "audit": {"ix_audit_ts", "ix_audit_target_ts", "ix_audit_action_ts"},
    "tokens": {"ix_tokens_expires"},
    "events": {"ix_events_actor", "ix_events_ts", "ix_events_source_actor_ts",
               "ix_events_windows_sensors_ts", "ix_events_session_ts_ext"},
}


def verify_database(db_url):
    os.environ.setdefault("DATABASE_URL", db_url)
    import migrate
    engine = create_engine(db_url, pool_pre_ping=True, hide_parameters=True, connect_args={"connect_timeout": 10})
    try:
        with engine.connect() as c:
            if c.dialect.name != "postgresql":
                raise SystemExit(f"Expected postgresql dialect, got {c.dialect.name}")
            ver = c.execute(text("SHOW server_version")).scalar_one()
            insp = inspect(c)
            tables = set(insp.get_table_names(schema="public"))
            missing = sorted(EXPECTED_TABLES - tables)
            if missing:
                raise SystemExit(f"Missing expected tables: {missing}")

            schema_rev = migrate.get_current_revision(c)
            head_rev = migrate.get_head_revision()
            pending_revs = migrate.get_pending_revisions(c)
            assert schema_rev == head_rev and not pending_revs, (
                f"Schema revision mismatch: current={schema_rev} head={head_rev} pending={pending_revs}"
            )

            counts = {}
            pk_info = {}
            fk_info = {}
            uq_info = {}
            idx_info = {}
            for tbl in sorted(EXPECTED_TABLES):
                counts[tbl] = c.execute(text(f'SELECT COUNT(*) FROM "{tbl}"')).scalar_one()
                pk_info[tbl] = insp.get_pk_constraint(tbl, schema="public").get("constrained_columns", [])
                fk_info[tbl] = [fk["constrained_columns"] for fk in insp.get_foreign_keys(tbl, schema="public")]
                uq_info[tbl] = [u["column_names"] for u in insp.get_unique_constraints(tbl, schema="public")]
                idx_info[tbl] = [i["name"] for i in insp.get_indexes(tbl, schema="public")]

            assert pk_info["events"] == ["id"]
            assert ["source", "external"] in uq_info["events"]
            assert ["session"] in uq_info["incidents"]
            assert ["event"] in uq_info["jobs"]
            assert ["incident"] in uq_info["labels"]
            assert ["code_hash"] in uq_info["device_pairings"]
            assert ["event"] in fk_info["jobs"]
            assert ["incident"] in fk_info["labels"]
            assert ["id"] in fk_info["model_bytes"]
            assert ["device_id"] in fk_info["delivery_receipts"]
            for tbl, req_idx in EXPECTED_INDEXES.items():
                missing_idx = sorted(req_idx - set(idx_info[tbl]))
                assert not missing_idx, f"Table {tbl} missing expected indexes: {missing_idx}"
            assert "ix_events_session" not in idx_info["events"], "Redundant ix_events_session still present"

            role = c.execute(text(
                "SELECT current_user, r.rolsuper, r.rolcreatedb, r.rolcreaterole, "
                "has_schema_privilege(current_user, 'public', 'CREATE') "
                "FROM pg_roles r WHERE r.rolname = current_user"
            )).one()
            conns = c.execute(text(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()"
            )).scalar_one()
            active_models = c.execute(text("SELECT count(*) FROM models WHERE state='active'")).scalar_one()
            hb_rows = c.execute(text("SELECT id, ts FROM worker_health")).all()
            pending = c.execute(text("SELECT count(*) FROM jobs WHERE attempts < 5")).scalar_one()
            failed = c.execute(text("SELECT count(*) FROM jobs WHERE attempts >= 5")).scalar_one()

            # Measure in-session SQL query latency (no docker exec spawn overhead)
            latencies = {}
            for name, stmt in (
                ("select_1", "SELECT 1"),
                ("count_events", "SELECT COUNT(*) FROM events"),
                ("actor_lookup", "SELECT id, score FROM events WHERE actor = 'probe.none' LIMIT 20"),
            ):
                times = []
                for _ in range(10):
                    t0 = time.perf_counter()
                    c.execute(text(stmt)).all()
                    times.append((time.perf_counter() - t0) * 1000)
                times.sort()
                latencies[name] = {"p50_ms": round(times[4], 3), "p95_ms": round(times[9], 3)}

            print(f"PASS: PostgreSQL {ver} | tables={len(tables)} | revision={schema_rev} | pending_migrations={len(pending_revs)} | active_models={active_models} | hb_rows={len(hb_rows)}")
            print(f"ROLE: user={role[0]} super={role[1]} createdb={role[2]} createrole={role[3]} public_create={role[4]} | active_conns={conns}")
            print(f"JOBS: pending={pending} failed={failed}")
            print(f"COUNTS: {counts}")
            print(f"SQL_LATENCY: {latencies}")
    finally:
        engine.dispose()


if __name__ == "__main__":
    url = os.getenv("SENTINEL_PG_URL") or os.getenv("DATABASE_URL")
    if not url:
        raise SystemExit("Set SENTINEL_PG_URL or DATABASE_URL")
    verify_database(url)
