"""Live PostgreSQL schema, constraint, privilege, and latency verification (Task 04A)."""
import os
import sys
import time
from sqlalchemy import create_engine, inspect, text

EXPECTED_TABLES = {
    "events", "jobs", "incidents", "audit", "labels", "models", "model_bytes",
    "tokens", "users", "worker_health", "rate_limits", "rate_events",
    "devices", "device_pairings", "delivery_receipts",
}


def verify_database(db_url):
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

            role = c.execute(text(
                "SELECT current_user, r.rolsuper, r.rolcreatedb, r.rolcreaterole "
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

            print(f"PASS: PostgreSQL {ver} | tables={len(tables)} | active_models={active_models} | hb_rows={len(hb_rows)}")
            print(f"ROLE: user={role[0]} super={role[1]} createdb={role[2]} createrole={role[3]} | active_conns={conns}")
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
