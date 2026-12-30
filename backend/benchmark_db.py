"""Reproducible synthetic SQLite & PostgreSQL query/index benchmark (Task 04B).

Usage:
  python benchmark_db.py --url sqlite:///path/to/bench.db --events 10000 --label before
  python benchmark_db.py --url postgresql+psycopg://... --events 50000 --label before --explain

Only run against disposable test databases; this script populates synthetic rows.
"""
import argparse
import json
import math
import os
import random
import time
from pathlib import Path

from sqlalchemy import create_engine, text

import db as app_db


def pct(vals, p):
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, math.ceil((p / 100.0) * len(s)) - 1))
    return round(s[idx], 3)


def seed_dataset(engine, n_events: int):
    rng = random.Random(42)
    now_ts = 1_800_000_000.0
    start_ts = now_ts - 86400 * 7
    n_actors = max(20, n_events // 50)
    n_sessions = max(40, n_events // 20)
    n_incidents = max(20, n_events // 25)
    n_audit = max(100, n_events // 5)
    n_pending = min(500, max(10, n_events // 20))
    n_failed = min(25, max(5, n_events // 200))
    n_tokens = 250
    n_devices = 5
    n_receipts = 200

    with engine.begin() as c:
        # Clear any prior rows for deterministic repeated seeding in disposable DBs
        for tbl in (
            "delivery_receipts", "device_pairings", "devices", "rate_events", "rate_limits",
            "labels", "jobs", "incidents", "events", "audit", "tokens", "worker_health", "model_bytes", "models", "users",
        ):
            c.execute(text(f'DELETE FROM "{tbl}"'))

        c.execute(app_db.users.insert(), [
            {"id": r, "password": "bench-placeholder-hash"} for r in ("viewer", "analyst", "admin")
        ])
        c.execute(app_db.models.insert(), [
            {"id": f"m{i}", "ts": start_ts + i * 100, "state": "active" if i == 4 else "retired", "metrics": {}, "digest": "0" * 64}
            for i in range(5)
        ])
        c.execute(app_db.heartbeat.insert(), [
            {"id": f"w-{i}", "ts": now_ts - i * 2} for i in range(3)
        ])
        c.execute(app_db.tokens.insert(), [
            {"id": f"tok-{i}", "who": ("viewer", "analyst", "admin")[i % 3],
             "expires": now_ts - 3600 + (i * 15) if i < 200 else now_ts + 3600 + i}
            for i in range(n_tokens)
        ])
        c.execute(app_db.devices.insert(), [
            {"id": f"{i:012x}", "label": f"PC-{i}", "status": "paired", "key_version": 1,
             "paired_by": "admin", "paired_origin": "http://127.0.0.1:8000", "paired_ts": start_ts,
             "last_seen_ts": now_ts, "last_sync_ts": now_ts, "pending_count": 0, "retry_count": 0,
             "failed_count": 0, "queue_capacity": 5000, "security_log": 0, "defender_log": 1,
             "token_hash": None, "session_expires_ts": None}
            for i in range(n_devices)
        ])
        c.execute(app_db.delivery_receipts.insert(), [
            {"id": f"rc-{i}", "device_id": f"{i % n_devices:012x}", "ts": start_ts + i * 50,
             "accepted_count": 5, "duplicate_count": 0, "failed_count": 0, "status": "accepted"}
            for i in range(n_receipts)
        ])

        chunk = []
        event_ids_for_jobs = []
        for i in range(n_events):
            ts = start_ts + (86400 * 7) * (i / max(1, n_events))
            source = "windows" if i % 25 == 0 else ("console" if i % 40 == 0 else "gateway")
            kind = ("snapshot" if i % 50 == 0 else "flow") if source == "windows" else ("access" if i % 3 else "login_failed")
            actor = f"actor-{i % n_actors}"
            sess = f"sess-{i % n_sessions}"
            eid = f"ev-{i}"
            chunk.append({
                "id": eid, "source": source, "external": f"ext-{i}", "actor": actor,
                "context": {"layer": "host" if source == "windows" else "api", "object_id": f"obj-{i % 50}"},
                "ts": ts, "kind": kind, "ip": f"192.0.2.{(i % 200) + 1}", "size": rng.randint(0, 5000),
                "target": f"res/{i % 100}", "authorized": 1, "sensitive": 0, "session": sess,
                "features": {"events": 1}, "score": rng.randint(5, 95), "version": "m4",
            })
            if len(event_ids_for_jobs) < (n_pending + n_failed) and i >= n_events - (n_pending + n_failed):
                event_ids_for_jobs.append(eid)
            if len(chunk) >= 2000:
                c.execute(app_db.events.insert(), chunk)
                chunk = []
        if chunk:
            c.execute(app_db.events.insert(), chunk)

        jobs_rows = [
            {"id": f"job-{i}", "event": eid, "created": now_ts - (len(event_ids_for_jobs) - i),
             "attempts": 5 if i < n_failed else (i % 3), "error": "Err" if i < n_failed else None}
            for i, eid in enumerate(event_ids_for_jobs)
        ]
        if jobs_rows:
            c.execute(app_db.jobs.insert(), jobs_rows)

        inc_rows = []
        for i in range(n_incidents):
            inc_rows.append({
                "id": f"inc-{i}", "session": f"sess-{i}", "actor": f"actor-{i % n_actors}",
                "source": "gateway", "ts": start_ts + (86400 * 7) * (i / max(1, n_incidents)),
                "score": 65 + (i % 36), "title": "Synthetic alert",
                "status": ("open", "flagged", "inconclusive", "malicious", "benign")[i % 5],
                "evidence": {"event_ids": [f"ev-{i}"], "signals": {"Synthetic": 75}},
                "features": {"events": 3}, "version": "m4",
            })
        for j in range(0, len(inc_rows), 1000):
            c.execute(app_db.cases.insert(), inc_rows[j:j + 1000])

        aud_rows = []
        for i in range(n_audit):
            action = ("flagged", "login_failed", "alert", "escalation", "access")[i % 5]
            aud_rows.append({
                "id": f"aud-{i}", "ts": start_ts + (86400 * 7) * (i / max(1, n_audit)),
                "who": ("viewer", "analyst", "admin", "worker")[i % 4],
                "action": action, "target": f"inc-{i % n_incidents}", "note": "bench",
            })
        for j in range(0, len(aud_rows), 2000):
            c.execute(app_db.audit.insert(), aud_rows[j:j + 2000])

    if engine.dialect.name == "postgresql":
        with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as c:
            c.execute(text("ANALYZE"))
    else:
        with engine.begin() as c:
            c.execute(text("ANALYZE"))

    return {
        "now_ts": now_ts,
        "hist_start": now_ts - 6 * 3600,
        "target_actor": "actor-7",
        "target_session": "sess-7",
        "target_incident": "inc-7",
    }


def db_sizes(engine, sqlite_path=None):
    with engine.connect() as c:
        if c.dialect.name == "postgresql":
            total_b = c.execute(text("SELECT pg_database_size(current_database())")).scalar_one()
            idx_b = c.execute(text(
                "SELECT COALESCE(SUM(pg_indexes_size(c.oid)), 0) FROM pg_class c "
                "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relkind = 'r'"
            )).scalar_one()
            return {"db_bytes": int(total_b), "index_bytes": int(idx_b)}
        size = Path(sqlite_path).stat().st_size if sqlite_path and Path(sqlite_path).exists() else 0
        return {"db_bytes": size, "index_bytes": None}


def run_benchmark(url: str, n_events: int, label: str, runs: int = 15, do_explain: bool = False):
    is_sqlite = url.startswith("sqlite:")
    sqlite_path = url.replace("sqlite:///", "", 1) if is_sqlite else None
    engine = create_engine(url, pool_pre_ping=True, hide_parameters=True)
    try:
        meta_ctx = seed_dataset(engine, n_events)
        now_ts = meta_ctx["now_ts"]
        h_start = meta_ctx["hist_start"]
        t_actor = meta_ctx["target_actor"]
        t_sess = meta_ctx["target_session"]
        t_inc = meta_ctx["target_incident"]

        queries = [
            ("dash_histogram",
             "SELECT floor((ts - :s) / 900.0) AS b, count(*) FROM events WHERE ts BETWEEN :s AND :e GROUP BY b",
             {"s": h_start, "e": now_ts}),
            ("dash_stream",
             "SELECT id, actor, kind, ts, score, source, target, ip, context, session FROM events ORDER BY ts DESC LIMIT 100",
             {}),
            ("dash_sensors",
             "SELECT ts, kind, context, features FROM events WHERE source = 'windows' AND kind IN ('flow', 'snapshot') ORDER BY ts DESC LIMIT 20",
             {}),
            ("dash_sessions",
             "SELECT session, min(ts), max(ts), count(*), max(score) FROM events WHERE session IS NOT NULL GROUP BY session ORDER BY max(ts) DESC LIMIT 100",
             {}),
            ("dash_incidents",
             "SELECT * FROM incidents ORDER BY ts DESC LIMIT 500",
             {}),
            ("dash_audit",
             "SELECT * FROM audit ORDER BY ts DESC LIMIT 100",
             {}),
            ("incident_history",
             "SELECT * FROM audit WHERE target = :t ORDER BY ts LIMIT 100",
             {"t": t_inc}),
            ("flag_rate_count",
             "SELECT count(*) FROM audit WHERE who = 'viewer' AND action = 'flagged' AND ts > :c",
             {"c": now_ts - 60}),
            ("session_detail",
             "SELECT * FROM events WHERE session = :s ORDER BY ts DESC, external DESC LIMIT 500",
             {"s": t_sess}),
            ("worker_corr",
             "SELECT * FROM events WHERE actor = :a AND source = 'gateway' AND ts BETWEEN :s AND :e ORDER BY ts, external",
             {"a": t_actor, "s": now_ts - 7200, "e": now_ts}),
            ("worker_claim",
             "SELECT id, event FROM jobs WHERE attempts < 5 ORDER BY created LIMIT 1",
             {}),
            ("token_cleanup_scan",
             "SELECT id FROM tokens WHERE expires <= :c",
             {"c": now_ts}),
            ("active_model",
             "SELECT id FROM models WHERE state = 'active'",
             {}),
            ("worker_health",
             "SELECT id, ts FROM worker_health ORDER BY ts DESC LIMIT 20",
             {}),
        ]

        results = {}
        plans = {}
        with engine.connect() as c:
            for name, sql, params in queries:
                stmt = text(sql)
                # Warm-up
                c.execute(stmt, params).all()
                times = []
                for _ in range(runs):
                    t0 = time.perf_counter()
                    c.execute(stmt, params).all()
                    times.append((time.perf_counter() - t0) * 1000.0)
                results[name] = {
                    "p50_ms": pct(times, 50),
                    "p95_ms": pct(times, 95),
                    "p99_ms": pct(times, 99),
                }
                if do_explain:
                    exp_sql = f"EXPLAIN (ANALYZE, BUFFERS) {sql}" if c.dialect.name == "postgresql" else f"EXPLAIN QUERY PLAN {sql}"
                    plans[name] = [str(tuple(r)) for r in c.execute(text(exp_sql), params).all()]

        # Ingestion write overhead (500 single-row event + job transactions)
        write_n = 500
        t0 = time.perf_counter()
        with engine.begin() as c:
            for i in range(write_n):
                eid = f"wb-{label}-{i}"
                c.execute(app_db.events.insert().values(
                    id=eid, source="gateway", external=eid, actor=f"wact-{i % 20}",
                    context={"layer": "api"}, ts=now_ts + i * 0.001, kind="access",
                    ip="192.0.2.1", size=100, target="res/1", authorized=1, sensitive=0,
                    session=f"ws-{i % 20}", features=None, score=None, version=None,
                ))
                c.execute(app_db.jobs.insert().values(id=f"wj-{label}-{i}", event=eid, created=now_ts + i * 0.001, attempts=0))
        write_s = time.perf_counter() - t0
        sizes = db_sizes(engine, sqlite_path)
        out = {
            "label": label,
            "dialect": engine.dialect.name,
            "events": n_events,
            "runs": runs,
            "queries": results,
            "write_500_eps": round(write_n / write_s, 1),
            "write_500_s": round(write_s, 3),
            **sizes,
        }
        if do_explain:
            out["plans"] = plans
        print(json.dumps(out, indent=2))
    finally:
        engine.dispose()


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--url", required=True)
    p.add_argument("--events", type=int, default=10000)
    p.add_argument("--label", default="run")
    p.add_argument("--runs", type=int, default=15)
    p.add_argument("--explain", action="store_true")
    args = p.parse_args()
    run_benchmark(args.url, args.events, args.label, args.runs, args.explain)
