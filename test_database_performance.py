"""Deterministic query-count, connection-count, and bound checks (Task 04B)."""
import os
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def test_dashboard_single_jobs_scan_bounded_results_and_single_conn_db_health():
    with tempfile.TemporaryDirectory() as td:
        db_url = "sqlite:///" + (Path(td) / "perf.db").as_posix()
        env = {
            k: v for k, v in os.environ.items()
            if k not in ("SECURENET_HOSTED", "VERCEL", "DEMO", "HTTPS", "TRUSTED_ORIGINS", "TRUSTED_PROXIES")
        }
        env.update({
            "DATABASE_URL": db_url,
            "MODEL_DIR": str(Path(td) / "models"),
            "SOURCE_KEY": "q" * 32,
            "ADMIN_PASSWORD": "admin-perf-password-1",
            "ANALYST_PASSWORD": "analyst-perf-password-1",
            "VIEWER_PASSWORD": "viewer-perf-password-1",
        })
        proc = subprocess.run(
            [sys.executable, "-B", "-c", textwrap.dedent("""
                import os
                from fastapi.testclient import TestClient
                from sqlalchemy import event
                import api, db

                with TestClient(api.app, base_url="http://127.0.0.1:8000") as client:
                    # Insert more than dashboard stream limit (100) and session limit (500)
                    with db.engine.begin() as c:
                        c.execute(db.events.insert(), [
                            {"id": f"pe-{i}", "source": "gateway", "external": f"px-{i}",
                             "actor": "alice", "context": {"layer": "api"}, "ts": 100.0 + i,
                             "kind": "access", "ip": "192.0.2.1", "size": 10, "target": "r",
                             "authorized": 1, "sensitive": 0, "session": "s-bulk",
                             "features": {}, "score": 10, "version": "m"}
                            for i in range(130)
                        ])

                    pre = client.get("/api/csrf").json()["csrf"]
                    lr = client.post("/api/login", json={"role": "admin", "password": os.environ["ADMIN_PASSWORD"]},
                                     headers={"X-CSRF-Token": pre, "Origin": "http://127.0.0.1:8000"})
                    assert lr.status_code == 200

                    sql_log = []
                    def capture(conn, cursor, statement, parameters, context, executemany):
                        sql_log.append(statement.lower())

                    event.listen(db.engine, "before_cursor_execute", capture)
                    try:
                        dr = client.get("/api/dashboard")
                        assert dr.status_code == 200
                        jobs_queries = [s for s in sql_log if "from jobs" in s]
                        assert len(jobs_queries) == 1, f"Expected 1 aggregated jobs query, got {len(jobs_queries)}: {jobs_queries}"
                        assert len(dr.json()["stream"]) <= api.MAX_DASHBOARD_STREAM

                        sr = client.get("/api/session", params={"key": "s-bulk"})
                        assert sr.status_code == 200
                        items = sr.json()
                        assert len(items) == 130
                        assert [x["ts"] for x in items] == sorted(x["ts"] for x in items)

                        # admin_db_health should not check out a nested second connection
                        orig_connect = db.engine.connect
                        stats = {"active": 0, "max": 0}
                        class TrackedConn:
                            def __init__(self, inner):
                                self._inner = inner
                            def __enter__(self):
                                stats["active"] += 1
                                stats["max"] = max(stats["max"], stats["active"])
                                return self._inner.__enter__()
                            def __exit__(self, *a):
                                stats["active"] -= 1
                                return self._inner.__exit__(*a)
                        db.engine.connect = lambda *a, **kw: TrackedConn(orig_connect(*a, **kw))
                        try:
                            assert client.get("/api/admin/db-health").status_code == 200
                        finally:
                            db.engine.connect = orig_connect
                        assert stats["max"] == 1, f"Expected max 1 concurrent connection in /api/admin/db-health, got {stats['max']}"
                    finally:
                        event.remove(db.engine, "before_cursor_execute", capture)
                db.engine.dispose()
                print("PERF_OK")
            """)],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert proc.returncode == 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
