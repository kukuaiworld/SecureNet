"""PostgreSQL integration, data integrity, and distributed rate-limit tests (Task 04A).

Runs only when SENTINEL_PG_URL points to a live disposable PostgreSQL database.
"""
import os
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent
PG_URL = os.getenv("SENTINEL_PG_URL", "")


def _run_pg(script, extra_env=None):
    env = {
        k: v for k, v in os.environ.items()
        if k not in ("SECURENET_HOSTED", "VERCEL", "HTTPS", "TRUSTED_PROXIES", "TRUSTED_ORIGINS")
        and not k.startswith(("RATE_", "MAX_", "REQUEST_BODY_", "INCIDENT_VIEW_"))
    }
    env["DATABASE_URL"] = PG_URL
    env["DEMO"] = "0"
    env["SOURCE_KEY"] = "p" * 32
    env["ADMIN_PASSWORD"] = "admin-pg-test-password-1"
    env["ANALYST_PASSWORD"] = "analyst-pg-test-password-1"
    env["VIEWER_PASSWORD"] = "viewer-pg-test-password-1"
    if extra_env:
        env.update(extra_env)
    proc = subprocess.run(
        [sys.executable, "-B", "-c", textwrap.dedent(script)],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    return proc.stdout


@pytest.mark.skipif(not PG_URL, reason="SENTINEL_PG_URL not configured")
def test_postgresql_schema_integrity_reviews_labels_models_and_devices():
    with tempfile.TemporaryDirectory() as tmp:
        _run_pg(
            """
            import time, uuid
            from concurrent.futures import ThreadPoolExecutor
            from datetime import datetime, timezone
            from fastapi.testclient import TestClient
            from sqlalchemy import select, func
            from sqlalchemy.exc import IntegrityError
            import api, db, worker

            assert db.engine.dialect.name == "postgresql"
            tag = uuid.uuid4().hex[:8]
            src_hdr = {"X-Source-Key": "p" * 32}

            with TestClient(api.app, base_url="http://127.0.0.1:8000") as client:
                # 1. Identical, conflicting, and concurrent event submissions
                base_ts = time.time() - 10
                evt = {
                    "external": f"pg-dup-{tag}",
                    "actor": f"pg.actor.{tag}",
                    "ip": "192.0.2.50",
                    "ts": datetime.fromtimestamp(base_ts, timezone.utc).isoformat(),
                    "kind": "login_failed",
                }
                with ThreadPoolExecutor(6) as pool:
                    res = list(pool.map(lambda _: client.post("/api/events", headers=src_hdr, json=evt), range(6)))
                assert all(r.status_code == 202 for r in res), [r.status_code for r in res]
                assert sum(r.json()["duplicate"] for r in res) == 5

                conflict = {**evt, "kind": "login_success"}
                assert client.post("/api/events", headers=src_hdr, json=conflict).status_code == 409

                # 2. Out-of-order events in one session -> single incident after worker runs
                sess = f"pg-sess-{tag}"
                batch = [
                    {"external": f"pg-s-{tag}-3", "actor": f"pg.seq.{tag}", "ip": "192.0.2.51",
                     "ts": datetime.fromtimestamp(base_ts + 3, timezone.utc).isoformat(),
                     "kind": "login_success", "context": {"session_id": sess, "layer": "application"}},
                    {"external": f"pg-s-{tag}-1", "actor": f"pg.seq.{tag}", "ip": "192.0.2.51",
                     "ts": datetime.fromtimestamp(base_ts + 1, timezone.utc).isoformat(),
                     "kind": "login_failed", "context": {"session_id": sess, "layer": "application"}},
                    {"external": f"pg-s-{tag}-0", "actor": f"pg.seq.{tag}", "ip": "192.0.2.51",
                     "ts": datetime.fromtimestamp(base_ts + 0, timezone.utc).isoformat(),
                     "kind": "login_failed", "context": {"session_id": sess, "layer": "application"}},
                    {"external": f"pg-s-{tag}-2", "actor": f"pg.seq.{tag}", "ip": "192.0.2.51",
                     "ts": datetime.fromtimestamp(base_ts + 2, timezone.utc).isoformat(),
                     "kind": "login_failed", "context": {"session_id": sess, "layer": "application"}},
                ]
                for item in batch:
                    assert client.post("/api/events", headers=src_hdr, json=item).status_code == 202
                while worker.step():
                    pass
                with db.engine.connect() as c:
                    inc_rows = c.execute(select(db.cases).where(db.cases.c.actor == f"pg.seq.{tag}")).all()
                    assert len(inc_rows) == 1
                    inc_id = inc_rows[0].id
                    # Duplicate job prevention (event's original job was drained above, so verify unique constraint on two inserts)
                    ev_id = c.scalar(select(db.events.c.id).where(db.events.c.external == f"pg-s-{tag}-0"))
                    try:
                        with db.engine.begin() as c2:
                            c2.execute(db.jobs.insert().values(event=ev_id))
                            c2.execute(db.jobs.insert().values(event=ev_id))
                        raise AssertionError("Duplicate job insert should fail")
                    except IntegrityError:
                        pass

                # 3. Concurrent analyst reviews -> exactly 1 succeeds, 1 returns 409; duplicate label blocked
                def login(role, pw):
                    pre = client.get("/api/csrf").json()["csrf"]
                    r = client.post("/api/login", json={"role": role, "password": pw},
                                    headers={"X-CSRF-Token": pre, "Origin": "http://127.0.0.1:8000"})
                    assert r.status_code == 200
                    return {"X-CSRF-Token": r.json()["csrf"], "Origin": "http://127.0.0.1:8000"}

                ahdr = login("analyst", "analyst-pg-test-password-1")
                with ThreadPoolExecutor(4) as pool:
                    r_rev = list(pool.map(
                        lambda _: client.post(f"/api/incidents/{inc_id}", headers=ahdr,
                                              json={"action": "malicious", "note": "Concurrent PG test"}),
                        range(4),
                    ))
                codes = sorted(r.status_code for r in r_rev)
                assert codes == [200, 409, 409, 409], codes
                with db.engine.connect() as c:
                    lbl_cnt = c.scalar(select(func.count()).select_from(db.labels).where(db.labels.c.incident == inc_id))
                    assert lbl_cnt == 1

                # 4. Device pairing & delivery acknowledgement persistence
                client.post("/api/logout", headers=ahdr)
                adm = login("admin", "admin-pg-test-password-1")
                dev_id = "c" * 12
                btok = "t" * 40
                pcode = client.post("/api/devices/pairing", headers=adm).json()["pairing_code"]
                cf = client.post("/api/devices/confirm", headers=adm, json={
                    "pairing_code": pcode, "device_id": dev_id, "label": "PG PC",
                    "bridge_token": btok, "paired_origin": "http://127.0.0.1:8000",
                }).json()
                assert "receipt_public_key" in cf and "receipt_key" not in cf
                up = client.post("/api/windows", headers=adm, json={
                    "device_id": dev_id, "bridge_token": btok,
                    "status": {"pending_count": 1, "queue_capacity": 100},
                    "events": [{
                        "external": f"pg-win-{tag}", "actor": f"host.{dev_id}", "ip": "127.0.0.1",
                        "target": "Windows processes", "ts": datetime.fromtimestamp(base_ts, timezone.utc).isoformat(),
                        "kind": "snapshot",
                        "context": {"device": dev_id, "client": "sentinel-windows", "layer": "host",
                                    "processes": 10, "started": 1, "security_log": False, "defender_log": True},
                    }],
                })
                assert up.status_code == 202 and up.json()["receipt"] is not None
                with db.engine.connect() as c:
                    rc_cnt = c.scalar(select(func.count()).select_from(db.delivery_receipts).where(db.delivery_receipts.c.device_id == dev_id))
                    assert rc_cnt >= 1

                # 5. Distributed atomic rate limiting across threads
                api.RATE_EVENTS_LIMIT = 5
                lim_key = f"pg-rl-{tag}"
                with ThreadPoolExecutor(12) as pool:
                    def hit(_):
                        try:
                            api.consume_limit("pg_test", lim_key, 5, 60, "/api/events", lim_key)
                            return 200
                        except api.HTTPException as exc:
                            return exc.status_code
                    outcomes = list(pool.map(hit, range(12)))
                assert outcomes.count(200) == 5 and outcomes.count(429) == 7, outcomes

                # 6. Model approval transaction consistency check (invalid transition returns 409 leaving active model unchanged)
                with db.engine.connect() as c:
                    active_before = db.active(c).id
                assert client.post(f"/api/models/{active_before}/approve", headers=adm).status_code == 409
                with db.engine.connect() as c:
                    assert db.active(c).id == active_before
            db.engine.dispose()
            print("PG_INTEGRATION_OK")
            """,
            extra_env={"MODEL_DIR": str(Path(tmp) / "models")},
        )
