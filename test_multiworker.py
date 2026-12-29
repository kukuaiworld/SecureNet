"""Multi-worker PostgreSQL SKIP LOCKED, advisory lock, retry, and per-worker heartbeat tests (Task 04A / 04A.1).

Runs only when SENTINEL_PG_URL (or SENTINEL_PG_MW_URL) points to a live disposable PostgreSQL database.
"""
import os
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent
PG_URL = os.getenv("SENTINEL_PG_MW_URL") or os.getenv("SENTINEL_PG_URL", "")


@pytest.mark.skipif(not PG_URL, reason="SENTINEL_PG_URL not configured")
def test_postgresql_multiworker_locking_retries_and_individual_heartbeats():
    with tempfile.TemporaryDirectory() as tmp:
        env = {
            k: v for k, v in os.environ.items()
            if k not in ("SECURENET_HOSTED", "VERCEL", "HTTPS", "TRUSTED_PROXIES", "TRUSTED_ORIGINS")
            and not k.startswith(("RATE_", "MAX_", "REQUEST_BODY_", "INCIDENT_VIEW_"))
        }
        env.update({
            "DATABASE_URL": PG_URL,
            "MODEL_DIR": str(Path(tmp) / "models"),
            "DEMO": "0",
            "SOURCE_KEY": "m" * 32,
            "ADMIN_PASSWORD": "admin-mw-test-password-1",
            "ANALYST_PASSWORD": "analyst-mw-test-password-1",
            "VIEWER_PASSWORD": "viewer-mw-test-password-1",
        })
        script = textwrap.dedent("""
            import time, uuid
            from concurrent.futures import ThreadPoolExecutor
            from datetime import datetime, timezone
            from unittest.mock import patch
            from fastapi.testclient import TestClient
            from sqlalchemy import select, func
            import api, db, worker

            assert db.engine.dialect.name == "postgresql"
            tag = uuid.uuid4().hex[:8]
            src_hdr = {"X-Source-Key": "m" * 32}

            with TestClient(api.app, base_url="http://127.0.0.1:8000") as client:
                # 1. Enqueue 40 shuffled events across 4 actors (each -> 1 incident score 90)
                base_ts = time.time() - 20
                payloads = []
                for a in range(4):
                    actor = f"mwtest.{tag}.{a}"
                    sess = f"mw-s-{tag}-{a}"
                    for j in range(10):
                        kind = "login_failed" if j < 3 else ("login_success" if j == 3 else "access")
                        payloads.append({
                            "external": f"mw-{tag}-{a}-{j}",
                            "actor": actor,
                            "ip": f"192.0.2.{a+10}",
                            "ts": datetime.fromtimestamp(base_ts + j, timezone.utc).isoformat(),
                            "kind": kind,
                            "target": f"doc/{j}",
                            "authorized": True,
                            "sensitive": False,
                            "context": {"session_id": sess, "layer": "api"},
                        })
                payloads.reverse()
                for item in payloads:
                    assert client.post("/api/events", headers=src_hdr, json=item).status_code == 202

                # 2. Drain concurrently across 4 distinct worker IDs (SKIP LOCKED + advisory locks + individual heartbeats)
                def drain_worker(idx):
                    wid = f"pg-w{idx}-{tag}"
                    worked = 0
                    while worker.step(worker_id=wid):
                        worked += 1
                    return worked

                with ThreadPoolExecutor(4) as pool:
                    counts = list(pool.map(drain_worker, range(4)))
                assert sum(counts) == 40, counts

                with db.engine.connect() as c:
                    inc = c.execute(select(db.cases).where(db.cases.c.actor.like(f"mwtest.{tag}.%"))).all()
                    assert len(inc) == 4, len(inc)
                    assert {r.score for r in inc} == {90}, [r.score for r in inc]
                    hb_ids = {r.id for r in c.execute(select(db.heartbeat)).all()}
                    for idx in range(4):
                        assert f"pg-w{idx}-{tag}" in hb_ids, hb_ids

                # 3. Stale worker detection, recovery, pruning, and clean removal
                stale_id = f"pg-stale-{tag}"
                t_now = time.time()
                worker.record_heartbeat(worker_id=stale_id, stamp=t_now - 30, force=True)
                h = client.get("/health").json()["worker"]
                assert h["ok"] is True and h["stale_workers"] >= 1 and h["active_workers"] >= 4
                # Trigger stale audit detection from an active worker
                worker.record_heartbeat(worker_id=f"pg-w0-{tag}", stamp=t_now, force=True)
                with db.engine.connect() as c:
                    stale_logged = c.scalar(select(func.count()).select_from(db.audit).where(
                        db.audit.c.action == "worker_stale", db.audit.c.target == stale_id))
                    assert stale_logged == 1
                # Recover stale worker and confirm worker_recovered audit
                worker.record_heartbeat(worker_id=stale_id, stamp=t_now + 1, force=True)
                with db.engine.connect() as c:
                    rec_logged = c.scalar(select(func.count()).select_from(db.audit).where(
                        db.audit.c.action == "worker_recovered", db.audit.c.target == stale_id))
                    assert rec_logged == 1
                # Clean shutdown removal
                worker.remove_heartbeat(stale_id)
                with db.engine.connect() as c:
                    assert c.scalar(select(db.heartbeat.c.id).where(db.heartbeat.c.id == stale_id)) is None

                # 4. Rollback + 5-attempt dead-letter handling on poison event without blocking sibling
                good_ext = f"mw-good-{tag}"
                bad_ext = f"mw-bad-{tag}"
                for ext in (bad_ext, good_ext):
                    assert client.post("/api/events", headers=src_hdr, json={
                        "external": ext, "actor": f"mwfail.{tag}", "ip": "192.0.2.99",
                        "ts": datetime.fromtimestamp(base_ts + 15, timezone.utc).isoformat(),
                        "kind": "access", "target": "doc/x",
                    }).status_code == 202
                with db.engine.connect() as c:
                    bad_id = c.scalar(select(db.events.c.id).where(db.events.c.external == bad_ext))
                    good_id = c.scalar(select(db.events.c.id).where(db.events.c.external == good_ext))

                orig_process = worker.process
                def flaky_process(conn, event_id):
                    if event_id == bad_id:
                        raise RuntimeError("injected")
                    return orig_process(conn, event_id)

                with patch.object(worker, "process", side_effect=flaky_process):
                    for _ in range(10):
                        if not worker.step(worker_id=f"pg-w0-{tag}"):
                            break

                with db.engine.connect() as c:
                    good_score = c.scalar(select(db.events.c.score).where(db.events.c.id == good_id))
                    bad_job = c.execute(select(db.jobs).where(db.jobs.c.event == bad_id)).first()
                    fail_audit = c.scalar(select(func.count()).select_from(db.audit).where(
                        db.audit.c.action == "failed", db.audit.c.target == bad_id))
                    assert good_score is not None
                    assert bad_job is not None and bad_job.attempts == 5
                    assert fail_audit == 1
            db.engine.dispose()
            print("PG_MULTIWORKER_OK", counts)
        """)
        proc = subprocess.run(
            [sys.executable, "-B", "-c", script],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert proc.returncode == 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
