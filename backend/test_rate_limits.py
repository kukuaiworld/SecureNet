"""Comprehensive tests for Task 03B rate limiting, resource protection, and API stability."""
import os
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _run_isolated(script, env_extra=None):
    env = {
        k: v for k, v in os.environ.items()
        if k not in ("SECURENET_HOSTED", "VERCEL", "DEMO", "HTTPS", "TRUSTED_PROXIES")
        and not k.startswith(("RATE_", "MAX_", "REQUEST_BODY_"))
    }
    if env_extra:
        env.update(env_extra)
    result = subprocess.run(
        [sys.executable, "-B", "-c", textwrap.dedent(script)],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=90,
    )
    assert result.returncode == 0, f"STDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}"
    return result.stdout


def _base_env(tmp_path, **extra):
    env = {
        "DATABASE_URL": "sqlite:///" + (tmp_path / "rl.db").as_posix(),
        "MODEL_DIR": str(tmp_path / "models"),
        "DEMO": "1",
        "SOURCE_KEY": "r" * 32,
        "ADMIN_PASSWORD": "admin-rl-password-123",
        "ANALYST_PASSWORD": "analyst-rl-password-123",
        "VIEWER_PASSWORD": "viewer-rl-password-123",
    }
    env.update(extra)
    return env


def test_login_limits_backoff_recovery_isolation_and_trusted_proxy():
    with tempfile.TemporaryDirectory() as tmp:
        _run_isolated(
            """
            import os, time
            from unittest.mock import patch
            from fastapi.testclient import TestClient
            from sqlalchemy import func, select
            import api, db

            clock = [time.time()]
            with patch.object(api, "now", side_effect=lambda: clock[0]), TestClient(api.app, client=("198.51.100.10", 5000)) as client:
                def post_login(c, role, pw, headers=None):
                    pre = c.get("/api/csrf").json()["csrf"]
                    return c.post("/api/login", json={"role": role, "password": pw},
                                  headers={"X-CSRF-Token": pre, **(headers or {})})
                def do_logout(c, login_resp):
                    c.post("/api/logout", headers={"X-CSRF-Token": login_resp.json()["csrf"]})

                # 1. Normal login succeeds
                r_ok = post_login(client, "viewer", os.environ["VIEWER_PASSWORD"])
                assert r_ok.status_code == 200
                do_logout(client, r_ok)

                # 2. Failed login backoff triggers after 5 failures without calling Argon2 during cooldown
                for _ in range(5):
                    r = post_login(client, "admin", "bad-password-value")
                    assert r.status_code == 401
                with patch.object(api.passwords, "verify", side_effect=AssertionError("Argon2 should not run during backoff")):
                    r_blk = post_login(client, "admin", os.environ["ADMIN_PASSWORD"])
                    assert r_blk.status_code == 429
                    ra = int(r_blk.headers["Retry-After"])
                    assert 1 <= ra <= 300
                    assert "bad-password-value" not in r_blk.text

                # 3. Independent client IP (via trusted proxy) is NOT locked out of shared admin role
                # Use a second client whose peer is trusted 10.0.0.1 forwarding 203.0.113.77
                with TestClient(api.app, client=("10.0.0.1", 5001)) as other:
                    r_other = post_login(
                        other, "admin", os.environ["ADMIN_PASSWORD"],
                        headers={"X-Forwarded-For": "192.0.2.99, 203.0.113.77"},
                    )
                    assert r_other.status_code == 200

                # Untrusted client spoofing X-Forwarded-For stays blocked
                r_spoof = post_login(
                    client, "admin", os.environ["ADMIN_PASSWORD"],
                    headers={"X-Forwarded-For": "203.0.113.88"},
                )
                assert r_spoof.status_code == 429

                # 4. Cooldown expires -> legitimate login succeeds and clears failure bucket
                clock[0] += ra + 1
                r_rec = post_login(client, "admin", os.environ["ADMIN_PASSWORD"])
                assert r_rec.status_code == 200
                do_logout(client, r_rec)

                # 5. Per-IP login request cap blocks pre-Argon2 at limit=20
                clock[0] += 400
                with patch.object(api.passwords, "verify", return_value=True):
                    for _ in range(20):
                        assert post_login(client, "viewer", "any").status_code == 200
                    r_ip = post_login(client, "viewer", "any")
                    assert r_ip.status_code == 429
                    assert int(r_ip.headers["Retry-After"]) >= 1

                # 6. Privacy check: rate_events holds zero secrets or raw IPs, separate from ML labels
                with db.engine.connect() as c:
                    logs = c.execute(select(db.rate_events)).all()
                    assert len(logs) >= 1
                    for row in logs:
                        assert "198.51.100.10" not in row.client_ref
                        assert "bad-password-value" not in str(row)
                        assert os.environ["SOURCE_KEY"] not in str(row)
                    assert c.scalar(select(func.count()).select_from(db.labels)) == 0
                    assert c.scalar(select(func.count()).select_from(db.events).where(db.events.c.kind == "login_failed")) == 0
            db.engine.dispose()
            """,
            env_extra=_base_env(Path(tmp), DEMO="0", TRUSTED_PROXIES="10.0.0.0/8"),
        )


def test_events_windows_dashboard_payload_limits_and_dedup():
    with tempfile.TemporaryDirectory() as tmp:
        _run_isolated(
            """
            import json, os, time
            from unittest.mock import patch
            from fastapi.testclient import TestClient
            from sqlalchemy import func, select
            import api, db, worker

            clock = [time.time()]
            key = os.environ["SOURCE_KEY"]
            good = {"X-Source-Key": key}
            with patch.object(api, "now", side_effect=lambda: clock[0]), TestClient(api.app, client=("198.51.100.20", 6000)) as client:
                # Unauthorized requests return 403 and do NOT consume valid source quota
                for _ in range(10):
                    assert client.post("/api/events", json={}, headers={"X-Source-Key": "wrong"}).status_code == 403

                evt = {
                    "external": "rl-evt-0",
                    "actor": "rl.user",
                    "ts": "2025-05-01T00:00:00Z",
                    "kind": "access",
                    "ip": "192.0.2.1",
                    "target": "doc/a",
                }
                for i in range(5):
                    assert client.post("/api/events", json={**evt, "external": f"rl-evt-{i}"}, headers=good).status_code == 202
                r_lim = client.post("/api/events", json={**evt, "external": "rl-evt-over"}, headers=good)
                assert r_lim.status_code == 429 and int(r_lim.headers["Retry-After"]) >= 1

                # Wait for window reset -> retry with existing external ID is deduplicated (duplicate=True)
                clock[0] += 61
                r_dup = client.post("/api/events", json={**evt, "external": "rl-evt-0"}, headers=good)
                assert r_dup.status_code == 202 and r_dup.json()["duplicate"] is True

                # Oversized request rejected with 413 during streaming read (chunked body, no Content-Length)
                oversized = json.dumps({**evt, "external": "rl-big", "target": "x" * 2048}).encode()
                r_big = client.post(
                    "/api/events",
                    content=iter([oversized[:128], oversized[128:]]),
                    headers={**good, "Content-Type": "application/json"},
                )
                assert r_big.status_code == 413

                # Windows batch limit and oversized batch rejection
                pre_w = client.get("/api/csrf").json()["csrf"]
                rl_login = client.post("/api/login", json={"role": "admin", "password": os.environ["ADMIN_PASSWORD"]},
                                       headers={"X-CSRF-Token": pre_w})
                assert rl_login.status_code == 200
                client.headers["X-CSRF-Token"] = rl_login.json()["csrf"]
                sample = {
                    "external": "win-rl-1",
                    "actor": "host.pc1",
                    "ts": "2025-05-01T00:00:00Z",
                    "kind": "snapshot",
                    "ip": "127.0.0.1",
                    "context": {"layer": "host", "device": "pc1", "client": "sentinel-windows"},
                }
                assert client.post("/api/windows", json=[{**sample, "external": f"wb-{i}"} for i in range(21)]).status_code == 422
                clock[0] += 61
                assert client.post("/api/windows", json=[sample]).status_code == 202
                assert client.post("/api/windows", json=[{**sample, "external": "win-rl-2"}]).status_code == 202
                r_wlim = client.post("/api/windows", json=[{**sample, "external": "win-rl-3"}])
                assert r_wlim.status_code == 429 and int(r_wlim.headers["Retry-After"]) >= 1

                # Normal dashboard polling (24+ req/min = 2.5s cadence) succeeds cleanly
                for _ in range(30):
                    assert client.get("/api/dashboard").status_code == 200

                # Worker processes accepted events cleanly with zero failures
                while worker.step():
                    pass
                with db.engine.connect() as c:
                    assert c.scalar(select(func.count()).select_from(db.jobs)) == 0
                    assert c.scalar(select(func.count()).select_from(db.events).where(db.events.c.external == "rl-evt-0")) == 1

                # Queue backpressure returns 503 + Retry-After for new events while allowing idempotent retries
                with patch.object(api, "MAX_PENDING_JOBS", 0):
                    clock[0] += 61
                    r_retry = client.post("/api/events", json={**evt, "external": "rl-evt-0"}, headers=good)
                    assert r_retry.status_code == 202 and r_retry.json()["duplicate"] is True
                    r_bp = client.post("/api/events", json={**evt, "external": "rl-evt-bp"}, headers=good)
                    assert r_bp.status_code == 503 and int(r_bp.headers["Retry-After"]) >= 1
            db.engine.dispose()
            """,
            env_extra=_base_env(
                Path(tmp),
                DEMO="0",
                RATE_EVENTS_LIMIT="5",
                RATE_WINDOWS_LIMIT="2",
                MAX_BODY_BYTES_EVENT="512",
            ),
        )


def test_concurrency_cleanup_bounded_storage_and_db_failure():
    with tempfile.TemporaryDirectory() as tmp:
        _run_isolated(
            """
            import os
            from concurrent.futures import ThreadPoolExecutor
            from unittest.mock import patch
            from fastapi.testclient import TestClient
            from sqlalchemy import func, select
            from sqlalchemy.exc import OperationalError
            import api, db

            with TestClient(api.app) as client:
                pre_c = client.get("/api/csrf").json()["csrf"]
                rc = client.post("/api/login", json={"role": "admin", "password": os.environ["ADMIN_PASSWORD"]},
                                 headers={"X-CSRF-Token": pre_c})
                assert rc.status_code == 200
                client.headers["X-CSRF-Token"] = rc.json()["csrf"]

                # 1. Concurrent limiter enforcement: exactly 5 succeed out of 15 concurrent requests
                def hit(_):
                    return client.get("/api/benchmark").status_code
                with ThreadPoolExecutor(6) as pool:
                    codes = list(pool.map(hit, range(15)))
                assert codes.count(200) == 5, codes
                assert codes.count(429) == 10, codes

                # 2. Bounded storage & expired record cleanup
                stamp = db.now()
                with db.engine.begin() as c:
                    for i in range(40):
                        c.execute(db.rate_limits.insert().values(
                            id=f"old-{i}", category="test", window_start=stamp - 200,
                            hits=1, blocked_until=0.0, expires=stamp - 10 if i < 15 else stamp + 100 + i,
                        ))
                    api._cleanup_rate_tables(c, stamp, force=True)
                    remaining = c.scalar(select(func.count()).select_from(db.rate_limits))
                    assert remaining <= api.RATE_MAX_BUCKETS
                    assert c.scalar(select(func.count()).select_from(db.rate_limits).where(db.rate_limits.c.id.like("old-%"), db.rate_limits.c.expires <= stamp)) == 0

                # 3. Rate-limiter storage failure fails closed with 503 + Retry-After (no secret leak)
                with patch.object(api.engine, "begin", side_effect=OperationalError("stmt", {}, Exception("db-secret"))):
                    r_fail = client.get("/api/dashboard")
                    assert r_fail.status_code == 503
                    assert int(r_fail.headers["Retry-After"]) >= 1
                    assert "db-secret" not in r_fail.text

                # 4. Bounded concurrency semaphore on /api/train returns 503 when saturated
                assert api._train_semaphore.acquire(blocking=False)
                try:
                    r_busy = client.post("/api/train")
                    assert r_busy.status_code == 503 and int(r_busy.headers["Retry-After"]) >= 1
                finally:
                    api._train_semaphore.release()

                # 5. Config validation rejects invalid limits on startup
                import pytest
                with patch.dict(os.environ, RATE_LOGIN_IP_LIMIT="0"):
                    with pytest.raises(RuntimeError):
                        api._env_int("RATE_LOGIN_IP_LIMIT", 20, 1, 10000)
                with patch.dict(os.environ, RATE_LOGIN_IP_LIMIT="not-a-number"):
                    with pytest.raises(RuntimeError):
                        api._env_int("RATE_LOGIN_IP_LIMIT", 20, 1, 10000)
            db.engine.dispose()
            """,
            env_extra=_base_env(
                Path(tmp),
                DEMO="0",
                RATE_BENCHMARK_LIMIT="5",
                RATE_MAX_BUCKETS="20",
                RATE_MAX_REJECTION_ROWS="20",
            ),
        )


def test_collector_backoff_recovery_and_hosted_compatibility():
    with tempfile.TemporaryDirectory() as tmp:
        _run_isolated(
            """
            import os
            from unittest.mock import patch
            import sqlalchemy as sa
            from sqlalchemy.pool import StaticPool
            from fastapi.testclient import TestClient

            eng = sa.create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
            with patch("sqlalchemy.create_engine", return_value=eng):
                import api, db

            # 1. Hosted mode compatibility: 429 + Retry-After + generic 422 + no secret leak
            with TestClient(api.app, base_url="https://test.invalid") as client:
                key = os.environ["SOURCE_KEY"]
                r = client.post("/api/events", json={}, headers={"X-Source-Key": key})
                assert r.status_code == 422 and r.json() == {"detail": "Invalid request"}
                for _ in range(2):
                    assert client.post("/api/events", json={"external": "h", "ts": "bad"}, headers={"X-Source-Key": key}).status_code == 422
                r_429 = client.post("/api/events", json={}, headers={"X-Source-Key": key})
                assert r_429.status_code == 429 and int(r_429.headers["Retry-After"]) >= 1
                assert key not in r_429.text
            db.engine.dispose()
            """,
            env_extra={
                "SECURENET_HOSTED": "1",
                "DEMO": "0",
                "DATABASE_URL": "postgresql://db.invalid/test?sslmode=verify-full",
                "SOURCE_KEY": "0123456789abcdef" * 3 + "fedcba9876543210",
                "MODEL_SIGNING_KEY": "0123456789abcdef" * 3 + "fedcba9876543211",
                "ADMIN_PASSWORD": "0123456789abcdef" * 3 + "fedcba9876543212",
                "ANALYST_PASSWORD": "0123456789abcdef" * 3 + "fedcba9876543213",
                "VIEWER_PASSWORD": "0123456789abcdef" * 3 + "fedcba9876543214",
                "RATE_EVENTS_LIMIT": "3",
            },
        )
        # Verify agent.py retains event IDs on 429, honors Retry-After, and recovers cleanly on subsequent 202
        _run_isolated(
            """
            import tempfile, time
            from pathlib import Path
            import httpx
            import agent

            with tempfile.TemporaryDirectory() as tmp:
                q = agent.EventQueue(Path(tmp) / "agent.db", max_size=50)
                try:
                    t0 = time.time()
                    agent.emit(q, "a" * 12, "snapshot", "host", "Windows processes",
                               external="keep-ext-1", stamp=t0, processes=10, started=1)
                    sent = []
                    req = httpx.Request("POST", "http://127.0.0.1:8000/api/events")
                    responses = [
                        httpx.Response(429, headers={"Retry-After": "2"}, request=req),
                        httpx.Response(202, json={"id": "ok", "duplicate": False}, request=req),
                    ]
                    class FakeClient:
                        def post(self, path, json):
                            sent.append(json["external"])
                            return responses.pop(0)
                    delay = agent.flush_direct(FakeClient(), q, now_ts=t0)
                    assert delay >= 2.0
                    assert q.stats()["pending_count"] == 1
                    assert q.due_batch(limit=10, now_ts=t0 + 0.5) == []
                    delay2 = agent.flush_direct(FakeClient(), q, now_ts=t0 + delay + 0.1)
                    assert delay2 == 0.0
                    assert q.stats()["pending_count"] == 0
                    assert q.stats()["acked_count"] == 1
                    assert sent == ["keep-ext-1", "keep-ext-1"]
                finally:
                    q.close()
            """
        )
