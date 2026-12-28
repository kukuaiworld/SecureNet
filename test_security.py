"""Dedicated authentication, RBAC, transition, session, and proxy-IP security tests."""
import os
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _run_isolated(script, env_extra=None):
    env = {k: v for k, v in os.environ.items() if k not in ("SECURENET_HOSTED", "VERCEL", "DEMO", "HTTPS", "TRUSTED_PROXIES")}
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
        "DATABASE_URL": "sqlite:///" + (tmp_path / "sec.db").as_posix(),
        "MODEL_DIR": str(tmp_path / "models"),
        "DEMO": "1",
        "SOURCE_KEY": "s" * 32,
        "ADMIN_PASSWORD": "admin-test-password-123",
        "ANALYST_PASSWORD": "analyst-test-password-123",
        "VIEWER_PASSWORD": "viewer-test-password-123",
    }
    env.update(extra)
    return env


def test_ingestion_auth_before_body_validation_and_dedup():
    with tempfile.TemporaryDirectory() as tmp:
        _run_isolated(
            """
            import os
            from fastapi.testclient import TestClient
            from sqlalchemy import func, select
            import api, db, worker

            key = os.environ["SOURCE_KEY"]
            with TestClient(api.app, base_url="https://testserver") as client:
                def counts():
                    with db.engine.connect() as c:
                        return tuple(
                            c.scalar(select(func.count()).select_from(t))
                            for t in (db.events, db.jobs, db.cases, db.audit)
                        )
                while worker.step():
                    pass
                before = counts()

                # Missing and wrong keys fail with 403 even on malformed JSON or empty/invalid bodies
                for hdrs in ({}, {"X-Source-Key": ""}, {"X-Source-Key": "wrong-key"}):
                    r_bad_json = client.post("/api/events", content=b"{not-json", headers={**hdrs, "Content-Type": "application/json"})
                    assert r_bad_json.status_code == 403
                    assert key not in r_bad_json.text
                    r_empty = client.post("/api/events", json={}, headers=hdrs)
                    assert r_empty.status_code == 403
                    assert key not in r_empty.text
                    r_wrong_type = client.post("/api/events", json={"external": 123, "ts": "bad"}, headers=hdrs)
                    assert r_wrong_type.status_code == 403
                    assert key not in r_wrong_type.text
                assert counts() == before

                # Valid key with malformed JSON or invalid schema returns 422
                good_hdr = {"X-Source-Key": key}
                assert client.post("/api/events", content=b"{not-json", headers={**good_hdr, "Content-Type": "application/json"}).status_code == 422
                assert client.post("/api/events", json={}, headers=good_hdr).status_code == 422
                assert client.post("/api/events", json={"external": "x", "kind": "invalid"}, headers=good_hdr).status_code == 422
                assert counts() == before

                # Valid ingestion, idempotent retry, and conflict detection
                payload = {
                    "external": "sec-evt-1",
                    "actor": "sec.user",
                    "ts": "2025-05-01T00:00:00Z",
                    "kind": "access",
                    "ip": "192.0.2.10",
                    "authorized": False,
                    "target": "finance/secret.csv",
                }
                r1 = client.post("/api/events", json=payload, headers=good_hdr)
                assert r1.status_code == 202 and r1.json()["duplicate"] is False
                assert key not in r1.text
                r2 = client.post("/api/events", json=payload, headers=good_hdr)
                assert r2.status_code == 202 and r2.json()["duplicate"] is True and r2.json()["id"] == r1.json()["id"]
                r3 = client.post("/api/events", json={**payload, "actor": "other.user"}, headers=good_hdr)
                assert r3.status_code == 409

                # Verify /api/events worker processing still detects unauthorized access
                assert worker.step()
                with db.engine.connect() as c:
                    inc = c.execute(select(db.cases).where(db.cases.c.actor == "sec.user")).first()
                    assert inc is not None and inc.score >= 90
            db.engine.dispose()
            """,
            env_extra=_base_env(Path(tmp), DEMO="0"),
        )


def test_rbac_audit_confidentiality_and_incident_transitions():
    with tempfile.TemporaryDirectory() as tmp:
        _run_isolated(
            """
            import os
            from fastapi.testclient import TestClient
            from sqlalchemy import func, select
            import api, db, worker

            def login(client, role):
                pre = client.get("/api/csrf").json()["csrf"]
                r = client.post("/api/login", json={"role": role, "password": os.environ[role.upper() + "_PASSWORD"]},
                                headers={"X-CSRF-Token": pre})
                assert r.status_code == 200, r.text
                client.headers["X-CSRF-Token"] = r.json()["csrf"]
                return r

            with TestClient(api.app, base_url="https://testserver") as client:
                while worker.step():
                    pass

                # Unauthenticated requests rejected on all protected routes
                assert client.get("/api/dashboard").status_code == 401
                assert client.get("/api/incidents/nonexistent").status_code == 401
                assert client.post("/api/incidents/nonexistent", json={"action": "flagged", "note": "test"}).status_code == 401
                assert client.get("/api/session?key=abc").status_code == 401
                assert client.get("/api/benchmark").status_code == 401
                assert client.post("/api/train").status_code == 401
                assert client.post("/api/models/abc/approve").status_code == 401
                assert client.post("/api/models/abc/rollback").status_code == 401
                assert client.post("/api/replay").status_code == 401
                assert client.post("/api/windows", content=b"{bad", headers={"Content-Type": "application/json"}).status_code == 401

                # Viewer permissions and audit confidentiality
                login(client, "viewer")
                dash = client.get("/api/dashboard").json()
                assert dash["audit"] == []
                incidents = dash["incidents"]
                assert len(incidents) >= 6
                i_open, i_inc, i_mal, i_ben, i_dup, i_extra = [x["id"] for x in incidents[:6]]

                assert client.get(f"/api/incidents/{i_open}").json()["history"] == []
                assert client.post(f"/api/incidents/{i_open}", json={"action": "malicious", "note": "nope"}).status_code == 403
                assert client.post(f"/api/incidents/{i_open}", json={"action": "benign", "note": "nope"}).status_code == 403
                assert client.post(f"/api/incidents/{i_open}", json={"action": "inconclusive", "note": "nope"}).status_code == 403
                assert client.post("/api/train").status_code == 403
                assert client.post(f"/api/models/{dash['models'][0]['id']}/approve").status_code == 403
                assert client.post(f"/api/models/{dash['models'][0]['id']}/rollback").status_code == 403
                assert client.post("/api/replay").status_code == 403
                assert client.post("/api/windows", content=b"{bad", headers={"Content-Type": "application/json"}).status_code == 403

                # Viewer can flag open incident, cannot re-flag flagged
                assert client.post(f"/api/incidents/{i_open}", json={"action": "flagged", "note": "Looks suspicious"}).status_code == 200
                assert client.post(f"/api/incidents/{i_open}", json={"action": "flagged", "note": "Duplicate flag"}).status_code == 409

                # Missing incident returns 404; short note returns 422
                assert client.post("/api/incidents/does-not-exist", json={"action": "flagged", "note": "valid note"}).status_code == 404
                assert client.post(f"/api/incidents/{i_inc}", json={"action": "flagged", "note": "  "}).status_code == 422

                # Analyst can see audit history, verify, and transition inconclusive -> malicious/benign
                login(client, "analyst")
                assert client.post("/api/train").status_code == 403
                assert client.post("/api/replay").status_code == 403
                assert client.post("/api/windows", content=b"{bad", headers={"Content-Type": "application/json"}).status_code == 403
                assert len(client.get("/api/dashboard").json()["audit"]) > 0
                assert len(client.get(f"/api/incidents/{i_open}").json()["history"]) > 0

                assert client.post(f"/api/incidents/{i_inc}", json={"action": "inconclusive", "note": "Analyst confidential note"}).status_code == 200
                assert client.post(f"/api/incidents/{i_inc}", json={"action": "inconclusive", "note": "Again"}).status_code == 409
                assert client.post(f"/api/incidents/{i_inc}", json={"action": "flagged", "note": "Regress"}).status_code == 409

                # Switch back to viewer: CANNOT read analyst audit note or downgrade inconclusive back to flagged
                login(client, "viewer")
                assert client.get("/api/dashboard").json()["audit"] == []
                assert client.get(f"/api/incidents/{i_inc}").json()["history"] == []
                assert client.post(f"/api/incidents/{i_inc}", json={"action": "flagged", "note": "Attempt reopen"}).status_code == 409

                # Finalize malicious and benign decisions; verify immutable & single label
                login(client, "analyst")
                assert client.post(f"/api/incidents/{i_inc}", json={"action": "malicious", "note": "Confirmed"}).status_code == 200
                assert client.post(f"/api/incidents/{i_mal}", json={"action": "malicious", "note": "Confirmed"}).status_code == 200
                assert client.post(f"/api/incidents/{i_ben}", json={"action": "benign", "note": "Confirmed benign"}).status_code == 200
                assert client.post(f"/api/incidents/{i_open}", json={"action": "benign", "note": "Confirmed benign"}).status_code == 200
                for closed_id in (i_inc, i_mal, i_ben, i_open):
                    for action in ("flagged", "inconclusive", "malicious", "benign"):
                        assert client.post(f"/api/incidents/{closed_id}", json={"action": action, "note": "Reopen"}).status_code == 409

                # Duplicate label DB integrity check (simulates pre-existing label row on open incident)
                with db.engine.begin() as c:
                    c.execute(db.labels.insert().values(incident=i_dup, verdict="malicious", features={}))
                r_dup = client.post(f"/api/incidents/{i_dup}", json={"action": "benign", "note": "Conflicting label"})
                assert r_dup.status_code == 409
                with db.engine.begin() as c:
                    assert c.scalar(select(db.cases.c.status).where(db.cases.c.id == i_dup)) == "open"
                    assert c.scalar(select(func.count()).select_from(db.labels).where(db.labels.c.incident == i_dup)) == 1
                    c.execute(db.labels.delete().where(db.labels.c.incident == i_dup))

                # Administrator permissions: replay, windows validation, train, approve, rollback
                login(client, "admin")
                old_id = client.get("/api/dashboard").json()["models"][0]["id"]
                assert client.post("/api/windows", content=b"{bad", headers={"Content-Type": "application/json"}).status_code == 422
                assert client.post("/api/replay").status_code == 200
                sample = {
                    "external": "win-sec-1",
                    "actor": "host.pc1",
                    "ts": "2025-05-01T00:00:00Z",
                    "kind": "snapshot",
                    "ip": "127.0.0.1",
                    "context": {"layer": "host", "device": "pc1", "client": "sentinel-windows"},
                }
                assert client.post("/api/windows", json=[sample]).status_code == 202
                r_train = client.post("/api/train")
                assert r_train.status_code == 200
                new_id = r_train.json()["id"]
                assert client.post(f"/api/models/{new_id}/approve").status_code == 200
                assert client.post(f"/api/models/{old_id}/rollback").status_code == 200
                assert client.post(f"/api/models/{new_id}/approve").status_code == 409
                assert client.post(f"/api/models/{new_id}/rollback").status_code == 200

                # Viewer cannot touch finalized incident either
                login(client, "viewer")
                assert client.post(f"/api/incidents/{i_mal}", json={"action": "flagged", "note": "No reopen"}).status_code == 409
            db.engine.dispose()
            """,
            env_extra=_base_env(Path(tmp)),
        )


def test_session_security_expiration_and_rotation():
    with tempfile.TemporaryDirectory() as tmp:
        _run_isolated(
            """
            import os, time
            from fastapi.testclient import TestClient
            from sqlalchemy import select, update
            import api, db

            with TestClient(api.app, base_url="https://testserver") as client:
                # Login sets HttpOnly, SameSite=strict, Secure=true when HTTPS=1
                pre1 = client.get("/api/csrf").json()["csrf"]
                r1 = client.post("/api/login", json={"role": "viewer", "password": os.environ["VIEWER_PASSWORD"]},
                                 headers={"X-CSRF-Token": pre1})
                assert r1.status_code == 200
                cookie_hdr = r1.headers["set-cookie"].lower()
                assert "httponly" in cookie_hdr
                assert "samesite=strict" in cookie_hdr
                assert "secure" in cookie_hdr
                assert os.environ["VIEWER_PASSWORD"] not in r1.text
                viewer_sid = client.cookies.get("sid")
                assert viewer_sid

                # Re-login as analyst rotates cookie and invalidates old viewer token
                pre2 = client.get("/api/csrf").json()["csrf"]
                r2 = client.post("/api/login", json={"role": "analyst", "password": os.environ["ANALYST_PASSWORD"]},
                                 headers={"X-CSRF-Token": pre2})
                assert r2.status_code == 200
                analyst_sid = client.cookies.get("sid")
                assert analyst_sid and analyst_sid != viewer_sid
                with db.engine.connect() as c:
                    assert c.scalar(select(db.tokens.c.id).where(db.tokens.c.id == api.digest(viewer_sid))) is None

                # Force expiry of analyst token -> 401
                with db.engine.begin() as c:
                    c.execute(update(db.tokens).where(db.tokens.c.id == api.digest(analyst_sid)).values(expires=time.time() - 5))
                assert client.get("/api/dashboard").status_code == 401

                # Fresh login -> logout invalidates session & emits logout audit + event
                pre3 = client.get("/api/csrf").json()["csrf"]
                r3 = client.post("/api/login", json={"role": "viewer", "password": os.environ["VIEWER_PASSWORD"]},
                                 headers={"X-CSRF-Token": pre3})
                assert r3.status_code == 200
                active_sid = client.cookies.get("sid")
                r_out = client.post("/api/logout", headers={"X-CSRF-Token": r3.json()["csrf"]})
                assert r_out.status_code == 200
                assert "secure" in r_out.headers["set-cookie"].lower()
                assert client.get("/api/dashboard").status_code == 401
                # Attempting reuse of invalidated cookie value fails with 401
                client.cookies.set("sid", active_sid)
                assert client.get("/api/dashboard").status_code == 401
                with db.engine.connect() as c:
                    assert c.execute(select(db.audit).where(db.audit.c.action == "logout")).first() is not None
                    assert c.execute(select(db.events).where(db.events.c.kind == "logout")).first() is not None
            db.engine.dispose()
            """,
            env_extra=_base_env(Path(tmp), DEMO="0", HTTPS="1"),
        )


def test_failed_login_isolation_and_trusted_proxy_ips():
    with tempfile.TemporaryDirectory() as tmp:
        # Case 1: no trusted proxies configured -> X-Forwarded-For ignored
        _run_isolated(
            """
            from fastapi.testclient import TestClient
            from sqlalchemy import func, select
            import api, db

            with TestClient(api.app, client=("198.51.100.5", 45000)) as client:
                pre = client.get("/api/csrf").json()["csrf"]
                for _ in range(25):
                    r = client.post(
                        "/api/login",
                        json={"role": "admin", "password": "wrong-password-attempt"},
                        headers={"X-Forwarded-For": "203.0.113.99", "X-CSRF-Token": pre},
                    )
                    assert r.status_code == 401
                    assert r.json() == {"detail": "Invalid credentials"}
                    assert "wrong-password-attempt" not in r.text

                with db.engine.connect() as c:
                    # Zero pollution of detection data or job queue
                    assert c.scalar(select(func.count()).select_from(db.events)) == 0
                    assert c.scalar(select(func.count()).select_from(db.jobs)) == 0
                    assert c.scalar(select(func.count()).select_from(db.cases)) == 0
                    assert c.scalar(select(func.count()).select_from(db.labels)) == 0
                    # Audit logs failed attempts using real peer IP (ignoring spoofed XFF) and caps flood at 20/min
                    rows = c.execute(select(db.audit).where(db.audit.c.action == "login_failed")).all()
                    assert len(rows) == 20
                    assert all(row.target == "198.51.100.5" for row in rows)
            db.engine.dispose()
            """,
            env_extra=_base_env(
                Path(tmp),
                DEMO="0",
                # Raise rate limits in this subtest so the 20/min audit flood cap is verified independently.
                # Default login rate limits (5 fails / 20 IP reqs) are tested strictly in test_rate_limits.py.
                RATE_LOGIN_IP_LIMIT="50",
                RATE_LOGIN_FAIL_LIMIT="50",
                RATE_LOGIN_ROLE_FAIL_LIMIT="100",
            ),
        )

    with tempfile.TemporaryDirectory() as tmp:
        # Case 2: trusted proxy configured -> rightmost untrusted XFF address used, spoofed leftmost ignored
        _run_isolated(
            """
            from fastapi.testclient import TestClient
            from sqlalchemy import select
            import api, db

            with TestClient(api.app, client=("10.0.0.2", 45000)) as client:
                pre = client.get("/api/csrf").json()["csrf"]
                r = client.post(
                    "/api/login",
                    json={"role": "admin", "password": "wrong-password-attempt"},
                    headers={"X-Forwarded-For": "192.0.2.250, 203.0.113.42, 10.0.0.1", "X-CSRF-Token": pre},
                )
                assert r.status_code == 401
                with db.engine.connect() as c:
                    row = c.execute(select(db.audit).where(db.audit.c.action == "login_failed")).one()
                    assert row.target == "203.0.113.42"
            db.engine.dispose()
            """,
            env_extra=_base_env(Path(tmp), DEMO="0", TRUSTED_PROXIES="10.0.0.0/8"),
        )
