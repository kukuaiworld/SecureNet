"""HTTP security headers, CSP, CSRF, trusted-origin CORS, and metadata redaction tests (Task 03C)."""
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
        if k not in ("SECURENET_HOSTED", "VERCEL", "DEMO", "HTTPS", "TRUSTED_PROXIES", "TRUSTED_ORIGINS")
        and not k.startswith(("RATE_", "MAX_", "REQUEST_BODY_", "INCIDENT_VIEW_"))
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
        "DATABASE_URL": "sqlite:///" + (tmp_path / "http_sec.db").as_posix(),
        "MODEL_DIR": str(tmp_path / "models"),
        "DEMO": "1",
        "SOURCE_KEY": "h" * 32,
        "ADMIN_PASSWORD": "admin-http-sec-password-1",
        "ANALYST_PASSWORD": "analyst-http-sec-password-1",
        "VIEWER_PASSWORD": "viewer-http-sec-password-1",
    }
    env.update(extra)
    return env


def test_headers_csp_error_responses_and_cors_origins():
    with tempfile.TemporaryDirectory() as tmp:
        _run_isolated(
            """
            import os
            import pytest
            from unittest.mock import patch
            from fastapi.testclient import TestClient
            import api

            def assert_headers(resp, api_path=False, expect_hsts=False):
                h = resp.headers
                csp = h.get("content-security-policy", "")
                for directive in ("default-src 'none'", "script-src 'self'", "style-src 'self' 'unsafe-inline'",
                                  "connect-src 'self'", "img-src 'self' data:", "font-src 'self'",
                                  "frame-ancestors 'none'", "object-src 'none'", "base-uri 'none'", "form-action 'self'"):
                    assert directive in csp, f"Missing {directive} in {csp}"
                assert "unsafe-eval" not in csp
                assert h.get("x-content-type-options") == "nosniff"
                assert h.get("x-frame-options") == "DENY"
                assert h.get("referrer-policy") == "no-referrer"
                assert "camera=()" in h.get("permissions-policy", "")
                if api_path:
                    assert "no-store" in h.get("cache-control", "")
                if expect_hsts:
                    assert "max-age=" in h.get("strict-transport-security", "")
                else:
                    assert "strict-transport-security" not in h

            with TestClient(api.app) as client:
                # 1. Local HTTP responses (success and errors) carry headers without HSTS
                assert_headers(client.get("/"), api_path=False, expect_hsts=False)
                assert_headers(client.get("/health"), api_path=True, expect_hsts=False)
                r_401 = client.get("/api/dashboard")
                assert r_401.status_code == 401
                assert_headers(r_401, api_path=True, expect_hsts=False)
                r_403 = client.post("/api/events", json={})
                assert r_403.status_code == 403
                assert_headers(r_403, api_path=True, expect_hsts=False)
                r_404 = client.get("/api/does-not-exist")
                assert r_404.status_code == 404
                assert_headers(r_404, api_path=True, expect_hsts=False)

                # Unhandled 500 carries headers and leaks no traceback
                with patch.object(api, "_frontend_info", side_effect=RuntimeError("internal-boom")):
                    r_500 = client.get("/health")
                    assert r_500.status_code == 500
                    assert "internal-boom" not in r_500.text
                    assert_headers(r_500, api_path=True, expect_hsts=False)

                # 2. Trusted vs untrusted CORS preflight & Origin checks
                r_pre_ok = client.options("/api/login", headers={"Origin": "http://127.0.0.1:8000"})
                assert r_pre_ok.status_code == 204
                assert r_pre_ok.headers.get("access-control-allow-origin") == "http://127.0.0.1:8000"
                assert r_pre_ok.headers.get("access-control-allow-credentials") == "true"
                assert r_pre_ok.headers.get("access-control-allow-origin") != "*"

                r_pre_bad = client.options("/api/login", headers={"Origin": "https://evil.example"})
                assert r_pre_bad.status_code == 403
                assert "access-control-allow-origin" not in r_pre_bad.headers

                # 3. TRUSTED_ORIGINS rejects wildcard and malformed values
                for bad_origin in ("*", "https://*.example.com", "https://example.com/path", "not-a-url"):
                    with patch.dict(os.environ, TRUSTED_ORIGINS=bad_origin):
                        with pytest.raises(RuntimeError):
                            api._parse_trusted_origins()
            """,
            env_extra=_base_env(Path(tmp)),
        )


def test_csrf_origin_fetch_metadata_and_role_metadata_redaction():
    with tempfile.TemporaryDirectory() as tmp:
        _run_isolated(
            """
            import os, time
            from fastapi.testclient import TestClient
            from sqlalchemy import func, select, update
            import api, db, worker

            with TestClient(api.app, base_url="http://127.0.0.1:8000") as client:
                while worker.step():
                    pass

                # 1. Login CSRF: missing token, wrong token, untrusted origin, bad Fetch Metadata all blocked with 403
                assert client.post("/api/login", json={"role": "viewer", "password": os.environ["VIEWER_PASSWORD"]}).status_code == 403
                pre = client.get("/api/csrf").json()["csrf"]
                assert "httponly" in client.get("/api/csrf").headers["set-cookie"].lower()
                assert client.post("/api/login", json={"role": "viewer", "password": os.environ["VIEWER_PASSWORD"]},
                                   headers={"X-CSRF-Token": "wrong"}).status_code == 403
                assert client.post("/api/login", json={"role": "viewer", "password": os.environ["VIEWER_PASSWORD"]},
                                   headers={"X-CSRF-Token": pre, "Origin": "https://evil.example"}).status_code == 403
                assert client.post("/api/login", json={"role": "viewer", "password": os.environ["VIEWER_PASSWORD"]},
                                   headers={"X-CSRF-Token": pre, "Sec-Fetch-Site": "cross-site"}).status_code == 403
                # Missing Sec-Fetch-Site + missing Origin + missing CSRF token -> rejected (403, NOT assumed same-origin)
                assert client.post("/api/login", json={"role": "viewer", "password": os.environ["VIEWER_PASSWORD"]}).status_code == 403

                # Valid pre-login CSRF + trusted origin succeeds
                r_v = client.post("/api/login", json={"role": "viewer", "password": os.environ["VIEWER_PASSWORD"]},
                                  headers={"X-CSRF-Token": pre, "Origin": "http://127.0.0.1:8000", "Sec-Fetch-Site": "same-origin"})
                assert r_v.status_code == 200
                v_csrf = r_v.json()["csrf"]

                # 2. Authenticated state changes require valid CSRF token & reject untrusted Origin / Fetch Metadata
                inc_id = client.get("/api/dashboard").json()["incidents"][0]["id"]
                assert client.post(f"/api/incidents/{inc_id}", json={"action": "flagged", "note": "No CSRF"}).status_code == 403
                assert client.post(f"/api/incidents/{inc_id}", json={"action": "flagged", "note": "Bad CSRF"},
                                   headers={"X-CSRF-Token": "bad"}).status_code == 403
                assert client.post(f"/api/incidents/{inc_id}", json={"action": "flagged", "note": "Evil origin"},
                                   headers={"X-CSRF-Token": v_csrf, "Origin": "https://evil.example"}).status_code == 403
                assert client.post(f"/api/incidents/{inc_id}", json={"action": "flagged", "note": "Cross site"},
                                   headers={"X-CSRF-Token": v_csrf, "Sec-Fetch-Site": "cross-site"}).status_code == 403
                assert client.post("/api/logout").status_code == 403  # Logout CSRF blocked

                # 3. GET /api/incidents/{key} throttles duplicate 3-row telemetry bursts per cooldown window
                assert client.get(f"/api/incidents/{inc_id}").status_code == 200
                with db.engine.connect() as c:
                    after_first = c.scalar(select(func.count()).select_from(db.events).where(
                        db.events.c.source == "console", db.events.c.target == f"/incidents/{inc_id}"))
                assert after_first == 3
                assert client.get(f"/api/incidents/{inc_id}").status_code == 200
                with db.engine.connect() as c:
                    after_second = c.scalar(select(func.count()).select_from(db.events).where(
                        db.events.c.source == "console", db.events.c.target == f"/incidents/{inc_id}"))
                assert after_second == 3  # no amplification on repeat view inside cooldown

                # 4. Viewer response filtering hides internal metadata & DB dialect
                while worker.step():
                    pass
                v_dash = client.get("/api/dashboard").json()
                assert v_dash["database"] is None and v_dash["audit"] == []
                v_detail = client.get(f"/api/incidents/{inc_id}").json()
                assert v_detail["history"] == []
                for e in v_dash["stream"] + v_detail["events"]:
                    ctx = e.get("context") or {}
                    for secret_field in ("token_fingerprint", "session_id", "request_id", "process_id", "threads", "port", "destination"):
                        assert secret_field not in ctx, f"Viewer saw {secret_field}: {ctx}"

                # Viewer flag with valid CSRF succeeds; expired session returns 401
                assert client.post(f"/api/incidents/{inc_id}", json={"action": "flagged", "note": "Valid CSRF flag"},
                                   headers={"X-CSRF-Token": v_csrf}).status_code == 200
                assert client.post("/api/logout", headers={"X-CSRF-Token": v_csrf}).status_code == 200

                # 5. Analyst retains investigation evidence (request_id/process_id) but never token_fingerprint/session_id
                pre_a = client.get("/api/csrf").json()["csrf"]
                r_a = client.post("/api/login", json={"role": "analyst", "password": os.environ["ANALYST_PASSWORD"]},
                                  headers={"X-CSRF-Token": pre_a})
                a_csrf = r_a.json()["csrf"]
                assert client.get(f"/api/incidents/{inc_id}").status_code == 200
                while worker.step():
                    pass
                a_dash = client.get("/api/dashboard").json()
                assert a_dash["database"] == "sqlite"
                assert len(a_dash["audit"]) > 0
                assert len(client.get(f"/api/incidents/{inc_id}").json()["history"]) > 0
                host_evt = next(e for e in a_dash["stream"] if e["source"] == "console" and (e["context"] or {}).get("layer") == "host")
                assert host_evt["context"]["process_id"] > 0 and host_evt["context"]["request_id"]
                assert "token_fingerprint" not in host_evt["context"] and "session_id" not in host_evt["context"]
                assert client.post("/api/train", headers={"X-CSRF-Token": a_csrf}).status_code == 403

                # 6. Admin CSRF enforced on replay / train / windows / models
                pre_ad = client.get("/api/csrf").json()["csrf"]
                r_ad = client.post("/api/login", json={"role": "admin", "password": os.environ["ADMIN_PASSWORD"]},
                                   headers={"X-CSRF-Token": pre_ad})
                ad_csrf = r_ad.json()["csrf"]
                assert client.post("/api/replay").status_code == 403
                assert client.post("/api/replay", headers={"X-CSRF-Token": ad_csrf}).status_code == 200
                assert client.post("/api/train").status_code == 403
                assert client.post("/api/windows", json=[]).status_code == 403
                assert client.post("/api/windows", json=[], headers={"X-CSRF-Token": ad_csrf}).status_code == 422

                # 7. Session expiration returns 401 cleanly
                sid = client.cookies.get("sid")
                with db.engine.begin() as c:
                    c.execute(update(db.tokens).where(db.tokens.c.id == api.digest(sid)).values(expires=time.time() - 5))
                assert client.post("/api/replay", headers={"X-CSRF-Token": ad_csrf}).status_code == 401

                # 8. Machine-to-machine POST /api/events unaffected by CSRF & preserves auth-before-validation + rate limits
                assert client.post("/api/events", json={}).status_code == 403
                m2m = client.post("/api/events", json={
                    "external": "m2m-csrf-1", "actor": "svc.acct", "ts": "2025-05-01T00:00:00Z",
                    "kind": "access", "ip": "192.0.2.9", "target": "ok",
                }, headers={"X-Source-Key": os.environ["SOURCE_KEY"], "Origin": "https://gateway.example"})
                assert m2m.status_code == 202
            db.engine.dispose()
            """,
            env_extra=_base_env(Path(tmp)),
        )


def test_hosted_https_hsts_and_missing_fetch_metadata():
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

            with TestClient(api.app, base_url="https://app.example") as client:
                r = client.get("/health")
                assert r.status_code == 200
                assert "max-age=" in r.headers.get("strict-transport-security", "")
                assert "http://127.0.0.1:18761" in r.headers.get("content-security-policy", "")
                assert "no-store" in r.headers.get("cache-control", "")

                # Missing Sec-Fetch-Site and missing Origin still require CSRF token (NOT treated as same-origin)
                assert client.post("/api/login", json={"role": "admin", "password": os.environ["ADMIN_PASSWORD"]}).status_code == 403
                pre = client.get("/api/csrf")
                assert "secure" in pre.headers["set-cookie"].lower()
                r_login = client.post(
                    "/api/login",
                    json={"role": "admin", "password": os.environ["ADMIN_PASSWORD"]},
                    headers={"X-CSRF-Token": pre.json()["csrf"], "Origin": "https://app.example"},
                )
                assert r_login.status_code == 200
                assert "secure" in r_login.headers["set-cookie"].lower()
                assert "httponly" in r_login.headers["set-cookie"].lower()
                assert "samesite=strict" in r_login.headers["set-cookie"].lower()
                assert "max-age=" in r_login.headers.get("strict-transport-security", "")
                assert client.post("/api/logout", headers={"X-CSRF-Token": r_login.json()["csrf"]}).status_code == 200
            db.engine.dispose()
            """,
            env_extra={
                "SECURENET_HOSTED": "1",
                "DEMO": "0",
                "TRUSTED_ORIGINS": "https://app.example",
                "DATABASE_URL": "postgresql://db.invalid/test?sslmode=verify-full",
                "SOURCE_KEY": "0123456789abcdef" * 3 + "fedcba9876543210",
                "MODEL_SIGNING_KEY": "0123456789abcdef" * 3 + "fedcba9876543211",
                "ADMIN_PASSWORD": "0123456789abcdef" * 3 + "fedcba9876543212",
                "ANALYST_PASSWORD": "0123456789abcdef" * 3 + "fedcba9876543213",
                "VIEWER_PASSWORD": "0123456789abcdef" * 3 + "fedcba9876543214",
            },
        )
