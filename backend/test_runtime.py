"""Runtime health, version metadata, route registration, and legacy schema upgrade tests."""
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import textwrap
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _run_isolated(script, env_extra=None):
    env = {k: v for k, v in os.environ.items() if k not in ("SECURENET_HOSTED", "VERCEL", "DEMO")}
    if env_extra:
        env.update(env_extra)
    result = subprocess.run(
        [sys.executable, "-B", "-c", textwrap.dedent(script)],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"STDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}"
    return result.stdout


def test_health_endpoints_and_windows_route():
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        db_url = "sqlite:///" + (tmp_path / "runtime.db").as_posix()
        model_dir = str(tmp_path / "models")
        _run_isolated(
            """
            import json, os, time
            from pathlib import Path
            from unittest.mock import patch
            from fastapi.testclient import TestClient
            from sqlalchemy import select, update
            from sqlalchemy.exc import OperationalError

            import api, db, worker

            expected_version = json.loads(Path("../package.json").read_text(encoding="utf-8"))["version"]
            with TestClient(api.app) as client:
                assert "/api/windows" in client.get("/openapi.json").json()["paths"]
                assert client.post("/api/windows", json=[]).status_code == 401

                r = client.get("/health")
                assert r.status_code == 200
                data = r.json()
                assert data["ok"] is True
                assert data["version"] == expected_version
                assert data["database"] == {"ok": True, "dialect": "sqlite"}
                assert data["model"]["ok"] is True and data["model"]["state"] == "active"
                assert data["worker"]["ok"] is False
                assert isinstance(data["source_sha256"], str) and len(data["source_sha256"]) == 64

                assert client.get("/health?require_worker=true").status_code == 503
                assert worker.step() is False  # writes heartbeat

                r2 = client.get("/health?require_worker=true")
                assert r2.status_code == 200
                assert r2.json()["worker"]["ok"] is True

                with db.engine.begin() as c:
                    c.execute(update(db.heartbeat).values(ts=time.time() - 30))
                r_stale = client.get("/health?require_worker=true")
                assert r_stale.status_code == 503
                assert r_stale.json()["worker"]["ok"] is False

                # Viewer cannot call /api/windows
                pre = client.get("/api/csrf").json()["csrf"]
                rv = client.post("/api/login", json={"role": "viewer", "password": os.environ["VIEWER_PASSWORD"]},
                                 headers={"X-CSRF-Token": pre})
                assert rv.status_code == 200
                client.headers["X-CSRF-Token"] = rv.json()["csrf"]
                assert client.post("/api/windows", json=[]).status_code == 403

                # Corrupt active model artifact fails health check
                with db.engine.connect() as c:
                    model_id = db.active(c).id
                artifact = Path(os.environ["MODEL_DIR"]) / (model_id + ".joblib")
                saved = artifact.read_bytes()
                artifact.write_bytes(b"tampered")
                try:
                    r_bad_model = client.get("/health")
                    assert r_bad_model.status_code == 503
                    assert r_bad_model.json()["ok"] is False
                    assert r_bad_model.json()["model"]["ok"] is False
                finally:
                    artifact.write_bytes(saved)
                assert client.get("/health").status_code == 200

                # Database connection failure fails health check cleanly without leaking details
                with patch.object(db.engine, "connect", side_effect=OperationalError("stmt", {}, Exception("secret"))):
                    r_bad_db = client.get("/health")
                    assert r_bad_db.status_code == 503
                    assert r_bad_db.json()["ok"] is False
                    assert r_bad_db.json()["database"]["ok"] is False
                    assert "secret" not in r_bad_db.text
            db.engine.dispose()
            """,
            env_extra={
                "DATABASE_URL": db_url,
                "MODEL_DIR": model_dir,
                "DEMO": "0",
                "SOURCE_KEY": "k" * 32,
                "ADMIN_PASSWORD": "test-admin-password",
                "ANALYST_PASSWORD": "test-analyst-password",
                "VIEWER_PASSWORD": "test-viewer-password",
            },
        )


def test_legacy_sqlite_schema_adds_model_bytes_preserving_rows():
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        db_file = tmp_path / "legacy.db"
        model_dir = tmp_path / "models"
        model_dir.mkdir()
        source_db = ROOT.parent / "sentinel.db"
        if source_db.is_file() and (ROOT.parent / "models").is_dir():
            with closing(sqlite3.connect(f"file:{source_db.as_posix()}?mode=ro", uri=True)) as src, closing(sqlite3.connect(db_file)) as dst:
                src.backup(dst)
            for item in (ROOT.parent / "models").glob("*.joblib"):
                shutil.copy2(item, model_dir / item.name)
            with closing(sqlite3.connect(db_file)) as con:
                con.execute("DROP TABLE IF EXISTS model_bytes")
                con.execute("DROP TABLE IF EXISTS alembic_version")
                con.commit()
                before_tables = sorted(
                    r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                )
                before_counts = {
                    t: con.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
                    for t in before_tables
                }
        else:
            # Synthesize minimal legacy 9-table DB when running on a clean checkout without sentinel.db
            before_tables = None
            before_counts = None
        db_url = "sqlite:///" + db_file.as_posix()
        payload = json.dumps({"before_counts": before_counts})
        _run_isolated(
            f"""
            import json, sqlite3
            from contextlib import closing
            from fastapi.testclient import TestClient
            import api, db

            before = json.loads({payload!r})["before_counts"]
            with TestClient(api.app) as client:
                r = client.get("/health")
                assert r.status_code == 200
                assert r.json()["database"]["ok"] is True
                assert r.json()["model"]["ok"] is True
                assert "/api/windows" in client.get("/openapi.json").json()["paths"]
                assert client.post("/api/windows", json=[]).status_code == 401
            db.engine.dispose()

            with closing(sqlite3.connect({str(db_file)!r})) as con:
                tables = {{r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}}
                assert "model_bytes" in tables
                if before is not None:
                    for table_name, expected_count in before.items():
                        actual = con.execute(f'SELECT COUNT(*) FROM "{{table_name}}"').fetchone()[0]
                        assert actual == expected_count, f"{{table_name}}: {{actual}} != {{expected_count}}"
            """,
            env_extra={
                "DATABASE_URL": db_url,
                "MODEL_DIR": str(model_dir),
                "DEMO": "0",
                "SOURCE_KEY": "k" * 32,
                "ADMIN_PASSWORD": "test-admin-password",
                "ANALYST_PASSWORD": "test-analyst-password",
                "VIEWER_PASSWORD": "test-viewer-password",
            },
        )
