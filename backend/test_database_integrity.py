"""Database constraint preservation, data integrity, and admin db-health tests (Task 04B)."""
import hashlib
import os
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _run_isolated(script, db_url, model_dir):
    env = {
        k: v for k, v in os.environ.items()
        if k not in ("SECURENET_HOSTED", "VERCEL", "DEMO", "HTTPS", "TRUSTED_ORIGINS", "TRUSTED_PROXIES")
    }
    env.update({
        "DATABASE_URL": db_url,
        "MODEL_DIR": model_dir,
        "SOURCE_KEY": "i" * 32,
        "ADMIN_PASSWORD": "admin-integrity-password-1",
        "ANALYST_PASSWORD": "analyst-integrity-password-1",
        "VIEWER_PASSWORD": "viewer-integrity-password-1",
    })
    proc = subprocess.run(
        [sys.executable, "-B", "-c", textwrap.dedent(script)],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"


def test_constraints_and_data_preserved_across_0001_to_0002_upgrade():
    with tempfile.TemporaryDirectory() as td:
        db_url = "sqlite:///" + (Path(td) / "integ.db").as_posix()
        _run_isolated(
            """
            import hashlib
            from alembic import command
            from sqlalchemy import inspect, text
            from sqlalchemy.exc import IntegrityError
            import db, migrate

            blob = b"binary-model-artifact-payload-0123456789"
            blob_sha = hashlib.sha256(blob).hexdigest()

            with db.engine.connect() as conn:
                command.upgrade(migrate._alembic_config(conn), "0001_baseline")
                conn.commit()

            with db.engine.begin() as c:
                c.execute(db.users.insert().values(id="admin", password="pw-hash-admin"))
                c.execute(db.tokens.insert().values(id="tok1", who="admin", expires=9999999999.0))
                c.execute(db.models.insert().values(id="mod1", ts=1.0, state="active", metrics={"f1": 0.9}, digest=blob_sha))
                c.execute(db.artifacts.insert().values(id="mod1", payload=blob))
                c.execute(db.events.insert().values(
                    id="ev1", source="gateway", external="ex1", actor="alice", context={"layer": "api"},
                    ts=10.0, kind="access", ip="192.0.2.1", size=12, target="r", authorized=1,
                    sensitive=0, session="sess1", features={}, score=85, version="mod1",
                ))
                c.execute(db.jobs.insert().values(id="j1", event="ev1", created=10.0, attempts=1, error=None))
                c.execute(db.cases.insert().values(
                    id="inc1", session="sess1", actor="alice", source="gateway", ts=11.0, score=85,
                    title="Alert", status="malicious", evidence={"event_ids": ["ev1"]}, features={}, version="mod1",
                ))
                c.execute(db.labels.insert().values(id="l1", incident="inc1", features={}, verdict="malicious", ts=12.0))
                c.execute(db.audit.insert().values(id="a1", ts=13.0, who="analyst", action="malicious", target="inc1", note="ok"))
                c.execute(db.devices.insert().values(
                    id="aabbccddeeff", label="Lab", status="paired", key_version=2, paired_by="admin",
                    paired_origin="http://127.0.0.1:8000", paired_ts=1.0, last_seen_ts=2.0, last_sync_ts=2.0,
                    pending_count=0, retry_count=0, failed_count=0, queue_capacity=100, security_log=0,
                    defender_log=1, token_hash=None, session_expires_ts=None,
                ))
                c.execute(db.delivery_receipts.insert().values(
                    id="r1", device_id="aabbccddeeff", ts=2.0, accepted_count=1,
                    duplicate_count=0, failed_count=0, status="accepted",
                ))

            res = migrate.upgrade_database(db.engine)
            assert res["revision"] == "0003_device_baselines"

            with db.engine.connect() as c:
                assert c.execute(text("SELECT payload FROM model_bytes WHERE id='mod1'")).scalar_one() == blob
                assert hashlib.sha256(c.execute(text("SELECT payload FROM model_bytes WHERE id='mod1'")).scalar_one()).hexdigest() == blob_sha
                assert c.execute(text("SELECT password FROM users WHERE id='admin'")).scalar_one() == "pw-hash-admin"
                assert c.execute(text("SELECT who FROM tokens WHERE id='tok1'")).scalar_one() == "admin"
                assert c.execute(text("SELECT device_id FROM delivery_receipts WHERE id='r1'")).scalar_one() == "aabbccddeeff"
                assert c.execute(text("SELECT attempts FROM jobs WHERE id='j1'")).scalar_one() == 1
                assert c.execute(text("SELECT verdict FROM labels WHERE id='l1'")).scalar_one() == "malicious"
                assert c.execute(text("SELECT note FROM audit WHERE id='a1'")).scalar_one() == "ok"

                # Enforce PK/FK/UQ integrity post-migration
                insp = inspect(c)
                assert insp.get_pk_constraint("events")["constrained_columns"] == ["id"]
                assert any(fk["constrained_columns"] == ["event"] for fk in insp.get_foreign_keys("jobs"))
                assert any(fk["constrained_columns"] == ["incident"] for fk in insp.get_foreign_keys("labels"))
                assert any(fk["constrained_columns"] == ["id"] for fk in insp.get_foreign_keys("model_bytes"))
                assert any(fk["constrained_columns"] == ["device_id"] for fk in insp.get_foreign_keys("delivery_receipts"))

            # Duplicate (source, external) still rejected
            try:
                with db.engine.begin() as c:
                    c.execute(db.events.insert().values(
                        id="ev-dup", source="gateway", external="ex1", actor="bob",
                        ts=15.0, kind="access",
                    ))
                raise AssertionError("Duplicate event should raise IntegrityError")
            except IntegrityError:
                pass
            db.engine.dispose()
            """,
            db_url,
            str(Path(td) / "models"),
        )


def test_admin_db_health_rbac_minimal_health_and_dashboard_job_counts():
    with tempfile.TemporaryDirectory() as td:
        db_url = "sqlite:///" + (Path(td) / "health.db").as_posix()
        _run_isolated(
            """
            import os
            from fastapi.testclient import TestClient
            from sqlalchemy import text
            import api, db

            with TestClient(api.app, base_url="http://127.0.0.1:8000") as client:
                # Public /health stays minimal (no internal revision/pending_migrations fields)
                pub = client.get("/health")
                assert pub.status_code == 200
                assert pub.json()["database"] == {"ok": True, "dialect": "sqlite"}

                # Unauthenticated /api/admin/db-health -> 401
                assert client.get("/api/admin/db-health").status_code == 401

                def login(role, pw):
                    pre = client.get("/api/csrf").json()["csrf"]
                    r = client.post("/api/login", json={"role": role, "password": pw},
                                    headers={"X-CSRF-Token": pre, "Origin": "http://127.0.0.1:8000"})
                    assert r.status_code == 200
                    return {"X-CSRF-Token": r.json()["csrf"], "Origin": "http://127.0.0.1:8000"}

                vh = login("viewer", os.environ["VIEWER_PASSWORD"])
                assert client.get("/api/admin/db-health").status_code == 403
                client.post("/api/logout", headers=vh)

                ah = login("analyst", os.environ["ANALYST_PASSWORD"])
                assert client.get("/api/admin/db-health").status_code == 403
                client.post("/api/logout", headers=ah)

                # Seed 3 pending + 2 failed jobs on top of login/logout observation jobs
                with db.engine.connect() as c:
                    base_pending = c.execute(text("SELECT COUNT(*) FROM jobs WHERE attempts < 5")).scalar_one()
                    base_failed = c.execute(text("SELECT COUNT(*) FROM jobs WHERE attempts >= 5")).scalar_one()
                with db.engine.begin() as c:
                    for i in range(5):
                        eid = f"je-{i}"
                        c.execute(db.events.insert().values(
                            id=eid, source="gateway", external=eid, actor="alice", ts=100.0 + i, kind="access"
                        ))
                        c.execute(db.jobs.insert().values(
                            id=f"jj-{i}", event=eid, created=100.0 + i, attempts=5 if i >= 3 else i
                        ))

                mh = login("admin", os.environ["ADMIN_PASSWORD"])
                dash = client.get("/api/dashboard").json()
                # +1 pending job from admin's own login observation event
                exp_pending = base_pending + 4
                exp_failed = base_failed + 2
                assert dash["pending"] == exp_pending and dash["failed"] == exp_failed, (dash["pending"], dash["failed"], exp_pending, exp_failed)

                dh = client.get("/api/admin/db-health")
                assert dh.status_code == 200
                body = dh.json()
                assert body["schema_ok"] is True
                assert body["revision"] == "0003_device_baselines"
                assert body["head"] == "0003_device_baselines"
                assert body["pending_migrations"] == []
                assert body["jobs"] == {"pending": exp_pending, "failed": exp_failed}
                assert "DATABASE_URL" not in dh.text
                assert os.environ["ADMIN_PASSWORD"] not in dh.text
                assert "sqlite:///" not in dh.text

                # Schema mismatch turns /health to 503 after cache expiry
                with db.engine.begin() as c:
                    c.execute(text("UPDATE alembic_version SET version_num = '0001_baseline'"))
                api._schema_cache["ts"] = 0.0
                bad = client.get("/health")
                assert bad.status_code == 503 and bad.json()["database"]["ok"] is False
                bad_adm = client.get("/api/admin/db-health")
                assert bad_adm.status_code == 200 and bad_adm.json()["schema_ok"] is False
                assert bad_adm.json()["pending_migrations"] == ["0002_indexes", "0003_device_baselines"]
                client.post("/api/logout", headers=mh)
            db.engine.dispose()
            """,
            db_url,
            str(Path(td) / "models"),
        )
