"""Alembic migration lifecycle, safety, concurrency, and recovery tests (Task 04B)."""
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import textwrap
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import pytest
from sqlalchemy import create_engine, inspect, text

ROOT = Path(__file__).resolve().parent
PG_MIGRATE_URL = os.getenv("SENTINEL_PG_MIGRATE_URL", "")


def _import_migrate():
    os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")
    import migrate
    return migrate


def _run_cli(action, db_url):
    env = {k: v for k, v in os.environ.items() if k not in ("SECURENET_HOSTED", "VERCEL")}
    env["DATABASE_URL"] = db_url
    return subprocess.run(
        [sys.executable, "-B", "migrate.py", action],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )


def _create_legacy_9_table_sqlite(path):
    with closing(sqlite3.connect(path)) as conn:
        conn.executescript("""
            CREATE TABLE events (
                id TEXT PRIMARY KEY, source TEXT, external TEXT, actor TEXT,
                ts REAL, kind TEXT, ip TEXT, size INTEGER, target TEXT,
                authorized INTEGER, sensitive INTEGER, session TEXT,
                features JSON, score INTEGER, version TEXT,
                UNIQUE(source, external)
            );
            CREATE INDEX ix_events_actor ON events (actor);
            CREATE INDEX ix_events_ts ON events (ts);
            CREATE INDEX ix_events_session ON events (session);
            CREATE TABLE jobs (id TEXT PRIMARY KEY, event TEXT UNIQUE REFERENCES events(id), created REAL, attempts INTEGER, error TEXT);
            CREATE TABLE incidents (id TEXT PRIMARY KEY, session TEXT UNIQUE, actor TEXT, source TEXT, ts REAL, score INTEGER, title TEXT, status TEXT, evidence JSON, features JSON, version TEXT);
            CREATE TABLE audit (id TEXT PRIMARY KEY, ts REAL, who TEXT, action TEXT, target TEXT, note TEXT);
            CREATE TABLE labels (id TEXT PRIMARY KEY, incident TEXT UNIQUE REFERENCES incidents(id), features JSON, verdict TEXT, ts REAL);
            CREATE TABLE models (id TEXT PRIMARY KEY, ts REAL, state TEXT, metrics JSON, digest TEXT);
            CREATE TABLE tokens (id TEXT PRIMARY KEY, who TEXT, expires REAL);
            CREATE TABLE users (id TEXT PRIMARY KEY, password TEXT);
            CREATE TABLE worker_health (id TEXT PRIMARY KEY, ts REAL);
            INSERT INTO users (id, password) VALUES ('viewer', 'hash-v'), ('analyst', 'hash-a'), ('admin', 'hash-m');
            INSERT INTO models (id, ts, state, metrics, digest) VALUES ('m-leg', 100.0, 'active', '{}', 'abc');
            INSERT INTO events (id, source, external, actor, ts, kind, session) VALUES ('ev-leg-1', 'gateway', 'ext-1', 'alice', 10.0, 'access', 's-1');
            INSERT INTO jobs (id, event, created, attempts, error) VALUES ('job-leg-1', 'ev-leg-1', 10.0, 2, 'transient');
            INSERT INTO incidents (id, session, actor, source, ts, score, title, status, evidence, features, version)
                VALUES ('inc-leg-1', 's-1', 'alice', 'gateway', 12.0, 80, 'Alert', 'malicious', '{"event_ids":["ev-leg-1"]}', '{}', 'm-leg');
            INSERT INTO labels (id, incident, features, verdict, ts) VALUES ('lbl-leg-1', 'inc-leg-1', '{}', 'malicious', 13.0);
            INSERT INTO audit (id, ts, who, action, target, note) VALUES ('aud-leg-1', 14.0, 'analyst', 'malicious', 'inc-leg-1', 'confirmed');
            INSERT INTO tokens (id, who, expires) VALUES ('tok-leg-1', 'admin', 9999999999.0);
            INSERT INTO worker_health (id, ts) VALUES ('worker-1', 15.0);
        """)
        conn.commit()


def test_fresh_sqlite_migration_and_cli_commands():
    with tempfile.TemporaryDirectory() as td:
        db_url = "sqlite:///" + (Path(td) / "fresh.db").as_posix()
        assert _run_cli("pending", db_url).returncode == 2
        assert _run_cli("current", db_url).stdout.strip() == "<none>"
        hist = _run_cli("history", db_url)
        assert hist.returncode == 0
        assert "0001_baseline" in hist.stdout and "0003_device_baselines" in hist.stdout

        up = _run_cli("upgrade", db_url)
        assert up.returncode == 0, up.stderr
        assert "revision=0003_device_baselines" in up.stdout

        assert _run_cli("current", db_url).stdout.strip() == "0003_device_baselines"
        assert _run_cli("pending", db_url).returncode == 0
        st = _run_cli("status", db_url)
        assert st.returncode == 0 and "up_to_date=True" in st.stdout
        val = _run_cli("validate", db_url)
        assert val.returncode == 0 and "PASS: schema valid" in val.stdout

        # Rerun when already current is idempotent
        up2 = _run_cli("upgrade", db_url)
        assert up2.returncode == 0, up2.stderr


def test_legacy_9_table_upgrade_and_backup_restore_on_copy():
    migrate = _import_migrate()
    with tempfile.TemporaryDirectory() as td:
        orig = Path(td) / "legacy.db"
        backup = Path(td) / "legacy-backup.db"
        copy_db = Path(td) / "legacy-copy.db"
        _create_legacy_9_table_sqlite(orig)
        shutil.copy2(orig, backup)
        shutil.copy2(backup, copy_db)

        engine = create_engine("sqlite:///" + copy_db.as_posix())
        try:
            res = migrate.upgrade_database(engine)
            assert res["revision"] == "0003_device_baselines" and res["tables"] == 16
            with engine.connect() as c:
                assert c.execute(text("SELECT COUNT(*) FROM events")).scalar_one() == 1
                assert c.execute(text("SELECT COUNT(*) FROM jobs")).scalar_one() == 1
                assert c.execute(text("SELECT COUNT(*) FROM incidents")).scalar_one() == 1
                assert c.execute(text("SELECT COUNT(*) FROM labels")).scalar_one() == 1
                assert c.execute(text("SELECT COUNT(*) FROM audit")).scalar_one() == 1
                assert c.execute(text("SELECT COUNT(*) FROM users")).scalar_one() == 3
                assert c.execute(text("SELECT COUNT(*) FROM models")).scalar_one() == 1
                assert c.execute(text("SELECT COUNT(*) FROM tokens")).scalar_one() == 1
                assert c.execute(text("SELECT COUNT(*) FROM worker_health")).scalar_one() == 1
                assert "context" in {col["name"] for col in inspect(c).get_columns("events")}
                assert "model_bytes" in set(inspect(c).get_table_names())
        finally:
            engine.dispose()

        # Backup remains untouched at legacy state and can restore cleanly
        restored = Path(td) / "restored.db"
        shutil.copy2(backup, restored)
        with closing(sqlite3.connect(restored)) as conn:
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            assert "alembic_version" not in tables
            assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1


def test_unsupported_schema_and_unknown_revision_fail_safely():
    migrate = _import_migrate()
    with tempfile.TemporaryDirectory() as td:
        # Missing core table
        p1 = Path(td) / "missing_table.db"
        with closing(sqlite3.connect(p1)) as conn:
            conn.execute("CREATE TABLE events (id TEXT PRIMARY KEY)")
            conn.commit()
        e1 = create_engine("sqlite:///" + p1.as_posix())
        try:
            with pytest.raises(migrate.SchemaValidationError, match="missing core tables"):
                migrate.upgrade_database(e1)
        finally:
            e1.dispose()

        # Missing required column
        p2 = Path(td) / "missing_col.db"
        _create_legacy_9_table_sqlite(p2)
        with closing(sqlite3.connect(p2)) as conn:
            conn.execute("ALTER TABLE events RENAME TO events_old")
            conn.execute("CREATE TABLE events (id TEXT PRIMARY KEY, source TEXT, external TEXT)")
            conn.commit()
        e2 = create_engine("sqlite:///" + p2.as_posix())
        try:
            with pytest.raises(migrate.SchemaValidationError, match="missing required columns"):
                migrate.upgrade_database(e2)
        finally:
            e2.dispose()

        # Unknown revision in alembic_version
        p3 = Path(td) / "unknown_rev.db"
        e3 = create_engine("sqlite:///" + p3.as_posix())
        try:
            migrate.upgrade_database(e3)
            with e3.begin() as c:
                c.execute(text("UPDATE alembic_version SET version_num = '9999_unknown'"))
            with pytest.raises(migrate.SchemaValidationError, match="Unknown database revision"):
                migrate.upgrade_database(e3)
        finally:
            e3.dispose()


def test_concurrent_sqlite_migrations_and_baseline_downgrade_blocked():
    migrate = _import_migrate()
    with tempfile.TemporaryDirectory() as td:
        db_url = "sqlite:///" + (Path(td) / "conc.db").as_posix()
        engine = create_engine(db_url, connect_args={"timeout": 30})
        try:
            with ThreadPoolExecutor(4) as pool:
                results = list(pool.map(lambda _: migrate.upgrade_database(engine), range(4)))
            assert all(r["revision"] == "0003_device_baselines" and r["ok"] for r in results)
        finally:
            engine.dispose()

        # Baseline destructive downgrade raises RuntimeError
        from migrations.versions import __name__ as _  # noqa: F401
        import importlib.util
        spec = importlib.util.spec_from_file_location("m0001", ROOT / "migrations" / "versions" / "0001_baseline.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        with pytest.raises(RuntimeError, match="disabled"):
            mod.downgrade()


def test_failed_migration_does_not_advance_revision():
    migrate = _import_migrate()
    with tempfile.TemporaryDirectory() as td:
        db_url = "sqlite:///" + (Path(td) / "fail.db").as_posix()
        engine = create_engine(db_url)
        try:
            with engine.connect() as conn:
                from alembic import command
                command.upgrade(migrate._alembic_config(conn), "0001_baseline")
                conn.commit()
                assert migrate.get_current_revision(conn) == "0001_baseline"
            with patch("alembic.command.upgrade", side_effect=RuntimeError("simulated crash")):
                with pytest.raises(RuntimeError, match="simulated crash"):
                    migrate.upgrade_database(engine)
            with engine.connect() as conn:
                assert migrate.get_current_revision(conn) == "0001_baseline"
            # Recover cleanly on retry
            res = migrate.upgrade_database(engine)
            assert res["revision"] == "0003_device_baselines"
        finally:
            engine.dispose()


def test_api_auto_migrate_zero_fails_fast_on_unmigrated_db():
    with tempfile.TemporaryDirectory() as td:
        db_url = "sqlite:///" + (Path(td) / "unmigrated.db").as_posix()
        env = {k: v for k, v in os.environ.items() if k not in ("SECURENET_HOSTED", "VERCEL", "DEMO")}
        env.update({
            "DATABASE_URL": db_url,
            "AUTO_MIGRATE": "0",
            "SOURCE_KEY": "m" * 32,
            "ADMIN_PASSWORD": "test-admin-password-1",
            "ANALYST_PASSWORD": "test-analyst-password-1",
            "VIEWER_PASSWORD": "test-viewer-password-1",
            "MODEL_DIR": str(Path(td) / "models"),
        })
        proc = subprocess.run(
            [sys.executable, "-B", "-c", textwrap.dedent("""
                from fastapi.testclient import TestClient
                import api
                try:
                    with TestClient(api.app):
                        pass
                except Exception as exc:
                    print(type(exc).__name__, str(exc))
                    raise SystemExit(42)
            """)],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode == 42, f"Expected startup failure, got {proc.returncode}: {proc.stdout}\n{proc.stderr}"
        assert "SchemaValidationError" in proc.stdout


def test_migrate_cli_does_not_leak_credentials_on_error():
    env = {k: v for k, v in os.environ.items() if k not in ("SECURENET_HOSTED", "VERCEL")}
    env["DATABASE_URL"] = "postgresql+psycopg://secret_user:super_secret_pw@127.0.0.1:1/nonexistent"
    proc = subprocess.run(
        [sys.executable, "-B", "migrate.py", "status"],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert proc.returncode != 0
    combined = proc.stdout + proc.stderr
    assert "super_secret_pw" not in combined
    assert "secret_user" not in combined


@pytest.mark.skipif(not PG_MIGRATE_URL, reason="SENTINEL_PG_MIGRATE_URL not configured")
def test_postgresql_migration_fresh_existing_and_concurrent():
    migrate = _import_migrate()
    from sqlalchemy.engine import make_url
    base = make_url(PG_MIGRATE_URL)
    admin_engine = create_engine(PG_MIGRATE_URL, isolation_level="AUTOCOMMIT", hide_parameters=True)
    test_db_fresh = f"mig_fresh_{os.getpid()}"
    test_db_exist = f"mig_exist_{os.getpid()}"
    try:
        with admin_engine.connect() as c:
            for name in (test_db_fresh, test_db_exist):
                c.execute(text(f'DROP DATABASE IF EXISTS "{name}"'))
                c.execute(text(f'CREATE DATABASE "{name}"'))

        # A. Fresh PG database + concurrent upgrades
        e_fresh = create_engine(base.set(database=test_db_fresh), hide_parameters=True)
        try:
            with ThreadPoolExecutor(4) as pool:
                outs = list(pool.map(lambda _: migrate.upgrade_database(e_fresh), range(4)))
            assert all(r["revision"] == "0003_device_baselines" and r["dialect"] == "postgresql" for r in outs)
            with e_fresh.connect() as c:
                assert migrate.get_pending_revisions(c) == []
        finally:
            e_fresh.dispose()

        # B. Existing unversioned 15-table PG database preserving rows + model_bytes
        e_exist = create_engine(base.set(database=test_db_exist), hide_parameters=True)
        try:
            import db as app_db
            with e_exist.begin() as c:
                app_db.meta.create_all(c)
                c.execute(app_db.models.insert().values(id="pm1", ts=1.0, state="active", metrics={}, digest="d1"))
                c.execute(app_db.artifacts.insert().values(id="pm1", payload=b"\x01\x02\x03model"))
                c.execute(app_db.events.insert().values(
                    id="pe1", source="gateway", external="px1", actor="alice", context={"layer": "api"},
                    ts=2.0, kind="access", ip="192.0.2.1", size=0, target="r", authorized=1,
                    sensitive=0, session="ps1", features={}, score=10, version="pm1",
                ))
            res = migrate.upgrade_database(e_exist)
            assert res["revision"] == "0003_device_baselines"
            with e_exist.connect() as c:
                assert c.execute(text("SELECT payload FROM model_bytes WHERE id='pm1'")).scalar_one() == b"\x01\x02\x03model"
                assert c.execute(text("SELECT COUNT(*) FROM events")).scalar_one() == 1
                ixs = {i["name"] for i in inspect(c).get_indexes("events")}
                assert "ix_events_session_ts_ext" in ixs and "ix_events_session" not in ixs
        finally:
            e_exist.dispose()
    finally:
        with admin_engine.connect() as c:
            for name in (test_db_fresh, test_db_exist):
                c.execute(text(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    f"WHERE datname = '{name}' AND pid <> pg_backend_pid()"
                ))
                c.execute(text(f'DROP DATABASE IF EXISTS "{name}"'))
        admin_engine.dispose()


def test_device_baseline_upgrade_preserves_existing_rows():
    migrate = _import_migrate()
    engine = create_engine("sqlite:///:memory:")
    try:
        with engine.begin() as conn:
            migrate.command.upgrade(migrate._alembic_config(conn), "0002_indexes")
            conn.exec_driver_sql("INSERT INTO worker_health (id, ts) VALUES ('probe', 1)")
            assert migrate.get_pending_revisions(conn) == ["0003_device_baselines"]
        for _ in range(2):
            assert migrate.upgrade_database(engine)["revision"] == "0003_device_baselines"
        with engine.connect() as conn:
            assert conn.exec_driver_sql("SELECT ts FROM worker_health WHERE id='probe'").scalar_one() == 1
    finally:
        engine.dispose()
