"""SQLite online backup, concurrency, artifact, retention, and mocked PostgreSQL tests (Task 04C)."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import closing
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, text

import backup
import backup_common
from backup_common import (
    BackupError,
    ConfigError,
    LockBusyError,
    StorageError,
    file_lock,
    validate_backup_directory,
)
from verify_backup import compute_sqlite_snapshot, verify_backup_dir

ROOT = Path(__file__).resolve().parent


def _init_head_sqlite(db_path: Path) -> None:
    os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")
    url = f"sqlite:///{db_path.as_posix()}"
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    cfg.attributes["skip_logging_config"] = True
    eng = create_engine(url)
    try:
        with eng.connect() as conn:
            conn.execute(text("PRAGMA journal_mode=WAL"))
            conn.execute(text("PRAGMA foreign_keys=ON"))
            cfg.attributes["connection"] = conn
            command.upgrade(cfg, "head")
            conn.commit()
    finally:
        eng.dispose()


def _seed_representative_sqlite(db_path: Path, model_dir: Path | None = None, n_events: int = 30) -> dict:
    _init_head_sqlite(db_path)
    now_ts = time.time()
    blob = b"synthetic-model-bytes-payload-for-task-04c"
    blob_sha = hashlib.sha256(blob).hexdigest()
    model_id = "a" * 32
    fs_model_sha = None
    if model_dir is not None:
        model_dir.mkdir(parents=True, exist_ok=True)
        fs_model = model_dir / f"{model_id}.joblib"
        fs_model.write_bytes(blob)
        fs_model_sha = blob_sha

    with closing(sqlite3.connect(str(db_path), timeout=15.0)) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.executemany(
            "INSERT INTO users (id, password) VALUES (?, ?)",
            [("viewer", "h-v"), ("analyst", "h-a"), ("admin", "h-m")],
        )
        conn.execute(
            "INSERT INTO models (id, ts, state, metrics, digest) VALUES (?, ?, 'active', '{}', ?)",
            (model_id, now_ts - 500, blob_sha),
        )
        conn.execute(
            "INSERT INTO model_bytes (id, payload) VALUES (?, ?)",
            (model_id, blob),
        )
        for i in range(n_events):
            conn.execute(
                "INSERT INTO events (id, source, external, actor, context, ts, kind, ip, size, target, authorized, sensitive, session, features, score, version) "
                "VALUES (?, 'gateway', ?, ?, ?, ?, 'access', '192.0.2.1', 42, 'doc/a', 1, 0, ?, '{}', 25, ?)",
                (f"ev-{i}", f"ext-{i}", f"alice-{i % 3}", json.dumps({"layer": "api"}), now_ts - 600 + i, f"sess-{i % 4}", model_id),
            )
        conn.execute(
            "INSERT INTO jobs (id, event, created, attempts, error) VALUES ('job-1', 'ev-0', ?, 0, NULL)",
            (now_ts - 100,),
        )
        conn.execute(
            "INSERT INTO incidents (id, session, actor, source, ts, score, title, status, evidence, features, version) "
            "VALUES ('inc-1', 'sess-0', 'alice-0', 'gateway', ?, 90, 'Test alert', 'open', ?, '{}', ?)",
            (now_ts - 50, json.dumps({"event_ids": ["ev-0", "ev-4"], "signals": {"Rule": 90}}), model_id),
        )
        conn.execute(
            "INSERT INTO audit (id, ts, who, action, target, note) VALUES ('aud-1', ?, 'worker', 'alert', 'inc-1', 'created')",
            (now_ts - 50,),
        )
        conn.execute(
            "INSERT INTO devices (id, label, status, key_version, paired_by, paired_origin, paired_ts, last_seen_ts, last_sync_ts, pending_count, retry_count, failed_count, queue_capacity, security_log, defender_log, token_hash, session_expires_ts) "
            "VALUES ('001122334455', 'PC', 'paired', 1, 'admin', 'http://127.0.0.1:8000', ?, ?, ?, 0, 0, 0, 5000, 0, 1, 'tokhash', ?)",
            (now_ts - 1000, now_ts - 10, now_ts - 10, now_ts + 3600),
        )
        conn.execute(
            "INSERT INTO delivery_receipts (id, device_id, ts, accepted_count, duplicate_count, failed_count, status) "
            "VALUES ('rc-1', '001122334455', ?, 5, 0, 0, 'accepted')",
            (now_ts - 10,),
        )
        conn.execute(
            "INSERT INTO worker_health (id, ts) VALUES ('worker-a', ?)",
            (now_ts - 1,),
        )
        conn.execute(
            "INSERT INTO tokens (id, who, expires) VALUES ('tok-active', 'admin', ?)",
            (now_ts + 3600,),
        )
        conn.execute(
            "INSERT INTO device_pairings (id, code_hash, created_by, created_ts, expires_ts, used_ts, device_id) "
            "VALUES ('pair-1', 'codehash-1', 'admin', ?, ?, NULL, NULL)",
            (now_ts - 20, now_ts + 300),
        )
        conn.commit()
    return {"model_id": model_id, "model_sha256": blob_sha, "fs_model_sha": fs_model_sha}


def test_sqlite_online_backup_wal_with_artifacts_and_cli(tmp_path: Path):
    src = tmp_path / "app.db"
    models = tmp_path / "models"
    bdir = tmp_path / "backups"
    meta = _seed_representative_sqlite(src, model_dir=models)

    manifest = backup.create_backup(
        source=f"sqlite:///{src.as_posix()}",
        backup_dir=bdir,
        model_dir=models,
        env={"BACKUP_COMPRESS": "1", "BACKUP_VERIFY_ENABLED": "1"},
    )
    assert manifest["engine"] == "sqlite"
    assert manifest["schema_revision"] == "0003_device_baselines"
    assert manifest["verification"]["status"] == "verified"
    assert manifest["backup_format"] == "sqlite_online_gzip"
    assert manifest["row_counts"]["events"] == 30
    assert manifest["row_counts"]["incidents"] == 1
    assert any(a["storage"] == "database" and a["sha256"] == meta["model_sha256"] for a in manifest["artifacts"])
    assert any(a["storage"] == "filesystem" and a["sha256"] == meta["fs_model_sha"] for a in manifest["artifacts"])
    assert manifest["snapshot_digest"] == compute_sqlite_snapshot(src)["overall_sha256"]

    # CLI subcommands: list, inspect, verify, storage, status, retention (dry-run)
    for args in (
        ["list", "--backup-dir", str(bdir), "--json"],
        ["inspect", manifest["backup_id"], "--backup-dir", str(bdir), "--json"],
        ["verify", manifest["backup_id"], "--backup-dir", str(bdir), "--deep", "--json"],
        ["storage", "--backup-dir", str(bdir), "--source", str(src), "--model-dir", str(models), "--json"],
        ["status", "--backup-dir", str(bdir), "--json"],
        ["retention", "--backup-dir", str(bdir), "--json"],
    ):
        proc = subprocess.run(
            [sys.executable, "-B", "backup.py", *args],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode == 0, f"{args} failed: {proc.stderr}"
        parsed = json.loads(proc.stdout)
        assert parsed is not None


def test_sqlite_backup_during_active_ingestion_and_worker_updates(tmp_path: Path):
    src = tmp_path / "live.db"
    bdir = tmp_path / "backups"
    _seed_representative_sqlite(src, n_events=50)

    stop = threading.Event()
    errors: list[Exception] = []
    inserted = {"count": 0}

    def writer():
        try:
            with closing(sqlite3.connect(str(src), timeout=15.0)) as conn:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA busy_timeout=15000")
                i = 0
                while not stop.is_set() and i < 120:
                    eid = f"live-ev-{i}"
                    conn.execute(
                        "INSERT INTO events (id, source, external, actor, context, ts, kind, ip, size, target, authorized, sensitive, session, features, score, version) "
                        "VALUES (?, 'gateway', ?, 'bob', '{}', ?, 'access', '192.0.2.9', 10, 'r', 1, 0, 's-live', '{}', 10, 'm')",
                        (eid, f"lext-{i}", time.time()),
                    )
                    conn.execute(
                        "UPDATE jobs SET attempts = attempts + 0 WHERE id = 'job-1'"
                    )
                    conn.commit()
                    inserted["count"] += 1
                    i += 1
                    time.sleep(0.002)
        except Exception as exc:
            errors.append(exc)

    th = threading.Thread(target=writer)
    th.start()
    time.sleep(0.03)
    try:
        manifest = backup.create_backup(source=str(src), backup_dir=bdir, verify=True, env={})
    finally:
        stop.set()
        th.join(10)

    assert not errors, f"Concurrent writer failed: {errors}"
    assert inserted["count"] > 0
    assert manifest["verification"]["status"] == "verified"
    assert manifest["row_counts"]["events"] >= 50


def test_backup_refuses_agent_db_and_insufficient_storage(tmp_path: Path):
    agent_db = tmp_path / "agent.db"
    sqlite3.connect(str(agent_db)).close()
    bdir = tmp_path / "backups"
    with pytest.raises(ConfigError, match="agent.db"):
        backup.create_backup(source=str(agent_db), backup_dir=bdir, env={})

    src = tmp_path / "app.db"
    _seed_representative_sqlite(src, n_events=5)
    with pytest.raises(StorageError, match="Insufficient free disk space"):
        backup.create_backup(source=str(src), backup_dir=bdir, env={}, simulated_free_mb=1.0, min_free_space_mb=256)
    # No partial backup published
    published = [p for p in bdir.iterdir() if p.is_dir() and not p.name.startswith(".")]
    assert published == []


def test_concurrent_backup_prevention_and_interrupted_cleanup(tmp_path: Path):
    src = tmp_path / "app.db"
    bdir = tmp_path / "backups"
    _seed_representative_sqlite(src, n_events=5)
    bdir.mkdir()

    lock_path = bdir / backup_common.BACKUP_LOCK_FILENAME
    with file_lock(lock_path, timeout=0.0, label="backup"):
        with pytest.raises(LockBusyError):
            backup.create_backup(source=str(src), backup_dir=bdir, env={})

    # Interrupted backup must clean up .tmp-* directory and leave no corrupt published backup
    with patch("backup._sqlite_backup_online", side_effect=KeyboardInterrupt("simulated interrupt")):
        with pytest.raises(KeyboardInterrupt):
            backup.create_backup(source=str(src), backup_dir=bdir, env={})
    assert [p for p in bdir.iterdir() if p.name.startswith(".tmp-")] == []
    assert backup.list_backups(bdir) == []


def test_backup_retention_never_deletes_last_known_good_verified(tmp_path: Path):
    src = tmp_path / "app.db"
    bdir = tmp_path / "backups"
    _seed_representative_sqlite(src, n_events=5)

    m1 = backup.create_backup(source=str(src), backup_dir=bdir, verify=True, env={})
    m2 = backup.create_backup(source=str(src), backup_dir=bdir, verify=True, env={})
    # Age both backups far past retention_days
    old_ts = time.time() - 30 * 86400
    for m in (m1, m2):
        mp = bdir / m["backup_id"] / "manifest.json"
        data = json.loads(mp.read_text(encoding="utf-8"))
        data["created_ts"] = old_ts + (10 if m["backup_id"] == m2["backup_id"] else 0)
        mp.write_text(json.dumps(data, indent=2), encoding="utf-8")

    # Dry-run deletes nothing
    preview = backup.apply_backup_retention(bdir, retention_days=7, max_count=1, apply=False)
    assert preview["protected_last_good"] == m2["backup_id"]
    assert len(preview["candidates"]) == 1 and preview["deleted"] == []
    assert (bdir / m1["backup_id"]).is_dir() and (bdir / m2["backup_id"]).is_dir()

    # Apply deletes older backup m1, NEVER deletes last known good verified backup m2
    applied = backup.apply_backup_retention(bdir, retention_days=7, max_count=1, apply=True)
    assert applied["deleted"] == [m1["backup_id"]]
    assert not (bdir / m1["backup_id"]).exists()
    assert (bdir / m2["backup_id"]).is_dir()


def test_mocked_postgresql_backup_command_and_credential_safety(tmp_path: Path):
    """Unit test (mocked PG): validates pg_dump argv, PGPASSFILE handling, version check, and redaction."""
    pg_url = "postgresql+psycopg://sentinel_backup:SuperSecretPgPass!@db.internal:5432/ids?sslmode=verify-full"
    bdir = tmp_path / "pg-backups"
    captured: dict = {}

    def fake_run(argv, env=None, capture_output=True, text=True, timeout=None, shell=False):
        assert shell is False
        assert "SuperSecretPgPass!" not in " ".join(argv)
        assert "SuperSecretPgPass!" not in (env or {}).get("PGPASSWORD", "")
        if argv[0] == "pg_dump" and "--version" in argv:
            return MagicMock(returncode=0, stdout="pg_dump (PostgreSQL) 17.12", stderr="")
        if argv[0] == "pg_dump":
            captured["argv"] = argv
            captured["pgpass_file"] = (env or {}).get("PGPASSFILE")
            captured["sslmode"] = (env or {}).get("PGSSLMODE")
            assert captured["pgpass_file"] and Path(captured["pgpass_file"]).is_file()
            assert "SuperSecretPgPass!" in Path(captured["pgpass_file"]).read_text(encoding="utf-8")
            out_idx = argv.index("--file") + 1
            Path(argv[out_idx]).write_bytes(b"PGDMP" + b"\x00" * 64)
            return MagicMock(returncode=0, stdout="", stderr="")
        if argv[0] == "pg_restore" and "--version" in argv:
            return MagicMock(returncode=0, stdout="pg_restore (PostgreSQL) 17.12", stderr="")
        if argv[0] == "pg_restore" and "--list" in argv:
            lines = [f"{i}; 0 {i} TABLE public {t} sentinel_migrate" for i, t in enumerate(sorted(backup_common.EXPECTED_TABLES), 1)]
            lines.append("99; 0 99 TABLE public alembic_version sentinel_migrate")
            return MagicMock(returncode=0, stdout="\n".join(lines), stderr="")
        raise AssertionError(f"Unexpected subprocess call: {argv}")

    fake_meta = {
        "server_version_num": 170012,
        "server_version": "17.12",
        "server_major": 17,
        "db_size_bytes": 1024 * 1024,
        "schema_revision": "0002_indexes",
        "row_counts": {t: 0 for t in sorted(backup_common.EXPECTED_TABLES)},
        "artifacts": [],
        "referenced_model_ids": set(),
    }
    with patch("backup._inspect_pg_metadata", return_value=fake_meta), patch("subprocess.run", side_effect=fake_run):
        manifest = backup.create_backup(source=pg_url, backup_dir=bdir, verify=True, env={})

    assert manifest["engine"] == "postgresql"
    assert manifest["backup_format"] == "pg_custom"
    assert manifest["verification"]["status"] == "verified"
    assert captured["sslmode"] == "verify-full"
    assert "--format=custom" in captured["argv"]
    assert "--no-owner" in captured["argv"]
    # Temporary PGPASSFILE must be wiped and deleted after pg_dump exits
    assert not Path(captured["pgpass_file"]).exists()
    assert "SuperSecretPgPass!" not in json.dumps(manifest)

    # Incompatible client major < server major must fail cleanly
    with patch("backup.pg_client_version", return_value=(15, "pg_dump (PostgreSQL) 15.8")):
        with pytest.raises(BackupError, match="Incompatible pg_dump version"):
            backup._pg_dump_custom(pg_url, tmp_path / "x.dump", server_major=17)


def test_legacy_pre_alembic_sqlite_copy_backup_and_verify(tmp_path: Path):
    """Test backup/verify on a synthetic legacy 9-table DB (never touches live sentinel.db)."""
    legacy = tmp_path / "legacy9.db"
    bdir = tmp_path / "backups"
    with closing(sqlite3.connect(str(legacy))) as conn:
        conn.executescript("""
            CREATE TABLE events (id TEXT PRIMARY KEY, source TEXT, external TEXT, actor TEXT, ts REAL, kind TEXT, ip TEXT, size INTEGER, target TEXT, authorized INTEGER, sensitive INTEGER, session TEXT, features JSON, score INTEGER, version TEXT, UNIQUE(source, external));
            CREATE TABLE jobs (id TEXT PRIMARY KEY, event TEXT UNIQUE REFERENCES events(id), created REAL, attempts INTEGER, error TEXT);
            CREATE TABLE incidents (id TEXT PRIMARY KEY, session TEXT UNIQUE, actor TEXT, source TEXT, ts REAL, score INTEGER, title TEXT, status TEXT, evidence JSON, features JSON, version TEXT);
            CREATE TABLE audit (id TEXT PRIMARY KEY, ts REAL, who TEXT, action TEXT, target TEXT, note TEXT);
            CREATE TABLE labels (id TEXT PRIMARY KEY, incident TEXT UNIQUE REFERENCES incidents(id), features JSON, verdict TEXT, ts REAL);
            CREATE TABLE models (id TEXT PRIMARY KEY, ts REAL, state TEXT, metrics JSON, digest TEXT);
            CREATE TABLE tokens (id TEXT PRIMARY KEY, who TEXT, expires REAL);
            CREATE TABLE users (id TEXT PRIMARY KEY, password TEXT);
            CREATE TABLE worker_health (id TEXT PRIMARY KEY, ts REAL);
            INSERT INTO models VALUES ('m1', 1.0, 'active', '{}', 'abc');
            INSERT INTO events VALUES ('e1', 'demo', 'x1', 'alice', 1.0, 'access', '192.0.2.1', 0, 't', 1, 0, 's1', '{}', 10, 'm1');
        """)
        conn.commit()
    manifest = backup.create_backup(source=str(legacy), backup_dir=bdir, verify=True, env={})
    assert manifest["schema_revision"] is None
    assert manifest["verification"]["status"] == "verified"
    vres = verify_backup_dir(bdir / manifest["backup_id"], deep=True)
    assert vres["checks"]["schema_kind"] == "legacy_pre_alembic"
    assert any("legacy pre-Alembic" in w for w in vres["warnings"])
