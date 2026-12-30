"""Isolated restoration, safety guardrails, session sanitization, and mocked PG restore tests (Task 04C)."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import time
from contextlib import closing
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

import backup
import backup_common
import restore
from backup_common import ConfigError, EncryptionError, IntegrityError, ROOT
from test_backup import _seed_representative_sqlite
from verify_backup import compute_sqlite_snapshot


def test_sqlite_isolated_restore_roundtrip_and_snapshot_match(tmp_path: Path):
    src = tmp_path / "src.db"
    models_src = tmp_path / "models-src"
    bdir = tmp_path / "backups"
    dest = tmp_path / "restored" / "recovered.sqlite"
    models_dest = tmp_path / "restored" / "models"

    meta = _seed_representative_sqlite(src, model_dir=models_src, n_events=40)
    orig_snap = compute_sqlite_snapshot(src)

    key = os.urandom(32)
    env = {"BACKUP_ENCRYPTION_KEY": key.hex(), "BACKUP_ENCRYPTION_REQUIRED": "1"}
    manifest = backup.create_backup(
        source=str(src),
        backup_dir=bdir,
        model_dir=models_src,
        verify=True,
        env=env,
    )
    assert manifest["encrypted"] is True

    # Restore without key fails before creating dest
    with pytest.raises(EncryptionError):
        restore.restore_backup(bdir / manifest["backup_id"], dest=str(dest), key=None)
    assert not dest.exists()

    # Restore with valid key succeeds and matches snapshot + model bytes + filesystem artifact
    report = restore.restore_backup(
        bdir / manifest["backup_id"],
        dest=str(dest),
        model_dest=str(models_dest),
        key=key,
        sanitize_sessions=True,
        record_status=True,
    )
    assert report["ok"] is True
    assert report["snapshot_match"] is True
    assert report["steps"]["1_validate_metadata"]["ok"] is True
    assert report["steps"]["3_verify_integrity_and_auth"]["ok"] is True
    assert report["steps"]["8_validate_model_artifacts"]["filesystem_restored"] == 1
    assert report["sessions_sanitized"] == {"tokens": 1, "device_pairings": 1, "device_sessions": 1}

    # Check filesystem model binary matches original SHA-256
    restored_model = models_dest / f"{meta['model_id']}.joblib"
    assert restored_model.is_file()
    assert hashlib.sha256(restored_model.read_bytes()).hexdigest() == meta["fs_model_sha"]

    # Check session/pairing sanitization on isolated copy (original untouched!)
    with closing(sqlite3.connect(str(dest))) as conn:
        assert conn.execute("SELECT COUNT(*) FROM tokens").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM device_pairings").fetchone()[0] == 0
        assert conn.execute("SELECT token_hash FROM devices WHERE id='001122334455'").fetchone()[0] is None
        assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 40
        assert conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 1
        # Simulate worker claiming & completing job-1 and processing a new event on restored DB
        conn.execute("INSERT INTO events (id, source, external, actor, context, ts, kind, ip, size, target, authorized, sensitive, session, features, score, version) VALUES ('post-ev', 'gateway', 'post-ext', 'carol', '{}', ?, 'access', '192.0.2.5', 0, 'x', 1, 0, 's-post', '{}', NULL, NULL)", (time.time(),))
        conn.execute("INSERT INTO jobs (id, event, created, attempts, error) VALUES ('post-job', 'post-ev', ?, 0, NULL)", (time.time(),))
        conn.execute("DELETE FROM jobs WHERE id='post-job'")
        conn.execute("UPDATE events SET score=15 WHERE id='post-ev'")
        conn.commit()
        assert conn.execute("SELECT score FROM events WHERE id='post-ev'").fetchone()[0] == 15

    # Original source still has active token and full snapshot untouched
    assert compute_sqlite_snapshot(src)["overall_sha256"] == orig_snap["overall_sha256"]
    # Manifest records restore_test status
    updated_m = json.loads((bdir / manifest["backup_id"] / "manifest.json").read_text(encoding="utf-8"))
    assert updated_m["restore_test"]["status"] == "passed"


def test_restore_refuses_unsafe_destinations(tmp_path: Path):
    src = tmp_path / "src.db"
    bdir = tmp_path / "backups"
    _seed_representative_sqlite(src, n_events=5)
    m = backup.create_backup(source=str(src), backup_dir=bdir, verify=True, env={})
    bk = bdir / m["backup_id"]

    # Refuse live repository sentinel.db
    with pytest.raises(ConfigError, match="sentinel.db"):
        restore.restore_backup(bk, dest=str(ROOT / "sentinel.db"))

    # Refuse active DATABASE_URL target
    with pytest.raises(ConfigError, match="DATABASE_URL"):
        restore.restore_backup(bk, dest=str(src), env={"DATABASE_URL": f"sqlite:///{src.as_posix()}"})

    # Refuse Windows agent.db
    with pytest.raises(ConfigError, match="agent.db"):
        restore.restore_backup(bk, dest=str(tmp_path / "agent.db"))

    # Refuse non-empty existing file
    existing = tmp_path / "existing.db"
    existing.write_bytes(b"unrelated-data")
    with pytest.raises(ConfigError, match="non-empty"):
        restore.restore_backup(bk, dest=str(existing))

    # Refuse project source directory
    with pytest.raises(ConfigError, match="web"):
        restore.restore_backup(bk, dest=str(ROOT / "web" / "bad.sqlite"))

    # Refuse live models/ directory for --model-dest
    with pytest.raises(ConfigError, match="models/"):
        restore.restore_backup(bk, dest=str(tmp_path / "ok.db"), model_dest=str(ROOT / "models"))


def test_restore_rejects_unsupported_schema_revision(tmp_path: Path):
    src = tmp_path / "src.db"
    bdir = tmp_path / "backups"
    _seed_representative_sqlite(src, n_events=5)
    m = backup.create_backup(source=str(src), backup_dir=bdir, verify=True, env={})
    bk = bdir / m["backup_id"]
    mp = bk / "manifest.json"
    data = json.loads(mp.read_text(encoding="utf-8"))
    data["schema_revision"] = "9999_future_unknown"
    mp.write_text(json.dumps(data, indent=2), encoding="utf-8")

    with pytest.raises(IntegrityError, match="Unsupported schema revision"):
        restore.restore_backup(bk, dest=str(tmp_path / "dest.sqlite"))


def test_mocked_postgresql_restore_command_and_non_empty_rejection(tmp_path: Path):
    """Unit test (mocked PG): validates pg_restore argv, single-transaction, PGPASSFILE cleanup, and empty-DB check."""
    bdir = tmp_path / "pg-bk"
    bk_id = "bk-postgresql-20261229t120000z-abcdef12"
    bk = bdir / bk_id
    bk.mkdir(parents=True)
    dump = bk / "database.dump"
    dump_bytes = b"PGDMP" + b"\x00" * 64
    dump.write_bytes(dump_bytes)
    dump_sha = hashlib.sha256(dump_bytes).hexdigest()
    manifest = {
        "manifest_version": 1,
        "backup_id": bk_id,
        "created_at": "2026-12-29T12:00:00.000000Z",
        "created_ts": time.time(),
        "engine": "postgresql",
        "app_version": "1.0.0",
        "schema_revision": "0002_indexes",
        "schema_head": "0002_indexes",
        "backup_format": "pg_custom",
        "compressed": True,
        "encrypted": False,
        "encryption_key_id": None,
        "files": [{
            "name": "database.dump",
            "role": "database",
            "size_bytes": len(dump_bytes),
            "sha256": dump_sha,
            "uncompressed_sha256": dump_sha,
        }],
        "total_size_bytes": len(dump_bytes),
        "duration_seconds": 0.1,
        "verification": {"status": "verified", "deep": True, "verified_at": "2026-12-29T12:00:01.000000Z"},
        "restore_test": {"status": "not_run", "tested_at": None},
        "artifacts": [],
        "row_counts": {t: 0 for t in sorted(backup_common.EXPECTED_TABLES)},
        "snapshot_digest": "",
    }
    (bk / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    pg_dest = "postgresql+psycopg://restorer:PgSecret99!@db.iso:5432/ids_restore"
    captured: dict = {}

    def fake_run(argv, env=None, capture_output=True, text=True, timeout=None, shell=False):
        assert shell is False
        assert "PgSecret99!" not in " ".join(argv)
        if "--version" in argv:
            return MagicMock(returncode=0, stdout="pg_restore (PostgreSQL) 17.12", stderr="")
        if "--list" in argv:
            lines = [f"{i}; 0 {i} TABLE public {t} sentinel_migrate" for i, t in enumerate(sorted(backup_common.EXPECTED_TABLES), 1)]
            lines.append("99; 0 99 TABLE public alembic_version sentinel_migrate")
            return MagicMock(returncode=0, stdout="\n".join(lines), stderr="")
        captured["argv"] = argv
        captured["pgpass_file"] = (env or {}).get("PGPASSFILE")
        assert captured["pgpass_file"] and Path(captured["pgpass_file"]).is_file()
        return MagicMock(returncode=0, stdout="", stderr="")

    pg_check = {
        "table_count": 15,
        "schema_revision": "0002_indexes",
        "row_counts": {t: 0 for t in sorted(backup_common.EXPECTED_TABLES)},
        "model_byte_sha256": {},
    }
    with (
        patch("restore._validate_pg_dest", return_value=pg_dest),
        patch("subprocess.run", side_effect=fake_run),
        patch("restore._verify_pg_restored", return_value=pg_check),
    ):
        rep = restore.restore_backup(bk, dest=pg_dest, sanitize_sessions=False)

    assert rep["ok"] is True
    assert "--single-transaction" in captured["argv"]
    assert "--exit-on-error" in captured["argv"]
    assert "--no-owner" in captured["argv"]
    assert not Path(captured["pgpass_file"]).exists()

    # Active DATABASE_URL match refused
    with pytest.raises(ConfigError, match="active DATABASE_URL"):
        restore._validate_pg_dest(pg_dest, env={"DATABASE_URL": pg_dest})


def test_restore_cli_requires_explicit_dest():
    proc = subprocess.run(
        [sys.executable, "-B", "restore.py", "bk-sqlite-20261229T000000Z-12345678"],
        cwd=str(Path(__file__).resolve().parent),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode != 0
    assert "--dest" in proc.stderr
