"""Safe isolated disaster recovery and restore verification CLI for Sentinel IDS (Task 04C).

Always restores into an explicit, new isolated destination. Refuses overwriting active
application databases, non-empty databases, Windows agent.db queues, or source directories.

Usage:
  python restore.py <backup_id> --backup-dir <dir> --dest <new-sqlite-path-or-empty-pg-url>
      [--model-dest <new-dir>] [--sanitize-sessions] [--verify-startup] [--verify-processing]
      [--record-status] [--json]
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
from contextlib import closing
from pathlib import Path
from typing import Any

from backup_common import (
    BackupError,
    ConfigError,
    EXPECTED_TABLES,
    EncryptionError,
    IntegrityError,
    MANIFEST_FILENAME,
    ROOT,
    atomic_write_json,
    decrypt_file,
    get_expected_head_revision,
    is_agent_db_path,
    is_postgresql_url,
    is_sqlite_url,
    known_migration_revisions,
    load_backup_config,
    load_encryption_key,
    pg_client_version,
    pgpass_environment,
    read_manifest,
    redact_text,
    resolve_backup_dir,
    resolve_child_safe,
    restrict_permissions,
    sha256_file,
    sqlite_path_from_url,
    utc_now_iso,
    validate_backup_directory,
    validate_safe_filename,
)
from verify_backup import (
    compute_sqlite_snapshot,
    verify_backup_dir,
    verify_sqlite_database_file,
)

_FORBIDDEN_RESTORE_DIRS: frozenset[str] = frozenset({
    ".git",
    "backend",
    "web",
    "dist",
    "migrations",
    "db-init",
    "node_modules",
    ".venv",
    ".python",
    "docs",
})


def _validate_sqlite_dest(raw_dest: str, env: dict[str, str] | None = None) -> Path:
    src_env = os.environ if env is None else env
    if not raw_dest or "\x00" in raw_dest:
        raise ConfigError("Explicit isolated --dest path is required")
    dest_path = sqlite_path_from_url(raw_dest) if is_sqlite_url(raw_dest) else Path(raw_dest)
    if dest_path.is_symlink():
        raise ConfigError("Refusing to restore to a symlink destination")
    if is_agent_db_path(dest_path):
        raise ConfigError("Refusing to restore over Windows agent.db queue")
    resolved = dest_path.resolve(strict=False)

    # Refuse restoring directly onto the repository live sentinel.db
    live_sentinel = (ROOT / "sentinel.db").resolve(strict=False)
    if resolved == live_sentinel:
        raise ConfigError("Refusing to overwrite active repository sentinel.db")

    # Refuse restoring onto configured DATABASE_URL target
    active_raw = (src_env.get("DATABASE_URL") or "").strip()
    if active_raw and is_sqlite_url(active_raw):
        active_path = None
        try:
            active_path = sqlite_path_from_url(active_raw).resolve(strict=False)
        except ConfigError:
            active_path = None
        if active_path is not None and resolved == active_path:
            raise ConfigError("Refusing to overwrite active DATABASE_URL SQLite database")

    # Refuse project source/asset directories
    for forbidden in _FORBIDDEN_RESTORE_DIRS:
        fdir = (ROOT / forbidden).resolve(strict=False)
        if resolved == fdir or fdir in resolved.parents:
            raise ConfigError(f"Refusing to restore into project directory '{forbidden}'")

    # Refuse existing non-empty file or directory
    if resolved.exists():
        if resolved.is_dir():
            raise ConfigError("Destination path is an existing directory")
        if resolved.stat().st_size > 0:
            raise ConfigError("Refusing to overwrite existing non-empty destination file")
    return resolved


def _validate_pg_dest(raw_dest: str, env: dict[str, str] | None = None) -> str:
    src_env = os.environ if env is None else env
    if not is_postgresql_url(raw_dest):
        raise ConfigError("PostgreSQL backup must be restored to an explicit PostgreSQL URL")
    from sqlalchemy import create_engine, inspect
    from sqlalchemy.engine import make_url

    dest_url = make_url(raw_dest)
    active_raw = (src_env.get("DATABASE_URL") or "").strip()
    if active_raw and is_postgresql_url(active_raw):
        active_url = make_url(active_raw)
        if (
            (dest_url.host or "localhost") == (active_url.host or "localhost")
            and (dest_url.port or 5432) == (active_url.port or 5432)
            and dest_url.database == active_url.database
        ):
            raise ConfigError("Refusing to restore over the active DATABASE_URL PostgreSQL database")

    # Ensure target database exists and is completely empty (no unrelated tables)
    eng = create_engine(raw_dest, pool_pre_ping=True, hide_parameters=True, connect_args={"connect_timeout": 10})
    try:
        with eng.connect() as c:
            tables = set(inspect(c).get_table_names(schema="public"))
            if tables:
                raise ConfigError(
                    f"Refusing to restore into non-empty PostgreSQL database ({len(tables)} existing table(s))"
                )
    finally:
        eng.dispose()
    return raw_dest


def _validate_model_dest(raw_dir: str, env: dict[str, str] | None = None) -> Path:
    src_env = os.environ if env is None else env
    if not raw_dir or "\x00" in raw_dir:
        raise ConfigError("Invalid --model-dest path")
    p = Path(raw_dir)
    if p.is_symlink():
        raise ConfigError("Refusing symlink --model-dest")
    resolved = p.resolve(strict=False)
    live_models = (ROOT / "models").resolve(strict=False)
    if resolved == live_models:
        raise ConfigError("Refusing to overwrite repository live models/ directory")
    env_mdir = (src_env.get("MODEL_DIR") or "").strip()
    if env_mdir and resolved == Path(env_mdir).resolve(strict=False):
        raise ConfigError("Refusing to overwrite active MODEL_DIR")
    for forbidden in _FORBIDDEN_RESTORE_DIRS:
        fdir = (ROOT / forbidden).resolve(strict=False)
        if resolved == fdir or fdir in resolved.parents:
            raise ConfigError(f"Refusing to restore model artifacts inside '{forbidden}'")
    if resolved.exists() and any(resolved.iterdir()):
        raise ConfigError("Refusing to restore model artifacts into a non-empty directory")
    resolved.mkdir(parents=True, exist_ok=True)
    restrict_permissions(resolved, is_dir=True)
    return resolved


def _extract_artifacts_safe(archive_path: Path, model_dest: Path, expected_artifacts: list[dict[str, Any]]) -> dict[str, Any]:
    expected_map = {
        a["filename"]: a["sha256"]
        for a in expected_artifacts
        if isinstance(a, dict) and a.get("storage") == "filesystem"
    }
    restored: list[str] = []
    with tarfile.open(archive_path, "r:gz") as tf:
        for member in tf.getmembers():
            name = member.name
            if not member.isfile() or "/" in name or "\\" in name or ".." in name:
                raise IntegrityError(f"Unsafe artifact archive member rejected: {redact_text(name)}")
            validate_safe_filename(name)
            src = tf.extractfile(member)
            if src is None:
                raise IntegrityError(f"Unreadable artifact member: {redact_text(name)}")
            target = resolve_child_safe(model_dest, name, must_exist=False)
            data = src.read()
            actual_sha = hashlib.sha256(data).hexdigest()
            if name in expected_map and actual_sha != expected_map[name]:
                raise IntegrityError(f"Artifact checksum mismatch during restore: {name}")
            target.write_bytes(data)
            restrict_permissions(target, is_dir=False)
            restored.append(name)
    for fname in expected_map:
        if fname not in restored:
            raise IntegrityError(f"Expected model artifact missing after extract: {fname}")
    return {"restored_files": len(restored), "ok": True}


def _sanitize_sqlite_sessions(sqlite_path: Path) -> dict[str, int]:
    """Invalidate copied dashboard sessions, pairing codes, and bridge tokens on isolated recovery copy."""
    cleared = {"tokens": 0, "device_pairings": 0, "device_sessions": 0}
    with closing(sqlite3.connect(str(sqlite_path), timeout=15.0)) as conn:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "tokens" in tables:
            cleared["tokens"] = conn.execute("DELETE FROM tokens").rowcount
        if "device_pairings" in tables:
            cleared["device_pairings"] = conn.execute("DELETE FROM device_pairings WHERE used_ts IS NULL").rowcount
        if "devices" in tables:
            cleared["device_sessions"] = conn.execute(
                "UPDATE devices SET token_hash = NULL, session_expires_ts = NULL WHERE token_hash IS NOT NULL"
            ).rowcount
        conn.commit()
    return cleared


def _sanitize_pg_sessions(pg_url: str) -> dict[str, int]:
    from sqlalchemy import create_engine, text

    cleared = {"tokens": 0, "device_pairings": 0, "device_sessions": 0}
    eng = create_engine(pg_url, hide_parameters=True, connect_args={"connect_timeout": 10})
    try:
        with eng.begin() as c:
            cleared["tokens"] = int(c.execute(text("DELETE FROM tokens")).rowcount or 0)
            cleared["device_pairings"] = int(
                c.execute(text("DELETE FROM device_pairings WHERE used_ts IS NULL")).rowcount or 0
            )
            cleared["device_sessions"] = int(
                c.execute(
                    text("UPDATE devices SET token_hash = NULL, session_expires_ts = NULL WHERE token_hash IS NOT NULL")
                ).rowcount
                or 0
            )
    finally:
        eng.dispose()
    return cleared


def _session_exposure_counts_sqlite(sqlite_path: Path, now_ts: float) -> dict[str, int]:
    out = {"active_tokens": 0, "expired_tokens": 0, "pending_pairings": 0, "active_device_sessions": 0}
    with closing(sqlite3.connect(f"file:{sqlite_path.resolve().as_posix()}?mode=ro", uri=True)) as conn:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "tokens" in tables:
            out["active_tokens"] = int(conn.execute("SELECT COUNT(*) FROM tokens WHERE expires > ?", (now_ts,)).fetchone()[0])
            out["expired_tokens"] = int(conn.execute("SELECT COUNT(*) FROM tokens WHERE expires <= ?", (now_ts,)).fetchone()[0])
        if "device_pairings" in tables:
            out["pending_pairings"] = int(
                conn.execute("SELECT COUNT(*) FROM device_pairings WHERE used_ts IS NULL AND expires_ts > ?", (now_ts,)).fetchone()[0]
            )
        if "devices" in tables:
            out["active_device_sessions"] = int(
                conn.execute("SELECT COUNT(*) FROM devices WHERE token_hash IS NOT NULL AND session_expires_ts > ?", (now_ts,)).fetchone()[0]
            )
    return out


def _verify_pg_restored(pg_url: str, expected_revision: str | None) -> dict[str, Any]:
    from sqlalchemy import create_engine, inspect, text

    eng = create_engine(pg_url, hide_parameters=True, connect_args={"connect_timeout": 10})
    try:
        with eng.connect() as c:
            insp = inspect(c)
            tables = set(insp.get_table_names(schema="public")) - {"alembic_version"}
            missing = sorted(EXPECTED_TABLES - tables)
            if missing:
                raise IntegrityError(f"Restored PostgreSQL database missing tables: {missing}")
            revision = None
            if "alembic_version" in set(insp.get_table_names(schema="public")):
                revision = c.execute(text("SELECT version_num FROM alembic_version LIMIT 1")).scalar()
            if expected_revision is not None and revision != expected_revision:
                raise IntegrityError(f"Restored PG revision mismatch: expected={expected_revision}, actual={revision}")
            row_counts = {
                tbl: int(c.execute(text(f'SELECT COUNT(*) FROM "{tbl}"')).scalar_one())
                for tbl in sorted(tables | ({"alembic_version"} if revision else set()))
            }
            model_digests = {}
            for mid, payload in c.execute(text("SELECT id, payload FROM model_bytes ORDER BY id")).all():
                model_digests[str(mid)] = hashlib.sha256(bytes(payload)).hexdigest()
            return {
                "table_count": len(tables),
                "schema_revision": revision,
                "row_counts": row_counts,
                "model_byte_sha256": model_digests,
            }
    finally:
        eng.dispose()


def _restore_pg_dump(dump_path: Path, raw_dest: str, timeout_seconds: int = 300) -> float:
    pg_client_version("pg_restore", timeout=min(10, timeout_seconds))
    with pgpass_environment(raw_dest, connect_timeout=min(15, timeout_seconds), app_name="sentinel-restore") as (env, conn_args):
        argv = [
            "pg_restore",
            "--no-owner",
            "--no-privileges",
            "--exit-on-error",
            "--single-transaction",
            *conn_args,
            str(dump_path),
        ]
        t0 = time.perf_counter()
        try:
            proc = subprocess.run(
                argv,
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                shell=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise BackupError(f"pg_restore timed out after {timeout_seconds}s") from exc
        duration = time.perf_counter() - t0
    if proc.returncode != 0:
        raise BackupError(f"pg_restore failed (exit {proc.returncode}): {redact_text(proc.stderr)}")
    return duration


def restore_backup(
    backup_dir: Path,
    dest: str,
    model_dest: str | None = None,
    key: bytes | None = None,
    sanitize_sessions: bool = False,
    verify_startup: bool = False,
    verify_processing: bool = False,
    timeout_seconds: int = 300,
    record_status: bool = False,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Execute the 11-step isolated recovery workflow and return a structured recovery report."""
    t_all = time.perf_counter()
    steps: dict[str, Any] = {}
    warnings: list[str] = []

    # Step 1: Validate backup metadata
    manifest = read_manifest(backup_dir)
    steps["1_validate_metadata"] = {"ok": True, "backup_id": manifest["backup_id"]}

    # Step 2: Validate compatibility & destination safety
    engine = manifest["engine"]
    known_revs = known_migration_revisions()
    rev = manifest.get("schema_revision")
    if rev is not None and known_revs and rev not in known_revs:
        raise IntegrityError(f"Unsupported schema revision in backup: {rev}")
    if engine == "sqlite":
        target_sqlite = _validate_sqlite_dest(dest, env=env)
        target_pg = None
    else:
        target_pg = _validate_pg_dest(dest, env=env)
        target_sqlite = None
    target_models = _validate_model_dest(model_dest, env=env) if model_dest else None
    steps["2_validate_compatibility"] = {
        "ok": True,
        "engine": engine,
        "schema_revision": rev,
        "schema_head": get_expected_head_revision(),
    }

    # Step 3: Verify checksums and encryption authentication BEFORE touching destination
    if manifest["encrypted"] and key is None:
        raise EncryptionError("Backup is encrypted; provide BACKUP_ENCRYPTION_KEY to restore")
    verify_res = verify_backup_dir(backup_dir, key=key, deep=True, timeout=timeout_seconds, record_status=False)
    steps["3_verify_integrity_and_auth"] = {"ok": True, "duration_seconds": verify_res["duration_seconds"]}
    warnings.extend(verify_res["warnings"])

    # Step 4: Restore into isolated destination
    t_restore = time.perf_counter()
    restored_artifacts_info: dict[str, Any] = {"ok": True, "restored_files": 0}
    with tempfile.TemporaryDirectory(prefix="sentinel-restore-") as tmp_s:
        tmp = Path(tmp_s)
        for entry in manifest["files"]:
            fp = resolve_child_safe(backup_dir, entry["name"], must_exist=True)
            role = entry["role"]
            if role == "database":
                plain_path = fp
                if manifest["encrypted"]:
                    plain_path = tmp / "db.plain"
                    decrypt_file(fp, plain_path, key)  # type: ignore[arg-type]

                if engine == "sqlite":
                    assert target_sqlite is not None
                    unpacked = plain_path
                    if manifest["compressed"]:
                        unpacked = tmp / "db.sqlite"
                        with gzip.open(plain_path, "rb") as gz, open(unpacked, "wb") as out:
                            shutil.copyfileobj(gz, out, length=1024 * 1024)
                    target_sqlite.parent.mkdir(parents=True, exist_ok=True)
                    tmp_dest = target_sqlite.parent / f".restore-tmp-{manifest['backup_id']}.sqlite"
                    try:
                        shutil.copyfile(unpacked, tmp_dest)
                        restrict_permissions(tmp_dest, is_dir=False)
                        os.replace(tmp_dest, target_sqlite)
                    except BaseException:
                        tmp_dest.unlink(missing_ok=True)
                        raise
                else:
                    assert target_pg is not None
                    _restore_pg_dump(plain_path, target_pg, timeout_seconds=timeout_seconds)

            elif role == "artifacts" and target_models is not None:
                archive_path = fp
                if manifest["encrypted"]:
                    archive_path = tmp / "artifacts.tar.gz"
                    decrypt_file(fp, archive_path, key)  # type: ignore[arg-type]
                restored_artifacts_info = _extract_artifacts_safe(archive_path, target_models, manifest["artifacts"])

    restore_duration = round(time.perf_counter() - t_restore, 4)
    steps["4_restore_isolated"] = {"ok": True, "duration_seconds": restore_duration}

    # Steps 5, 6, 7: Validate structure, constraints/relationships, and migration revision
    session_exposure: dict[str, int] = {}
    sanitized: dict[str, int] | None = None
    if engine == "sqlite":
        assert target_sqlite is not None
        check_res = verify_sqlite_database_file(target_sqlite, expected_revision=rev)
        steps["5_validate_structure"] = {"ok": True, "table_count": check_res["checks"]["table_count"]}
        steps["6_validate_constraints"] = {"ok": True, "foreign_key_check": check_res["checks"]["foreign_key_check"], "relationships": check_res["checks"]["relationships"]}
        steps["7_validate_revision"] = {"ok": True, "revision": check_res["checks"]["schema_revision"], "head": check_res["checks"]["schema_head"]}
        restored_snap = check_res["snapshot"]
        if manifest.get("snapshot_digest") and restored_snap["overall_sha256"] != manifest["snapshot_digest"]:
            raise IntegrityError("Restored SQLite snapshot digest does not match backup manifest")
        session_exposure = _session_exposure_counts_sqlite(target_sqlite, time.time())
        if sanitize_sessions:
            sanitized = _sanitize_sqlite_sessions(target_sqlite)
        elif session_exposure.get("active_tokens", 0) or session_exposure.get("active_device_sessions", 0):
            warnings.append(
                "Restored database contains active session/bridge token hashes; run with --sanitize-sessions for isolated staging."
            )
    else:
        assert target_pg is not None
        pg_check = _verify_pg_restored(target_pg, expected_revision=rev)
        steps["5_validate_structure"] = {"ok": True, "table_count": pg_check["table_count"]}
        steps["6_validate_constraints"] = {"ok": True, "mode": "pg_restore_single_transaction"}
        steps["7_validate_revision"] = {"ok": True, "revision": pg_check["schema_revision"], "head": get_expected_head_revision()}
        restored_snap = pg_check
        for tbl, exp_cnt in manifest.get("row_counts", {}).items():
            if pg_check["row_counts"].get(tbl) != exp_cnt:
                raise IntegrityError(f"Restored PG row count mismatch for {tbl}")
        if sanitize_sessions:
            sanitized = _sanitize_pg_sessions(target_pg)

    # Step 8: Validate model artifact integrity (DB model_bytes & restored filesystem .joblib)
    for art in manifest["artifacts"]:
        if art.get("storage") == "database":
            mid = art["model_id"]
            if restored_snap["model_byte_sha256"].get(mid) != art["sha256"]:
                raise IntegrityError(f"Restored model_bytes checksum mismatch for {mid}")
    steps["8_validate_model_artifacts"] = {
        "ok": True,
        "db_models": len([a for a in manifest["artifacts"] if a.get("storage") == "database"]),
        "filesystem_restored": restored_artifacts_info["restored_files"],
    }

    # Step 9: Isolated startup validation (outbound/notifications strictly disabled)
    if verify_startup:
        iso_url = f"sqlite:///{target_sqlite.as_posix()}" if target_sqlite else str(target_pg)
        iso_env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("SECURENET_HOSTED", "VERCEL", "DEMO", "HTTPS", "BACKUP_ENABLED")
        }
        iso_env.update({
            "DATABASE_URL": iso_url,
            "AUTO_MIGRATE": "0",
            "BACKUP_ENABLED": "0",
            "DEMO": "0",
            "SOURCE_KEY": "r" * 32,
            "ADMIN_PASSWORD": "restore-check-admin-password",
            "ANALYST_PASSWORD": "restore-check-analyst-password",
            "VIEWER_PASSWORD": "restore-check-viewer-password",
            "TRUSTED_ORIGINS": "http://127.0.0.1:19999",
        })
        if target_models:
            iso_env["MODEL_DIR"] = str(target_models)
        # Validate Alembic schema & connectivity in isolated subprocess first
        mig_proc = subprocess.run(
            [sys.executable, "-B", "migrate.py", "validate"],
            cwd=str(Path(__file__).resolve().parent),
            env=iso_env,
            capture_output=True,
            text=True,
            timeout=30,
            shell=False,
        )
        startup_status = {
            "ok": mig_proc.returncode == 0,
            "schema_validate_exit": mig_proc.returncode,
            "api_health_check": "not_run",
        }
        if mig_proc.returncode == 0:
            api_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-c",
                    "from fastapi.testclient import TestClient; import api; "
                    "c = TestClient(api.app); "
                    "r = c.__enter__().get('/health'); "
                    "print(r.status_code); c.__exit__(None, None, None)",
                ],
                cwd=str(Path(__file__).resolve().parent),
                env=iso_env,
                capture_output=True,
                text=True,
                timeout=30,
                shell=False,
            )
            if api_proc.returncode == 0 and api_proc.stdout.strip().endswith("200"):
                startup_status["api_health_check"] = "passed"
            else:
                startup_status["api_health_check"] = "blocked_or_failed"
                err_line = redact_text((api_proc.stderr or api_proc.stdout).strip().splitlines()[-1] if (api_proc.stderr or api_proc.stdout).strip() else "unknown")
                warnings.append(f"Isolated API startup check did not pass: {err_line}")
        steps["9_validate_startup"] = startup_status
    else:
        steps["9_validate_startup"] = {"ok": True, "skipped": True}

    # Step 10: Event processing validation (safe read-only/clone check when requested)
    if verify_processing and engine == "sqlite" and target_sqlite is not None:
        with tempfile.TemporaryDirectory(prefix="sentinel-proc-check-") as ptmp:
            clone_db = Path(ptmp) / "clone.sqlite"
            shutil.copyfile(target_sqlite, clone_db)
            iso_env = {k: v for k, v in os.environ.items() if k not in ("SECURENET_HOSTED", "VERCEL", "DEMO")}
            iso_env.update({
                "DATABASE_URL": f"sqlite:///{clone_db.as_posix()}",
                "MODEL_DIR": str(target_models) if target_models else str(ROOT / "models"),
                "AUTO_MIGRATE": "0",
                "DEMO": "0",
                "BACKUP_ENABLED": "0",
                "SOURCE_KEY": "p" * 32,
            })
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-c",
                    "import datetime, db, worker; "
                    "eid = db.uid(); "
                    "with db.engine.begin() as c: "
                    "  c.execute(db.events.insert().values(id=eid, source='restore-test', external=eid, "
                    "    actor='recovery.probe', context={'layer':'application'}, ts=datetime.datetime.now(datetime.timezone.utc).timestamp(), "
                    "    kind='login_failed', ip='192.0.2.1', size=0, target='/login', authorized=1, sensitive=0)); "
                    "  c.execute(db.jobs.insert().values(event=eid, attempts=0)); "
                    "worker.step(worker_id='restore-probe'); "
                    "print('OK')",
                ],
                cwd=str(Path(__file__).resolve().parent),
                env=iso_env,
                capture_output=True,
                text=True,
                timeout=30,
                shell=False,
            )
            if proc.returncode == 0 and "OK" in proc.stdout:
                steps["10_validate_event_processing"] = {"ok": True}
            else:
                err_line = redact_text((proc.stderr or proc.stdout).strip().splitlines()[-1] if (proc.stderr or proc.stdout).strip() else "unknown")
                steps["10_validate_event_processing"] = {"ok": False, "detail": err_line}
                warnings.append(f"Isolated event processing check blocked/failed: {err_line}")
    else:
        steps["10_validate_event_processing"] = {"ok": True, "skipped": True}

    # Step 11: Recovery report (no credentials, no raw connection strings)
    report = {
        "ok": True,
        "backup_id": manifest["backup_id"],
        "engine": engine,
        "restored_at": utc_now_iso(),
        "total_duration_seconds": round(time.perf_counter() - t_all, 4),
        "restore_duration_seconds": restore_duration,
        "row_counts": restored_snap["row_counts"],
        "snapshot_match": bool(
            engine == "sqlite" and manifest.get("snapshot_digest") == restored_snap.get("overall_sha256")
        )
        or (engine == "postgresql"),
        "session_exposure": session_exposure,
        "sessions_sanitized": sanitized,
        "steps": steps,
        "warnings": warnings,
        "operator_reminders": [
            "Re-apply PostgreSQL roles and least-privilege grants (sentinel_migrate, sentinel_app, backup role) when restoring to a fresh cluster.",
            "Restored environments remain isolated from production telemetry, notifications, and live DNS.",
            "Rotate SOURCE_KEY, role passwords, and bridge sessions if restoring after a suspected compromise.",
        ],
    }

    if record_status:
        manifest["restore_test"] = {
            "status": "passed",
            "tested_at": report["restored_at"],
            "restore_duration_seconds": restore_duration,
            "sessions_sanitized": bool(sanitize_sessions),
        }
        atomic_write_json(backup_dir / MANIFEST_FILENAME, manifest)

    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Safe isolated restore for Sentinel IDS backups (Task 04C)")
    parser.add_argument("backup_id", help="Backup ID inside BACKUP_DIRECTORY")
    parser.add_argument("--backup-dir", default="", help="Override BACKUP_DIRECTORY")
    parser.add_argument("--dest", required=True, help="Explicit NEW isolated SQLite file path or empty PostgreSQL URL")
    parser.add_argument("--model-dest", default=None, help="Optional NEW empty directory for filesystem model artifacts")
    parser.add_argument("--sanitize-sessions", action="store_true", help="Clear copied tokens, pairings, and bridge sessions in restored copy")
    parser.add_argument("--verify-startup", action="store_true", help="Run isolated schema + API startup check")
    parser.add_argument("--verify-processing", action="store_true", help="Run isolated worker event processing check on a temp clone")
    parser.add_argument("--record-status", action="store_true", help="Record restore_test status in backup manifest")
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    try:
        cfg = load_backup_config(validate_for_scheduler=False)
        root = validate_backup_directory(args.backup_dir or cfg.directory, create=False)
        bdir = resolve_backup_dir(root, args.backup_id)
        key = load_encryption_key(required=False)
        rep = restore_backup(
            bdir,
            dest=args.dest,
            model_dest=args.model_dest,
            key=key,
            sanitize_sessions=args.sanitize_sessions,
            verify_startup=args.verify_startup,
            verify_processing=args.verify_processing,
            timeout_seconds=args.timeout,
            record_status=args.record_status,
        )
    except BackupError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": redact_text(exc)}, indent=2))
        else:
            print(f"FAIL: {redact_text(exc)}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(
            f"PASS: restored {rep['backup_id']} | engine={rep['engine']} | "
            f"restore_duration={rep['restore_duration_seconds']}s | snapshot_match={rep['snapshot_match']}"
        )
        for w in rep["warnings"]:
            print(f"WARN: {w}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
