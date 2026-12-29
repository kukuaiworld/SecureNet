"""Centralized SQLite and PostgreSQL backup creation, listing, storage, and retention CLI (Task 04C).

Usage:
  python backup.py create [--source URL_OR_PATH] [--backup-dir DIR] [--model-dir DIR] [--json]
  python backup.py list [--backup-dir DIR] [--json]
  python backup.py inspect <backup_id> [--backup-dir DIR] [--json]
  python backup.py verify <backup_id> [--backup-dir DIR] [--deep] [--record-status] [--json]
  python backup.py storage [--backup-dir DIR] [--source URL_OR_PATH] [--model-dir DIR] [--json]
  python backup.py status [--backup-dir DIR] [--json]
  python backup.py retention [--backup-dir DIR] [--apply] [--retention-days N] [--max-count N] [--json]

Never prints database passwords, encryption keys, or raw connection strings.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from contextlib import closing
from pathlib import Path
from typing import Any

from backup_common import (
    APP_VERSION,
    BACKUP_LOCK_FILENAME,
    BackupConfig,
    BackupError,
    ConfigError,
    EXPECTED_TABLES,
    EncryptionError,
    IntegrityError,
    MANIFEST_FILENAME,
    MANIFEST_FORMAT_VERSION,
    StorageError,
    atomic_write_json,
    check_free_space_mb,
    encrypt_file,
    ensure_free_space,
    file_lock,
    fsync_dir,
    fsync_file,
    get_expected_head_revision,
    is_agent_db_path,
    is_postgresql_url,
    is_sqlite_url,
    load_backup_config,
    load_encryption_key,
    pg_client_version,
    pgpass_environment,
    read_manifest,
    read_status,
    redact_text,
    resolve_backup_dir,
    restrict_permissions,
    sha256_file,
    sqlite_path_from_url,
    update_status,
    utc_now_iso,
    validate_backup_directory,
    validate_backup_id,
    validate_safe_filename,
)
from verify_backup import compute_sqlite_snapshot, verify_backup_dir

_MODEL_FILE_RE = re.compile(r"^[a-f0-9]{16,64}\.joblib$")


def _generate_backup_id(engine_name: str, stamp: float) -> str:
    ts_part = time.strftime("%Y%m%dt%H%M%Sz", time.gmtime(stamp))
    short = uuid.uuid4().hex[:8]
    return f"bk-{engine_name}-{ts_part}-{short}"


def _resolve_source(raw_source: str | None = None, env: dict[str, str] | None = None) -> tuple[str, str]:
    src_env = os.environ if env is None else env
    raw = (raw_source or src_env.get("BACKUP_PG_URL") or src_env.get("DATABASE_URL") or "").strip()
    if not raw:
        raise ConfigError("Provide --source or set BACKUP_PG_URL / DATABASE_URL")
    if is_postgresql_url(raw):
        return "postgresql", raw
    if is_sqlite_url(raw):
        path = sqlite_path_from_url(raw)
        return "sqlite", str(path)
    # Treat bare path as SQLite file path
    if "\x00" in raw:
        raise ConfigError("Invalid control character in source path")
    return "sqlite", raw


def _sqlite_backup_online(src_path: Path, dst_path: Path, timeout_seconds: int = 120) -> float:
    """Create a consistent SQLite snapshot using sqlite3.Connection.backup() (WAL-safe)."""
    if is_agent_db_path(src_path):
        raise ConfigError("Refusing to back up Windows agent.db queue through application backup utility")
    if not src_path.is_file():
        raise BackupError("SQLite source database file does not exist")

    resolved_src = src_path.resolve(strict=True)
    deadline = time.monotonic() + max(5, timeout_seconds)
    last_exc: Exception | None = None
    attempt = 0

    while time.monotonic() < deadline:
        attempt += 1
        src_conn: sqlite3.Connection | None = None
        dst_conn: sqlite3.Connection | None = None
        try:
            # Prefer read-only URI connection; fallback to standard connection + query_only for WAL edge cases.
            try:
                uri = f"file:{resolved_src.as_posix()}?mode=ro"
                src_conn = sqlite3.connect(uri, uri=True, timeout=min(15.0, float(timeout_seconds)))
                src_conn.execute("PRAGMA query_only=ON")
                # Probe readability immediately (detects WAL dir permissions early)
                src_conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchall()
            except sqlite3.OperationalError as ro_exc:
                if src_conn is not None:
                    src_conn.close()
                    src_conn = None
                if "locked" in str(ro_exc).lower() or "busy" in str(ro_exc).lower():
                    raise
                src_conn = sqlite3.connect(str(resolved_src), timeout=min(15.0, float(timeout_seconds)))
                src_conn.execute("PRAGMA query_only=ON")

            busy_ms = min(15000, max(1000, int((deadline - time.monotonic()) * 1000)))
            src_conn.execute(f"PRAGMA busy_timeout={busy_ms}")
            dst_conn = sqlite3.connect(str(dst_path), timeout=15.0)
            dst_conn.execute("PRAGMA journal_mode=DELETE")

            t0 = time.perf_counter()

            def _progress(_status: int, _remaining: int, _total: int) -> None:
                if time.monotonic() > deadline:
                    raise TimeoutError("SQLite backup exceeded BACKUP_TIMEOUT_SECONDS")

            src_conn.backup(dst_conn, pages=250, progress=_progress, sleep=0.01)
            dst_conn.commit()
            # Ensure standalone single-file snapshot (SQLite backup() can inherit WAL mode header).
            dst_conn.execute("PRAGMA journal_mode=DELETE").fetchall()
            dst_conn.commit()
            duration = time.perf_counter() - t0
            dst_conn.close()
            dst_conn = None
            src_conn.close()
            src_conn = None
            for sidecar_ext in ("-wal", "-shm"):
                sc = dst_path.with_name(dst_path.name + sidecar_ext)
                if sc.is_file():
                    sc.unlink(missing_ok=True)
            restrict_permissions(dst_path, is_dir=False)
            fsync_file(dst_path)
            return duration
        except TimeoutError as exc:
            if dst_conn is not None:
                dst_conn.close()
            if src_conn is not None:
                src_conn.close()
            dst_path.unlink(missing_ok=True)
            raise BackupError(str(exc)) from exc
        except sqlite3.OperationalError as exc:
            if dst_conn is not None:
                dst_conn.close()
            if src_conn is not None:
                src_conn.close()
            dst_path.unlink(missing_ok=True)
            last_exc = exc
            msg = str(exc).lower()
            if ("locked" in msg or "busy" in msg) and attempt < 6 and time.monotonic() < deadline:
                time.sleep(min(2.0, 0.1 * (2 ** (attempt - 1))))
                continue
            raise BackupError(f"SQLite backup failed: {redact_text(exc)}") from exc
        except BaseException:
            if dst_conn is not None:
                dst_conn.close()
            if src_conn is not None:
                src_conn.close()
            dst_path.unlink(missing_ok=True)
            raise

    raise BackupError(f"SQLite backup timed out after retries: {redact_text(last_exc)}")


def _compress_gzip(src: Path, dst: Path, level: int = 6) -> None:
    with open(src, "rb") as inp, gzip.open(dst, "wb", compresslevel=level) as out:
        shutil.copyfileobj(inp, out, length=1024 * 1024)
    restrict_permissions(dst, is_dir=False)
    fsync_file(dst)


def _collect_filesystem_artifacts(
    model_dir: Path | None,
    referenced_ids: set[str],
    archive_out: Path,
) -> tuple[list[dict[str, Any]], bool]:
    """Archive model .joblib files from MODEL_DIR safely with SHA-256 inventory."""
    if model_dir is None or not model_dir.is_dir():
        return [], False
    candidates: list[Path] = []
    for p in sorted(model_dir.iterdir()):
        if not p.is_file() or p.is_symlink():
            continue
        if not p.name.endswith(".joblib"):
            continue
        # Only capture valid Sentinel model filenames (or explicitly referenced IDs)
        stem = p.stem
        if _MODEL_FILE_RE.fullmatch(p.name) or stem in referenced_ids:
            validate_safe_filename(p.name)
            candidates.append(p)
    if not candidates:
        return [], False

    inventory: list[dict[str, Any]] = []
    with tarfile.open(archive_out, "w:gz") as tf:
        for fp in candidates:
            sha = sha256_file(fp)
            st = fp.stat()
            info = tf.gettarinfo(str(fp), arcname=fp.name)
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.mode = 0o600
            with open(fp, "rb") as fh:
                tf.addfile(info, fh)
            inventory.append({
                "storage": "filesystem",
                "model_id": fp.stem,
                "filename": fp.name,
                "size_bytes": int(st.st_size),
                "sha256": sha,
            })
    restrict_permissions(archive_out, is_dir=False)
    fsync_file(archive_out)
    return inventory, True


def _inspect_pg_metadata(raw_url: str, timeout_seconds: int = 30) -> dict[str, Any]:
    """Read server version, revision, table counts, and DB model_bytes digests read-only."""
    from sqlalchemy import create_engine, inspect, text

    connect_timeout = max(1, min(30, timeout_seconds))
    engine = create_engine(
        raw_url,
        pool_pre_ping=True,
        hide_parameters=True,
        connect_args={"connect_timeout": connect_timeout},
    )
    try:
        with engine.connect() as c:
            if c.dialect.name != "postgresql":
                raise ConfigError(f"Expected postgresql dialect, got {c.dialect.name}")
            server_num = int(c.execute(text("SHOW server_version_num")).scalar_one())
            server_ver = str(c.execute(text("SHOW server_version")).scalar_one())
            db_bytes = int(c.execute(text("SELECT pg_database_size(current_database())")).scalar_one())
            insp = inspect(c)
            tables = sorted(set(insp.get_table_names(schema="public")))
            revision = None
            if "alembic_version" in tables:
                revision = c.execute(text("SELECT version_num FROM alembic_version LIMIT 1")).scalar()
            row_counts: dict[str, int] = {}
            for tbl in tables:
                if tbl in EXPECTED_TABLES or tbl == "alembic_version":
                    row_counts[tbl] = int(c.execute(text(f'SELECT COUNT(*) FROM "{tbl}"')).scalar_one())
            artifacts: list[dict[str, Any]] = []
            referenced_ids: set[str] = set()
            if "models" in tables:
                referenced_ids = {str(r[0]) for r in c.execute(text("SELECT id FROM models")).all()}
            if "model_bytes" in tables:
                for mid, payload in c.execute(text("SELECT id, payload FROM model_bytes ORDER BY id")).all():
                    raw_b = bytes(payload)
                    artifacts.append({
                        "storage": "database",
                        "model_id": str(mid),
                        "filename": f"model_bytes:{mid}",
                        "size_bytes": len(raw_b),
                        "sha256": hashlib.sha256(raw_b).hexdigest(),
                    })
            return {
                "server_version_num": server_num,
                "server_version": server_ver,
                "server_major": server_num // 10000,
                "db_size_bytes": db_bytes,
                "schema_revision": revision,
                "row_counts": row_counts,
                "artifacts": artifacts,
                "referenced_model_ids": referenced_ids,
            }
    finally:
        engine.dispose()


def _pg_dump_custom(raw_url: str, dst_path: Path, timeout_seconds: int = 300, server_major: int | None = None) -> dict[str, Any]:
    client_major, client_ver = pg_client_version("pg_dump", timeout=min(10, timeout_seconds))
    if server_major is not None and server_major > client_major:
        raise BackupError(
            f"Incompatible pg_dump version: client major {client_major} < server major {server_major}"
        )

    lock_wait_ms = min(30000, max(1000, timeout_seconds * 250))
    with pgpass_environment(raw_url, connect_timeout=min(15, timeout_seconds), app_name="sentinel-backup") as (env, conn_args):
        argv = [
            "pg_dump",
            "--format=custom",
            "--no-owner",
            "--no-privileges",
            "--lock-wait-timeout",
            str(lock_wait_ms),
            "--file",
            str(dst_path),
            *conn_args,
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
        except FileNotFoundError as exc:
            raise BackupError("pg_dump is not installed or not in PATH") from exc
        except subprocess.TimeoutExpired as exc:
            dst_path.unlink(missing_ok=True)
            raise BackupError(f"pg_dump timed out after {timeout_seconds}s") from exc
        duration = time.perf_counter() - t0

    if proc.returncode != 0:
        dst_path.unlink(missing_ok=True)
        raise BackupError(f"pg_dump failed (exit {proc.returncode}): {redact_text(proc.stderr)}")
    if not dst_path.is_file() or dst_path.stat().st_size == 0:
        dst_path.unlink(missing_ok=True)
        raise BackupError("pg_dump produced an empty or missing archive")
    restrict_permissions(dst_path, is_dir=False)
    fsync_file(dst_path)
    return {"duration": duration, "client_version": client_ver, "client_major": client_major}


def _record_failure(backup_root: Path, exc: Exception, env: dict[str, str] | None = None) -> None:
    try:
        update_status(
            backup_root,
            {
                "last_failure_ts": time.time(),
                "last_failure_at": utc_now_iso(),
                "last_failure_code": type(exc).__name__,
                "last_failure_summary": redact_text(exc)[:240],
            },
            env=env,
        )
    except OSError:
        pass


def _refresh_status_counts(backup_root: Path, env: dict[str, str] | None = None) -> dict[str, Any]:
    backups = list_backups(backup_root)
    verified = [b for b in backups if (b.get("verification") or {}).get("status") == "verified"]
    total_bytes = sum(int(b.get("total_size_bytes", 0)) for b in backups)
    free_mb = round(check_free_space_mb(backup_root), 1)
    cfg = load_backup_config(env=env, validate_for_scheduler=False)
    patch: dict[str, Any] = {
        "total_backups": len(backups),
        "verified_backup_count": len(verified),
        "total_backup_bytes": total_bytes,
        "free_space_mb": free_mb,
        "low_storage_warning": free_mb < cfg.min_free_space_mb,
    }
    return update_status(backup_root, patch, env=env)


def create_backup(
    source: str | None = None,
    backup_dir: str | Path | None = None,
    model_dir: str | Path | None = None,
    encrypt: bool | None = None,
    compress: bool | None = None,
    verify: bool | None = None,
    timeout_seconds: int | None = None,
    min_free_space_mb: int | None = None,
    env: dict[str, str] | None = None,
    record_status_file: bool = True,
    simulated_free_mb: float | None = None,
) -> dict[str, Any]:
    """Create, optionally compress/encrypt, verify, and atomically publish a backup."""
    src_env = os.environ if env is None else env
    cfg = load_backup_config(env=src_env, validate_for_scheduler=False)
    raw_bdir = backup_dir if backup_dir is not None else cfg.directory
    backup_root = validate_backup_directory(raw_bdir, create=True)
    engine_name, resolved_src = _resolve_source(source, env=src_env)
    timeout = cfg.timeout_seconds if timeout_seconds is None else max(5, int(timeout_seconds))
    min_free = cfg.min_free_space_mb if min_free_space_mb is None else max(1, int(min_free_space_mb))
    do_compress = cfg.compress if compress is None else bool(compress)
    do_verify = cfg.verify_enabled if verify is None else bool(verify)

    # Encryption policy: fail closed if required and missing
    if cfg.encryption_required:
        key = load_encryption_key(env=src_env, required=True)
        do_encrypt = True
    elif encrypt is True:
        key = load_encryption_key(env=src_env, required=True)
        do_encrypt = True
    elif encrypt is False:
        key = None
        do_encrypt = False
    else:
        key = load_encryption_key(env=src_env, required=False)
        do_encrypt = key is not None

    m_dir_raw = str(model_dir) if model_dir is not None else (src_env.get("MODEL_DIR") or "").strip()
    m_dir = Path(m_dir_raw) if m_dir_raw else None

    stamp = time.time()
    backup_id = _generate_backup_id(engine_name, stamp)
    final_dir = resolve_backup_dir(backup_root, backup_id)
    if final_dir.exists():
        raise BackupError(f"Refusing to overwrite existing backup directory: {backup_id}")

    lock_path = backup_root / BACKUP_LOCK_FILENAME
    with file_lock(lock_path, timeout=0.0, label="backup"):
        tmp_dir = backup_root / f".tmp-{backup_id}"
        try:
            # Estimate required storage before writing anything
            source_est_mb = 0.0
            if engine_name == "sqlite":
                sp = Path(resolved_src)
                if is_agent_db_path(sp):
                    raise ConfigError("Refusing to back up Windows agent.db queue")
                if not sp.is_file():
                    raise BackupError("SQLite source database file does not exist")
                source_est_mb = sp.stat().st_size / (1024 * 1024)
            required_mb = min_free + source_est_mb * 1.5
            if simulated_free_mb is not None:
                if simulated_free_mb < required_mb:
                    raise StorageError(
                        f"Insufficient free disk space: {simulated_free_mb:.1f} MiB available, {required_mb:.1f} MiB required"
                    )
            else:
                ensure_free_space(backup_root, required_mb)

            tmp_dir.mkdir(parents=True, exist_ok=False)
            restrict_permissions(tmp_dir, is_dir=True)
            t_start = time.perf_counter()

            files_manifest: list[dict[str, Any]] = []
            artifacts_inventory: list[dict[str, Any]] = []
            referenced_model_ids: set[str] = set()
            extra_meta: dict[str, Any] = {}
            encryption_key_id_val: str | None = None
            schema_revision: str | None = None
            row_counts: dict[str, int] = {}
            snapshot_digest = ""

            if engine_name == "sqlite":
                sp = Path(resolved_src)
                plain_db = tmp_dir / "database.sqlite"
                _sqlite_backup_online(sp, plain_db, timeout_seconds=timeout)
                snap = compute_sqlite_snapshot(plain_db)
                row_counts = snap["row_counts"]
                snapshot_digest = snap["overall_sha256"]
                schema_revision = snap["revision"]
                uncompressed_sha = sha256_file(plain_db)
                uncompressed_size = plain_db.stat().st_size
                extra_meta["source_size_bytes"] = int(sp.stat().st_size)
                extra_meta["uncompressed_size_bytes"] = int(uncompressed_size)

                # Inspect model references & DB-backed model_bytes
                with closing(sqlite3.connect(f"file:{plain_db.resolve().as_posix()}?mode=ro", uri=True)) as conn:
                    tables = {
                        r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                    }
                    if "models" in tables:
                        referenced_model_ids = {
                            str(r[0]) for r in conn.execute("SELECT id FROM models").fetchall()
                        }
                    if "model_bytes" in tables:
                        for mid, payload in conn.execute("SELECT id, payload FROM model_bytes ORDER BY id"):
                            raw_b = bytes(payload)
                            artifacts_inventory.append({
                                "storage": "database",
                                "model_id": str(mid),
                                "filename": f"model_bytes:{mid}",
                                "size_bytes": len(raw_b),
                                "sha256": hashlib.sha256(raw_b).hexdigest(),
                            })

                working_db = plain_db
                backup_format = "sqlite_online"
                if do_compress:
                    gz_db = tmp_dir / "database.sqlite.gz"
                    _compress_gzip(plain_db, gz_db)
                    plain_db.unlink()
                    working_db = gz_db
                    backup_format = "sqlite_online_gzip"

                stored_db = working_db
                if do_encrypt and key is not None:
                    enc_name = working_db.name + ".senc"
                    enc_db = tmp_dir / enc_name
                    encryption_key_id_val = encrypt_file(working_db, enc_db, key, working_db.name)
                    working_db.unlink()
                    stored_db = enc_db

                files_manifest.append({
                    "name": stored_db.name,
                    "role": "database",
                    "size_bytes": int(stored_db.stat().st_size),
                    "sha256": sha256_file(stored_db),
                    "uncompressed_sha256": uncompressed_sha,
                })
            else:
                pg_meta = _inspect_pg_metadata(resolved_src, timeout_seconds=timeout)
                required_mb = min_free + (pg_meta["db_size_bytes"] / (1024 * 1024)) * 1.2
                if simulated_free_mb is None:
                    ensure_free_space(backup_root, required_mb)
                schema_revision = pg_meta["schema_revision"]
                row_counts = pg_meta["row_counts"]
                artifacts_inventory.extend(pg_meta["artifacts"])
                referenced_model_ids = pg_meta["referenced_model_ids"]
                extra_meta["server_version"] = pg_meta["server_version"]
                extra_meta["source_size_bytes"] = pg_meta["db_size_bytes"]

                dump_path = tmp_dir / "database.dump"
                dump_info = _pg_dump_custom(
                    resolved_src,
                    dump_path,
                    timeout_seconds=timeout,
                    server_major=pg_meta["server_major"],
                )
                extra_meta["client_version"] = dump_info["client_version"]
                uncompressed_sha = sha256_file(dump_path)
                extra_meta["uncompressed_size_bytes"] = int(dump_path.stat().st_size)
                backup_format = "pg_custom"
                do_compress = True  # pg_dump custom format is compressed by default

                stored_db = dump_path
                if do_encrypt and key is not None:
                    enc_db = tmp_dir / "database.dump.senc"
                    encryption_key_id_val = encrypt_file(dump_path, enc_db, key, dump_path.name)
                    dump_path.unlink()
                    stored_db = enc_db

                files_manifest.append({
                    "name": stored_db.name,
                    "role": "database",
                    "size_bytes": int(stored_db.stat().st_size),
                    "sha256": sha256_file(stored_db),
                    "uncompressed_sha256": uncompressed_sha,
                })

            # Filesystem model artifacts (optional alongside DB backup)
            art_tar = tmp_dir / "artifacts.tar.gz"
            fs_inv, has_fs_artifacts = _collect_filesystem_artifacts(m_dir, referenced_model_ids, art_tar)
            if has_fs_artifacts:
                artifacts_inventory.extend(fs_inv)
                art_plain_sha = sha256_file(art_tar)
                stored_art = art_tar
                if do_encrypt and key is not None:
                    enc_art = tmp_dir / "artifacts.tar.gz.senc"
                    encryption_key_id_val = encrypt_file(art_tar, enc_art, key, art_tar.name)
                    art_tar.unlink()
                    stored_art = enc_art
                files_manifest.append({
                    "name": stored_art.name,
                    "role": "artifacts",
                    "size_bytes": int(stored_art.stat().st_size),
                    "sha256": sha256_file(stored_art),
                    "uncompressed_sha256": art_plain_sha,
                })

            duration = round(time.perf_counter() - t_start, 4)
            total_size = sum(int(f["size_bytes"]) for f in files_manifest)
            head_rev = get_expected_head_revision()
            manifest: dict[str, Any] = {
                "manifest_version": MANIFEST_FORMAT_VERSION,
                "backup_id": backup_id,
                "created_at": utc_now_iso(stamp),
                "created_ts": stamp,
                "engine": engine_name,
                "app_version": APP_VERSION,
                "schema_revision": schema_revision,
                "schema_head": head_rev,
                "backup_format": backup_format,
                "compressed": do_compress,
                "encrypted": bool(do_encrypt and key is not None),
                "encryption_key_id": encryption_key_id_val,
                "files": files_manifest,
                "total_size_bytes": total_size,
                "duration_seconds": duration,
                "verification": {"status": "pending", "deep": False, "verified_at": None},
                "restore_test": {"status": "not_run", "tested_at": None},
                "artifacts": artifacts_inventory,
                "row_counts": row_counts,
                "snapshot_digest": snapshot_digest,
                "metadata": extra_meta,
            }
            atomic_write_json(tmp_dir / MANIFEST_FILENAME, manifest)

            if do_verify:
                vres = verify_backup_dir(tmp_dir, key=key, deep=True, timeout=timeout, record_status=True)
                manifest = read_manifest(tmp_dir)
                manifest["verification"] = {
                    "status": "verified",
                    "deep": True,
                    "verified_at": vres["verified_at"],
                    "duration_seconds": vres["duration_seconds"],
                }
                atomic_write_json(tmp_dir / MANIFEST_FILENAME, manifest)

            # Atomic publication — never overwrites an existing backup directory
            os.replace(tmp_dir, final_dir)
            fsync_dir(backup_root)

            if record_status_file:
                patch: dict[str, Any] = {
                    "last_success_ts": stamp,
                    "last_success_at": manifest["created_at"],
                    "last_success_id": backup_id,
                    "last_success_size_bytes": total_size,
                    "last_success_engine": engine_name,
                    "last_success_verified": manifest["verification"]["status"] == "verified",
                    "consecutive_failures": 0,
                }
                update_status(backup_root, patch, env=src_env)
                _refresh_status_counts(backup_root, env=src_env)

            return manifest
        except BaseException as exc:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            if record_status_file and isinstance(exc, Exception):
                _record_failure(backup_root, exc, env=src_env)
            raise


def list_backups(backup_root: Path) -> list[dict[str, Any]]:
    if not backup_root.is_dir():
        return []
    items: list[dict[str, Any]] = []
    for child in backup_root.iterdir():
        if not child.is_dir() or child.is_symlink():
            continue
        if child.name.startswith("."):
            continue
        try:
            validate_backup_id(child.name)
            manifest = read_manifest(child)
            items.append(manifest)
        except IntegrityError:
            items.append({
                "backup_id": child.name,
                "invalid_manifest": True,
                "created_ts": 0.0,
                "total_size_bytes": 0,
                "verification": {"status": "invalid"},
            })
    items.sort(key=lambda m: float(m.get("created_ts", 0.0)), reverse=True)
    return items


def apply_backup_retention(
    backup_root: Path,
    retention_days: int = 7,
    max_count: int = 14,
    apply: bool = False,
    now_ts: float | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Prune expired/excess backups while NEVER deleting the last known good verified backup."""
    if retention_days < 1 or max_count < 1:
        raise ConfigError("retention_days and max_count must be >= 1")
    stamp = time.time() if now_ts is None else float(now_ts)
    cutoff = stamp - retention_days * 86400.0
    lock_path = backup_root / BACKUP_LOCK_FILENAME

    with file_lock(lock_path, timeout=0.0, label="backup-retention"):
        valid = [m for m in list_backups(backup_root) if not m.get("invalid_manifest")]
        verified = [m for m in valid if (m.get("verification") or {}).get("status") == "verified"]
        protected_id = verified[0]["backup_id"] if verified else (valid[0]["backup_id"] if valid else None)

        keep: list[str] = []
        delete_candidates: list[dict[str, Any]] = []

        for idx, m in enumerate(valid):
            bid = m["backup_id"]
            if bid == protected_id:
                keep.append(bid)
                continue
            expired = float(m.get("created_ts", 0.0)) < cutoff
            over_count = idx >= max_count
            if expired or over_count:
                reason = "expired_and_over_count" if (expired and over_count) else ("expired" if expired else "over_count")
                delete_candidates.append({
                    "backup_id": bid,
                    "created_at": m.get("created_at"),
                    "size_bytes": int(m.get("total_size_bytes", 0)),
                    "verified": (m.get("verification") or {}).get("status") == "verified",
                    "reason": reason,
                })
            else:
                keep.append(bid)

        deleted: list[str] = []
        reclaimed_bytes = sum(int(c["size_bytes"]) for c in delete_candidates)
        if apply:
            for cand in delete_candidates:
                target = resolve_backup_dir(backup_root, cand["backup_id"])
                if cand["backup_id"] == protected_id:
                    continue
                if target.is_dir() and not target.is_symlink():
                    shutil.rmtree(target)
                    deleted.append(cand["backup_id"])
            fsync_dir(backup_root)
            _refresh_status_counts(backup_root, env=env)
            update_status(backup_root, {"retention_applied_last_ts": stamp}, env=env)

        return {
            "apply": apply,
            "retention_days": retention_days,
            "max_count": max_count,
            "protected_last_good": protected_id,
            "kept_count": len(keep),
            "candidates": delete_candidates,
            "deleted": deleted,
            "reclaimed_bytes": reclaimed_bytes,
        }


def storage_report(
    backup_root: Path | None,
    source: str | None = None,
    model_dir: Path | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    src_env = os.environ if env is None else env
    cfg = load_backup_config(env=src_env, validate_for_scheduler=False)
    report: dict[str, Any] = {
        "database_size_bytes": None,
        "database_engine": None,
        "model_dir_size_bytes": 0,
        "model_file_count": 0,
        "backup_count": 0,
        "verified_backup_count": 0,
        "backup_total_bytes": 0,
        "free_space_mb": None,
        "min_free_space_mb": cfg.min_free_space_mb,
        "low_storage_warning": False,
    }
    try:
        eng, raw = _resolve_source(source, env=src_env)
        report["database_engine"] = eng
        if eng == "sqlite":
            sp = Path(raw)
            if sp.is_file():
                total = sp.stat().st_size
                for suffix in ("-wal", "-shm"):
                    sidecar = sp.with_name(sp.name + suffix)
                    if sidecar.is_file():
                        total += sidecar.stat().st_size
                report["database_size_bytes"] = int(total)
        else:
            report["database_size_bytes"] = _inspect_pg_metadata(raw)["db_size_bytes"]
    except BackupError:
        pass

    if model_dir and model_dir.is_dir():
        files = [p for p in model_dir.iterdir() if p.is_file() and p.name.endswith(".joblib")]
        report["model_file_count"] = len(files)
        report["model_dir_size_bytes"] = sum(int(p.stat().st_size) for p in files)

    if backup_root and backup_root.exists():
        items = list_backups(backup_root)
        valid = [b for b in items if not b.get("invalid_manifest")]
        verified = [b for b in valid if (b.get("verification") or {}).get("status") == "verified"]
        free_mb = round(check_free_space_mb(backup_root), 1)
        report.update({
            "backup_count": len(valid),
            "invalid_backup_count": len(items) - len(valid),
            "verified_backup_count": len(verified),
            "backup_total_bytes": sum(int(b.get("total_size_bytes", 0)) for b in valid),
            "free_space_mb": free_mb,
            "low_storage_warning": free_mb < cfg.min_free_space_mb,
        })
    return report


def latest_verified_backup(
    backup_root: Path,
    engine: str | None = None,
    max_age_hours: float | None = None,
    now_ts: float | None = None,
) -> dict[str, Any] | None:
    stamp = time.time() if now_ts is None else float(now_ts)
    for item in list_backups(backup_root):
        if item.get("invalid_manifest"):
            continue
        if (item.get("verification") or {}).get("status") != "verified":
            continue
        if engine and item.get("engine") != engine:
            continue
        if max_age_hours is not None and (stamp - float(item.get("created_ts", 0.0))) > max_age_hours * 3600.0:
            continue
        return item
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sentinel IDS Backup Manager (Task 04C)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_create = sub.add_parser("create", help="Create a verified backup")
    p_create.add_argument("--source", default=None, help="SQLite file/URL or PostgreSQL URL")
    p_create.add_argument("--backup-dir", default=None, help="Override BACKUP_DIRECTORY")
    p_create.add_argument("--model-dir", default=None, help="Optional filesystem MODEL_DIR")
    p_create.add_argument("--encrypt", action="store_true", default=None, help="Force AES-256-GCM encryption")
    p_create.add_argument("--no-encrypt", action="store_false", dest="encrypt", help="Disable encryption (if not required)")
    p_create.add_argument("--compress", action="store_true", default=None, help="Enable gzip compression for SQLite")
    p_create.add_argument("--no-compress", action="store_false", dest="compress", help="Disable compression for SQLite")
    p_create.add_argument("--no-verify", action="store_false", dest="verify", default=None, help="Skip post-backup verification")
    p_create.add_argument("--timeout", type=int, default=None, help="Timeout in seconds")
    p_create.add_argument("--min-free-mb", type=int, default=None, help="Minimum free space in MiB")
    p_create.add_argument("--json", action="store_true")

    p_list = sub.add_parser("list", help="List backups")
    p_list.add_argument("--backup-dir", default=None)
    p_list.add_argument("--json", action="store_true")

    p_inspect = sub.add_parser("inspect", help="Inspect backup manifest metadata")
    p_inspect.add_argument("backup_id")
    p_inspect.add_argument("--backup-dir", default=None)
    p_inspect.add_argument("--json", action="store_true")

    p_verify = sub.add_parser("verify", help="Verify backup integrity")
    p_verify.add_argument("backup_id")
    p_verify.add_argument("--backup-dir", default=None)
    p_verify.add_argument("--deep", action="store_true")
    p_verify.add_argument("--record-status", action="store_true")
    p_verify.add_argument("--timeout", type=int, default=120)
    p_verify.add_argument("--json", action="store_true")

    p_storage = sub.add_parser("storage", help="Check database, model, and backup storage usage")
    p_storage.add_argument("--backup-dir", default=None)
    p_storage.add_argument("--source", default=None)
    p_storage.add_argument("--model-dir", default=None)
    p_storage.add_argument("--json", action="store_true")

    p_status = sub.add_parser("status", help="Show last successful backup and scheduler status")
    p_status.add_argument("--backup-dir", default=None)
    p_status.add_argument("--json", action="store_true")

    p_ret = sub.add_parser("retention", help="Preview or apply backup archive retention")
    p_ret.add_argument("--backup-dir", default=None)
    p_ret.add_argument("--retention-days", type=int, default=None)
    p_ret.add_argument("--max-count", type=int, default=None)
    p_ret.add_argument("--apply", action="store_true", help="Actually delete expired backups (default is dry-run)")
    p_ret.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    try:
        cfg = load_backup_config(validate_for_scheduler=False)
        if args.command == "create":
            m = create_backup(
                source=args.source,
                backup_dir=args.backup_dir,
                model_dir=args.model_dir,
                encrypt=args.encrypt,
                compress=args.compress,
                verify=args.verify,
                timeout_seconds=args.timeout,
                min_free_space_mb=args.min_free_mb,
            )
            if args.json:
                print(json.dumps(m, indent=2))
            else:
                print(
                    f"PASS: created {m['backup_id']} | engine={m['engine']} | "
                    f"size={m['total_size_bytes']}B | encrypted={m['encrypted']} | "
                    f"verification={m['verification']['status']} | duration={m['duration_seconds']}s"
                )
            return 0

        bdir_raw = getattr(args, "backup_dir", None) or cfg.directory
        backup_root = validate_backup_directory(bdir_raw, create=False)

        if args.command == "list":
            items = list_backups(backup_root)
            if args.json:
                print(json.dumps(items, indent=2))
            else:
                if not items:
                    print("No backups found.")
                for m in items:
                    if m.get("invalid_manifest"):
                        print(f"{m['backup_id']} | INVALID MANIFEST")
                    else:
                        print(
                            f"{m['backup_id']} | {m['created_at']} | {m['engine']} | "
                            f"{m['total_size_bytes']}B | enc={m['encrypted']} | "
                            f"rev={m.get('schema_revision')} | verify={m['verification']['status']}"
                        )
            return 0

        if args.command == "inspect":
            m = read_manifest(resolve_backup_dir(backup_root, args.backup_id))
            print(json.dumps(m, indent=2))
            return 0

        if args.command == "verify":
            key = load_encryption_key(required=False)
            res = verify_backup_dir(
                resolve_backup_dir(backup_root, args.backup_id),
                key=key,
                deep=args.deep,
                timeout=args.timeout,
                record_status=args.record_status,
            )
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(f"PASS: verified {res['backup_id']} | deep={res['deep']} | duration={res['duration_seconds']}s")
            return 0

        if args.command == "storage":
            m_dir = Path(args.model_dir) if args.model_dir else (Path(os.environ["MODEL_DIR"]) if os.getenv("MODEL_DIR") else None)
            rep = storage_report(backup_root, source=args.source, model_dir=m_dir)
            print(json.dumps(rep, indent=2))
            return 0

        if args.command == "status":
            st = read_status(backup_root)
            last_ok = latest_verified_backup(backup_root)
            out = {
                "enabled": cfg.enabled,
                "encryption_required": cfg.encryption_required,
                "last_success_id": st.get("last_success_id") or (last_ok["backup_id"] if last_ok else None),
                "last_success_at": st.get("last_success_at") or (last_ok["created_at"] if last_ok else None),
                "last_success_verified": st.get("last_success_verified", bool(last_ok)),
                "last_failure_at": st.get("last_failure_at"),
                "last_failure_code": st.get("last_failure_code"),
                "next_scheduled_at": st.get("next_scheduled_at"),
                "verified_backup_count": st.get("verified_backup_count", len([b for b in list_backups(backup_root) if (b.get("verification") or {}).get("status") == "verified"])),
                "total_backups": st.get("total_backups", len(list_backups(backup_root))),
                "free_space_mb": round(check_free_space_mb(backup_root), 1) if backup_root.exists() else None,
                "low_storage_warning": st.get("low_storage_warning", False),
            }
            print(json.dumps(out, indent=2))
            return 0

        if args.command == "retention":
            res = apply_backup_retention(
                backup_root,
                retention_days=args.retention_days or cfg.retention_days,
                max_count=args.max_count or cfg.max_count,
                apply=args.apply,
            )
            print(json.dumps(res, indent=2))
            return 0
    except BackupError as exc:
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": redact_text(exc)}, indent=2))
        else:
            print(f"FAIL: {redact_text(exc)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
