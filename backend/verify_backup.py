"""Backup integrity, manifest, encryption, schema, relationship, and snapshot verifier (Task 04C).

Usage:
  python verify_backup.py <backup_id> --backup-dir <dir> [--deep] [--record-status] [--json]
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
from contextlib import closing
from pathlib import Path
from typing import Any

from backup_common import (
    BackupError,
    CRITICAL_FKS,
    CRITICAL_UNIQUES,
    EXPECTED_TABLES,
    EncryptionError,
    IntegrityError,
    LEGACY_CORE_TABLES,
    MANIFEST_FILENAME,
    atomic_write_json,
    decrypt_file,
    get_expected_head_revision,
    known_migration_revisions,
    load_backup_config,
    load_encryption_key,
    pg_client_version,
    read_manifest,
    redact_text,
    resolve_backup_dir,
    resolve_child_safe,
    sha256_file,
    utc_now_iso,
    validate_backup_directory,
    verify_encrypted_file_integrity,
)


def _sqlite_table_names(conn: sqlite3.Connection) -> set[str]:
    return {
        r[0]
        for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
    }


def _sqlite_has_unique(conn: sqlite3.Connection, table_name: str, cols: tuple[str, ...]) -> bool:
    target = set(cols)
    for row in conn.execute(f'PRAGMA index_list("{table_name}")').fetchall():
        idx_name, is_unique = row[1], row[2]
        if not is_unique:
            continue
        idx_cols = {
            c[2] for c in conn.execute(f'PRAGMA index_info("{idx_name}")').fetchall() if c[2] is not None
        }
        if idx_cols == target:
            return True
    return False


def compute_sqlite_snapshot(sqlite_path: Path) -> dict[str, Any]:
    """Compute a deterministic digest of table counts, ID sets, timestamp bounds, and model blobs."""
    with closing(sqlite3.connect(f"file:{sqlite_path.resolve().as_posix()}?mode=ro", uri=True)) as conn:
        conn.execute("PRAGMA query_only=ON")
        tables = sorted(_sqlite_table_names(conn))
        row_counts: dict[str, int] = {}
        digests: dict[str, str] = {}
        ts_bounds: dict[str, dict[str, float | None]] = {}
        model_digests: dict[str, str] = {}

        for tbl in tables:
            count = int(conn.execute(f'SELECT COUNT(*) FROM "{tbl}"').fetchone()[0])
            row_counts[tbl] = count
            if tbl == "alembic_version":
                revs = [r[0] for r in conn.execute("SELECT version_num FROM alembic_version ORDER BY version_num")]
                digests[tbl] = hashlib.sha256(json.dumps(revs).encode("utf-8")).hexdigest()
                continue
            cols = [r[1] for r in conn.execute(f'PRAGMA table_info("{tbl}")').fetchall()]
            if "id" in cols:
                h = hashlib.sha256()
                for (row_id,) in conn.execute(f'SELECT id FROM "{tbl}" ORDER BY id'):
                    h.update(str(row_id).encode("utf-8"))
                    h.update(b"\n")
                digests[tbl] = h.hexdigest()
            if "ts" in cols and count > 0:
                mn, mx = conn.execute(f'SELECT MIN(ts), MAX(ts) FROM "{tbl}"').fetchone()
                ts_bounds[tbl] = {"min": mn, "max": mx}
            if tbl == "model_bytes":
                for mid, payload in conn.execute("SELECT id, payload FROM model_bytes ORDER BY id"):
                    model_digests[str(mid)] = hashlib.sha256(bytes(payload)).hexdigest()

        revision = None
        if "alembic_version" in tables:
            row = conn.execute("SELECT version_num FROM alembic_version LIMIT 1").fetchone()
            revision = row[0] if row else None

        overall_h = hashlib.sha256(
            json.dumps(
                {"counts": row_counts, "digests": digests, "models": model_digests, "revision": revision},
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()

        return {
            "row_counts": row_counts,
            "id_digests": digests,
            "ts_bounds": ts_bounds,
            "model_byte_sha256": model_digests,
            "revision": revision,
            "overall_sha256": overall_h,
        }


def verify_sqlite_database_file(
    sqlite_path: Path,
    expected_revision: str | None = None,
    allow_legacy: bool = True,
) -> dict[str, Any]:
    """Run PRAGMA integrity_check, foreign_key_check, table, revision, and relationship checks."""
    checks: dict[str, Any] = {}
    warnings: list[str] = []
    with closing(sqlite3.connect(f"file:{sqlite_path.resolve().as_posix()}?mode=ro", uri=True)) as conn:
        conn.execute("PRAGMA query_only=ON")
        ic = conn.execute("PRAGMA integrity_check").fetchall()
        if ic != [("ok",)]:
            raise IntegrityError(f"SQLite integrity_check failed: {ic[:5]}")
        checks["integrity_check"] = "ok"

        fk_errors = conn.execute("PRAGMA foreign_key_check").fetchall()
        if fk_errors:
            raise IntegrityError(f"SQLite foreign_key_check failed ({len(fk_errors)} violations)")
        checks["foreign_key_check"] = "ok"

        tables = _sqlite_table_names(conn)
        non_version = tables - {"alembic_version"}
        is_legacy = False
        if EXPECTED_TABLES.issubset(non_version):
            schema_kind = "current_15_table"
        elif allow_legacy and LEGACY_CORE_TABLES.issubset(non_version):
            schema_kind = "legacy_pre_alembic"
            is_legacy = True
            warnings.append("Backup contains a legacy pre-Alembic schema; run migrate.py upgrade after isolated restore.")
        else:
            missing = sorted(EXPECTED_TABLES - non_version)
            raise IntegrityError(f"Unsupported schema in backup; missing tables: {missing}")
        checks["schema_kind"] = schema_kind
        checks["table_count"] = len(non_version)

        revision = None
        if "alembic_version" in tables:
            rev_rows = [r[0] for r in conn.execute("SELECT version_num FROM alembic_version").fetchall()]
            if len(rev_rows) > 1:
                raise IntegrityError(f"Multiple alembic_version rows found: {rev_rows}")
            revision = rev_rows[0] if rev_rows else None
            known = known_migration_revisions()
            if revision is not None and known and revision not in known:
                raise IntegrityError(f"Unsupported Alembic revision in backup: {revision}")
        if expected_revision is not None and revision != expected_revision:
            raise IntegrityError(
                f"Schema revision mismatch: manifest={expected_revision!r}, database={revision!r}"
            )
        head = get_expected_head_revision()
        if revision is not None and revision != head:
            warnings.append(f"Backup revision '{revision}' is behind current head '{head}'.")
        checks["schema_revision"] = revision
        checks["schema_head"] = head

        # Critical unique indexes & relationships
        if not is_legacy:
            for tbl, cols in CRITICAL_UNIQUES:
                if not _sqlite_has_unique(conn, tbl, cols):
                    raise IntegrityError(f"Missing critical unique constraint on {tbl}({', '.join(cols)})")
            checks["unique_constraints"] = "ok"

        for child_tbl, child_col, parent_tbl, parent_col in CRITICAL_FKS:
            if child_tbl not in tables or parent_tbl not in tables:
                continue
            orphans = int(
                conn.execute(
                    f'SELECT COUNT(*) FROM "{child_tbl}" c '
                    f'LEFT JOIN "{parent_tbl}" p ON c."{child_col}" = p."{parent_col}" '
                    f'WHERE c."{child_col}" IS NOT NULL AND p."{parent_col}" IS NULL'
                ).fetchone()[0]
            )
            if orphans:
                raise IntegrityError(
                    f"Orphan relationship detected: {orphans} row(s) in {child_tbl}.{child_col} missing from {parent_tbl}.{parent_col}"
                )
        checks["relationships"] = "ok"

        if "models" in tables:
            total_models = int(conn.execute("SELECT COUNT(*) FROM models").fetchone()[0])
            active_models = int(
                conn.execute("SELECT COUNT(*) FROM models WHERE state='active'").fetchone()[0]
            )
            if total_models > 0 and active_models != 1:
                raise IntegrityError(f"Expected exactly 1 active model, found {active_models}")
            checks["active_models"] = active_models

        if "incidents" in tables and "events" in tables:
            # Verify any evidence event_ids JSON list parses cleanly
            bad_json = 0
            for (ev_raw,) in conn.execute("SELECT evidence FROM incidents WHERE evidence IS NOT NULL"):
                if isinstance(ev_raw, str):
                    try:
                        parsed = json.loads(ev_raw)
                        if not isinstance(parsed, dict):
                            bad_json += 1
                    except ValueError:
                        bad_json += 1
            if bad_json:
                raise IntegrityError(f"Malformed JSON detected in incidents.evidence ({bad_json} rows)")
        checks["data_integrity"] = "ok"

    snapshot = compute_sqlite_snapshot(sqlite_path)
    return {"checks": checks, "warnings": warnings, "snapshot": snapshot}


def _verify_artifacts_archive(archive_path: Path, expected_artifacts: list[dict[str, Any]]) -> dict[str, Any]:
    fs_expected = {
        a["filename"]: a["sha256"]
        for a in expected_artifacts
        if isinstance(a, dict) and a.get("storage") == "filesystem"
    }
    if not archive_path.is_file():
        raise IntegrityError("Artifacts archive missing")
    found: dict[str, str] = {}
    with tarfile.open(archive_path, "r:gz") as tf:
        for member in tf.getmembers():
            name = member.name
            if not member.isfile() or name.startswith(("/", "\\")) or ".." in Path(name).parts:
                raise IntegrityError(f"Unsafe archive member rejected: {redact_text(name)}")
            if "/" in name or "\\" in name:
                raise IntegrityError(f"Nested archive path rejected: {redact_text(name)}")
            extracted = tf.extractfile(member)
            if extracted is None:
                raise IntegrityError(f"Unreadable archive member: {redact_text(name)}")
            h = hashlib.sha256()
            while True:
                chunk = extracted.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
            found[name] = h.hexdigest()
    for fname, sha in fs_expected.items():
        if fname not in found:
            raise IntegrityError(f"Missing filesystem model artifact in archive: {fname}")
        if found[fname] != sha:
            raise IntegrityError(f"Checksum mismatch for model artifact: {fname}")
    extra = sorted(set(found.keys()) - set(fs_expected.keys()))
    if extra:
        raise IntegrityError(f"Unexpected extra entries in artifacts archive: {extra}")
    return {"verified_files": len(found), "ok": True}


def _decompress_gzip(src: Path, dst: Path) -> None:
    try:
        with gzip.open(src, "rb") as gz, open(dst, "wb") as out:
            shutil.copyfileobj(gz, out, length=1024 * 1024)
    except (OSError, EOFError, gzip.BadGzipFile) as exc:
        raise IntegrityError("Corrupted or truncated gzip backup payload") from exc


def _verify_pg_dump_file(dump_path: Path, timeout: int = 120) -> dict[str, Any]:
    with open(dump_path, "rb") as fh:
        magic = fh.read(5)
    if magic != b"PGDMP":
        raise IntegrityError("Invalid PostgreSQL custom-format dump magic header (expected PGDMP)")
    pg_client_version("pg_restore", timeout=min(10, timeout))
    try:
        proc = subprocess.run(
            ["pg_restore", "--list", str(dump_path)],
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise IntegrityError("Timed out validating PostgreSQL dump archive with pg_restore --list") from exc
    if proc.returncode != 0:
        raise IntegrityError(f"pg_restore --list failed: {redact_text(proc.stderr)}")
    toc = proc.stdout
    missing = [tbl for tbl in sorted(EXPECTED_TABLES) if f"TABLE DATA public {tbl} " not in toc and f"TABLE public {tbl} " not in toc]
    if missing:
        raise IntegrityError(f"PostgreSQL dump TOC missing expected tables: {missing}")
    return {"toc_check": "ok", "has_alembic_version": "alembic_version" in toc}


def verify_backup_dir(
    backup_dir: Path,
    key: bytes | None = None,
    deep: bool = True,
    timeout: int = 120,
    record_status: bool = False,
) -> dict[str, Any]:
    """Verify manifest, file set, sizes, SHA-256, encryption auth, and database contents."""
    import time

    t0 = time.perf_counter()
    if not backup_dir.is_dir():
        raise IntegrityError("Backup directory does not exist")
    manifest = read_manifest(backup_dir)

    # Reject unexpected extra files inside backup directory
    actual_entries = {p.name for p in backup_dir.iterdir()}
    expected_entries = {MANIFEST_FILENAME} | {f["name"] for f in manifest["files"]}
    missing_files = sorted(expected_entries - actual_entries)
    if missing_files:
        raise IntegrityError(f"Backup missing expected files: {missing_files}")
    extra_files = sorted(actual_entries - expected_entries)
    if extra_files:
        raise IntegrityError(f"Backup contains unexpected extra files: {extra_files}")

    # Verify size and SHA-256 of every stored file
    for entry in manifest["files"]:
        fp = resolve_child_safe(backup_dir, entry["name"], must_exist=True)
        actual_size = fp.stat().st_size
        if actual_size != entry["size_bytes"]:
            raise IntegrityError(
                f"Backup file size mismatch for {entry['name']}: expected={entry['size_bytes']} actual={actual_size}"
            )
        actual_sha = sha256_file(fp)
        if actual_sha != entry["sha256"]:
            raise IntegrityError(f"Backup checksum mismatch for {entry['name']}")

    enc_required = bool(manifest["encrypted"])
    if enc_required and key is None:
        raise EncryptionError("Backup is encrypted; provide BACKUP_ENCRYPTION_KEY to verify")

    warnings: list[str] = []
    db_checks: dict[str, Any] = {}
    artifact_checks: dict[str, Any] = {"ok": True, "verified_files": 0}
    snapshot_verified = False

    with tempfile.TemporaryDirectory(prefix="sentinel-verify-") as tmp_s:
        tmp = Path(tmp_s)
        for entry in manifest["files"]:
            fp = resolve_child_safe(backup_dir, entry["name"], must_exist=True)
            role = entry["role"]

            if role == "database":
                if not deep:
                    if enc_required:
                        verify_encrypted_file_integrity(fp, key)  # type: ignore[arg-type]
                    continue

                plain_path = fp
                if enc_required:
                    plain_path = tmp / "db.plain"
                    decrypt_file(fp, plain_path, key)  # type: ignore[arg-type]

                if manifest["engine"] == "sqlite":
                    sqlite_path = plain_path
                    if manifest["compressed"]:
                        sqlite_path = tmp / "db.sqlite"
                        _decompress_gzip(plain_path, sqlite_path)
                    if entry.get("uncompressed_sha256"):
                        raw_sha = sha256_file(sqlite_path)
                        if raw_sha != entry["uncompressed_sha256"]:
                            raise IntegrityError("Uncompressed SQLite payload SHA-256 mismatch")
                    res = verify_sqlite_database_file(
                        sqlite_path,
                        expected_revision=manifest.get("schema_revision"),
                    )
                    db_checks = res["checks"]
                    warnings.extend(res["warnings"])
                    if manifest.get("row_counts"):
                        for tbl, expected_cnt in manifest["row_counts"].items():
                            actual_cnt = res["snapshot"]["row_counts"].get(tbl)
                            if actual_cnt != expected_cnt:
                                raise IntegrityError(
                                    f"Row count mismatch for '{tbl}': manifest={expected_cnt}, backup={actual_cnt}"
                                )
                    if manifest.get("snapshot_digest"):
                        if res["snapshot"]["overall_sha256"] != manifest["snapshot_digest"]:
                            raise IntegrityError("Database snapshot digest mismatch")
                        snapshot_verified = True
                    # Check DB-backed model_bytes SHA-256 against manifest inventory
                    for art in manifest["artifacts"]:
                        if art.get("storage") == "database":
                            mid = art.get("model_id")
                            if mid not in res["snapshot"]["model_byte_sha256"]:
                                raise IntegrityError(f"Missing model_bytes entry for model {mid}")
                            if res["snapshot"]["model_byte_sha256"][mid] != art.get("sha256"):
                                raise IntegrityError(f"model_bytes checksum mismatch for model {mid}")
                else:
                    if entry.get("uncompressed_sha256"):
                        if sha256_file(plain_path) != entry["uncompressed_sha256"]:
                            raise IntegrityError("PostgreSQL dump SHA-256 mismatch")
                    db_checks = _verify_pg_dump_file(plain_path, timeout=timeout)

            elif role == "artifacts" and deep:
                archive_path = fp
                if enc_required:
                    archive_path = tmp / "artifacts.tar.gz"
                    decrypt_file(fp, archive_path, key)  # type: ignore[arg-type]
                artifact_checks = _verify_artifacts_archive(archive_path, manifest["artifacts"])

    duration = round(time.perf_counter() - t0, 4)
    result = {
        "ok": True,
        "backup_id": manifest["backup_id"],
        "engine": manifest["engine"],
        "encrypted": manifest["encrypted"],
        "schema_revision": manifest.get("schema_revision"),
        "deep": deep,
        "duration_seconds": duration,
        "checks": db_checks,
        "artifacts": artifact_checks,
        "snapshot_verified": snapshot_verified,
        "warnings": warnings,
        "verified_at": utc_now_iso(),
    }

    if record_status:
        manifest["verification"] = {
            "status": "verified",
            "deep": deep,
            "verified_at": result["verified_at"],
            "duration_seconds": duration,
        }
        atomic_write_json(backup_dir / MANIFEST_FILENAME, manifest)

    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify Sentinel IDS backup integrity")
    parser.add_argument("backup_id", help="Backup ID inside BACKUP_DIRECTORY")
    parser.add_argument("--backup-dir", default="", help="Override BACKUP_DIRECTORY")
    parser.add_argument("--deep", action="store_true", help="Decrypt and verify database structure/PRAGMAs/TOC")
    parser.add_argument("--timeout", type=int, default=120, help="Verification timeout in seconds")
    parser.add_argument("--record-status", action="store_true", help="Record verification result in manifest.json")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    try:
        cfg = load_backup_config()
        root = validate_backup_directory(args.backup_dir or cfg.directory, create=False)
        bdir = resolve_backup_dir(root, args.backup_id)
        key = load_encryption_key(required=False)
        res = verify_backup_dir(
            bdir,
            key=key,
            deep=args.deep,
            timeout=args.timeout,
            record_status=args.record_status,
        )
    except BackupError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": redact_text(exc)}, indent=2))
        else:
            print(f"FAIL: {redact_text(exc)}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(
            f"PASS: backup={res['backup_id']} engine={res['engine']} "
            f"encrypted={res['encrypted']} deep={res['deep']} duration={res['duration_seconds']}s"
        )
        for w in res["warnings"]:
            print(f"WARN: {w}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
