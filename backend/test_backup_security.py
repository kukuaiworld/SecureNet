"""Backup encryption, tamper detection, manifest validation, path safety, and RBAC tests (Task 04C)."""
from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

import backup
import backup_common
from backup_common import (
    ConfigError,
    EncryptionError,
    IntegrityError,
    ROOT,
    decrypt_file,
    encrypt_file,
    load_backup_config,
    public_backup_overview,
    redact_text,
    resolve_backup_dir,
    validate_backup_directory,
    validate_manifest_dict,
)
from test_backup import _seed_representative_sqlite
from verify_backup import verify_backup_dir


def test_encrypted_backup_roundtrip_wrong_key_and_tamper_detection(tmp_path: Path):
    src = tmp_path / "src.db"
    bdir = tmp_path / "backups"
    _seed_representative_sqlite(src, n_events=20)
    key = os.urandom(32)
    wrong_key = os.urandom(32)
    env = {"BACKUP_ENCRYPTION_KEY": key.hex(), "BACKUP_ENCRYPTION_REQUIRED": "1"}

    m = backup.create_backup(source=str(src), backup_dir=bdir, verify=True, env=env)
    bk = bdir / m["backup_id"]
    assert m["encrypted"] is True
    assert m["encryption_key_id"]
    assert key.hex() not in json.dumps(m)

    # Wrong key fails verification
    with pytest.raises(EncryptionError, match="key"):
        verify_backup_dir(bk, key=wrong_key, deep=True)

    # Missing key fails verification
    with pytest.raises(EncryptionError, match="encrypted"):
        verify_backup_dir(bk, key=None, deep=True)

    # Multi-chunk encryption/decryption + bit-flip + truncation + trailing bytes
    big_plain = tmp_path / "big.bin"
    big_plain.write_bytes(os.urandom(backup_common.ENCRYPTED_CHUNK_SIZE + 512))
    enc = tmp_path / "big.senc"
    dec = tmp_path / "big.out"
    encrypt_file(big_plain, enc, key, "big.bin")
    decrypt_file(enc, dec, key)
    assert dec.read_bytes() == big_plain.read_bytes()

    # Flip one ciphertext byte near the end
    raw = bytearray(enc.read_bytes())
    raw[-10] ^= 0xFF
    bad_enc = tmp_path / "bad.senc"
    bad_enc.write_bytes(raw)
    with pytest.raises(EncryptionError, match="authentication failed"):
        decrypt_file(bad_enc, tmp_path / "bad.out", key)
    assert not (tmp_path / "bad.out").exists()

    # Truncate encrypted file
    trunc = tmp_path / "trunc.senc"
    trunc.write_bytes(enc.read_bytes()[:-20])
    with pytest.raises(IntegrityError):
        decrypt_file(trunc, tmp_path / "trunc.out", key)
    assert not (tmp_path / "trunc.out").exists()

    # Trailing bytes after final authenticated chunk
    trail = tmp_path / "trail.senc"
    trail.write_bytes(enc.read_bytes() + b"\x00")
    with pytest.raises(IntegrityError, match="trailing"):
        decrypt_file(trail, tmp_path / "trail.out", key)


def test_mandatory_encryption_fails_safely_in_hardened_and_hosted_modes(tmp_path: Path):
    src = tmp_path / "src.db"
    bdir = tmp_path / "backups"
    _seed_representative_sqlite(src, n_events=5)

    # Missing key with BACKUP_ENCRYPTION_REQUIRED=1 must refuse unencrypted backup
    with pytest.raises(EncryptionError, match="required"):
        backup.create_backup(
            source=str(src),
            backup_dir=bdir,
            env={"BACKUP_ENCRYPTION_REQUIRED": "1"},
        )
    assert list(bdir.glob("bk-*")) == []

    # Hosted mode enforces encryption required and cannot be disabled
    with pytest.raises(ConfigError, match="cannot be disabled"):
        load_backup_config(env={"SECURENET_HOSTED": "1", "BACKUP_ENCRYPTION_REQUIRED": "0"})

    with pytest.raises(EncryptionError):
        load_backup_config(
            env={"SECURENET_HOSTED": "1", "BACKUP_ENABLED": "1", "BACKUP_DIRECTORY": str(bdir)},
            validate_for_scheduler=True,
        )


def test_corruption_truncation_missing_manifest_and_checksum_rejection(tmp_path: Path):
    src = tmp_path / "src.db"
    bdir = tmp_path / "backups"
    _seed_representative_sqlite(src, n_events=10)
    m = backup.create_backup(source=str(src), backup_dir=bdir, verify=True, env={})
    bk = bdir / m["backup_id"]
    db_file = bk / m["files"][0]["name"]
    orig_bytes = db_file.read_bytes()

    # 1. Corrupted byte
    corrupted = bytearray(orig_bytes)
    corrupted[len(corrupted) // 2] ^= 0xAA
    db_file.write_bytes(corrupted)
    with pytest.raises(IntegrityError, match="checksum mismatch"):
        verify_backup_dir(bk, deep=True)

    # 2. Truncated file
    db_file.write_bytes(orig_bytes[:16])
    with pytest.raises(IntegrityError, match="size mismatch"):
        verify_backup_dir(bk, deep=True)

    # Restore valid payload, then test extra injected file
    db_file.write_bytes(orig_bytes)
    (bk / "evil.txt").write_text("x", encoding="utf-8")
    with pytest.raises(IntegrityError, match="unexpected extra files"):
        verify_backup_dir(bk, deep=True)
    (bk / "evil.txt").unlink()

    # 3. Missing manifest
    manifest_path = bk / "manifest.json"
    saved_manifest = manifest_path.read_text(encoding="utf-8")
    manifest_path.unlink()
    with pytest.raises(IntegrityError, match="Missing expected backup file"):
        verify_backup_dir(bk, deep=True)
    manifest_path.write_text(saved_manifest, encoding="utf-8")

    # 4. Forbidden secret key / DSN / unsupported format / traversal filename in manifest
    bad = json.loads(saved_manifest)
    bad["password"] = "leak"
    with pytest.raises(IntegrityError, match="Forbidden sensitive field"):
        validate_manifest_dict(bad)

    bad2 = json.loads(saved_manifest)
    bad2["manifest_version"] = 99
    with pytest.raises(IntegrityError, match="Unsupported manifest version"):
        validate_manifest_dict(bad2)

    bad3 = json.loads(saved_manifest)
    bad3["files"][0]["name"] = "../escape.db"
    with pytest.raises(IntegrityError, match="Unsafe filename"):
        validate_manifest_dict(bad3)

    bad4 = json.loads(saved_manifest)
    bad4["metadata"]["note"] = "postgresql://user:SecretPW@host/db"
    with pytest.raises(IntegrityError, match="Credentialed connection string"):
        validate_manifest_dict(bad4)


def test_path_safety_redaction_and_public_status_no_leaks(tmp_path: Path):
    with pytest.raises(ConfigError, match="repository root"):
        validate_backup_directory(ROOT)
    with pytest.raises(ConfigError, match="web"):
        validate_backup_directory(ROOT / "web")
    with pytest.raises(IntegrityError, match="Invalid backup ID"):
        resolve_backup_dir(tmp_path, "../escape")

    leaked = redact_text("err postgresql+psycopg://admin:MySuperPw@db:5432/ids PGPASSWORD=xyz BACKUP_ENCRYPTION_KEY=abc")
    assert "MySuperPw" not in leaked
    assert "xyz" not in leaked
    assert "abc" not in leaked

    bdir = tmp_path / "secure-bk"
    bdir.mkdir()
    key = os.urandom(32).hex()
    overview = public_backup_overview(env={
        "BACKUP_ENABLED": "0",
        "BACKUP_DIRECTORY": str(bdir),
        "BACKUP_ENCRYPTION_KEY": key,
    })
    serialized = json.dumps(overview)
    assert str(bdir) not in serialized
    assert key not in serialized
    assert overview["encryption_configured"] is True
    assert overview["directory_configured"] is True
    assert overview["status"] == "no_backups"


def test_api_storage_endpoint_rbac_and_no_dangerous_routes():
    # Static route contract verification (runs even if WDAC blocks sklearn import in local .venv)
    src = (ROOT / "backend" / "api.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    storage_fn = None
    routes = []
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            for dec in node.decorator_list:
                if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) and dec.func.attr in ("get", "post", "put", "delete", "patch"):
                    if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
                        routes.append((dec.func.attr.upper(), dec.args[0].value))
                        if dec.args[0].value == "/api/admin/storage":
                            storage_fn = node
    assert storage_fn is not None, "/api/admin/storage endpoint missing"
    assert ("GET", "/api/admin/storage") in routes
    # Confirm NO dangerous restore/download/delete/exec routes exist
    for method, path in routes:
        assert not any(bad in path for bad in ("/restore", "/download", "/backup/delete", "/exec")), f"Unsafe route: {method} {path}"
    # Confirm Depends(admin) enforces admin-only RBAC
    fn_src = ast.get_source_segment(src, storage_fn) or ""
    assert "Depends(admin)" in fn_src
    assert "consume_limit(" in fn_src

    # Live TestClient RBAC test if sklearn DLL can load in this environment
    probe = subprocess.run(
        [sys.executable, "-B", "-c", "import sklearn.ensemble"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    if probe.returncode != 0:
        pytest.skip("Live TestClient RBAC check blocked by environment sklearn DLL policy")

    with tempfile.TemporaryDirectory() as td:
        env = {k: v for k, v in os.environ.items() if k not in ("SECURENET_HOSTED", "VERCEL", "DEMO")}
        env.update({
            "DATABASE_URL": "sqlite:///" + (Path(td) / "rbac.db").as_posix(),
            "MODEL_DIR": str(Path(td) / "models"),
            "BACKUP_DIRECTORY": str(Path(td) / "backups"),
            "BACKUP_ENCRYPTION_KEY": os.urandom(32).hex(),
            "SOURCE_KEY": "s" * 32,
            "ADMIN_PASSWORD": "admin-storage-password-1",
            "ANALYST_PASSWORD": "analyst-storage-password-1",
            "VIEWER_PASSWORD": "viewer-storage-password-1",
        })
        script = """
import os
from fastapi.testclient import TestClient
import api

with TestClient(api.app, base_url="http://127.0.0.1:8000") as client:
    assert client.get("/api/admin/storage").status_code == 401
    for role, expected in (("viewer", 403), ("analyst", 403), ("admin", 200)):
        pre = client.get("/api/csrf").json()["csrf"]
        lr = client.post("/api/login", json={"role": role, "password": os.environ[role.upper() + "_PASSWORD"]},
                         headers={"X-CSRF-Token": pre, "Origin": "http://127.0.0.1:8000"})
        assert lr.status_code == 200
        tok = lr.json()["csrf"]
        r = client.get("/api/admin/storage")
        assert r.status_code == expected, f"{role}: {r.status_code}"
        if expected == 200:
            body = r.text
            assert os.environ["BACKUP_DIRECTORY"] not in body
            assert os.environ["BACKUP_ENCRYPTION_KEY"] not in body
            data = r.json()
            assert data["database"]["dialect"] == "sqlite"
            assert data["retention"]["dry_run_only"] is True
        client.post("/api/logout", headers={"X-CSRF-Token": tok, "Origin": "http://127.0.0.1:8000"})
"""
        proc = subprocess.run([sys.executable, "-B", "-c", script], cwd=str(ROOT / "backend"), env=env, capture_output=True, text=True, timeout=60)
        assert proc.returncode == 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
