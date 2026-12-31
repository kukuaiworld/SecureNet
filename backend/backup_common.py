"""Shared configuration, encryption, locking, path safety, and manifest helpers for Task 04C.

Intentionally avoids importing `db`, `detector`, or `api` at module level so backup,
verification, restoration, retention, and scheduling tools never depend on ML runtime
libraries or fail when DATABASE_URL is omitted for offline verification.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import math
import os
import re
import shutil
import stat
import struct
import tempfile
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import unquote

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

APP_VERSION = "1.0.0"
MANIFEST_FORMAT_VERSION = 1
ENCRYPTED_MAGIC = b"SNBK01\x00\x01"
ENCRYPTED_CHUNK_SIZE = 4 * 1024 * 1024  # 4 MiB chunks
NONCE_PREFIX_LEN = 8
NONCE_LEN = 12
HEADER_LEN_STRUCT = struct.Struct(">I")
CHUNK_HDR_STRUCT = struct.Struct(">II")  # (ciphertext_len, is_final)
MANIFEST_FILENAME = "manifest.json"
STATUS_FILENAME = ".backup-status.json"
BACKUP_LOCK_FILENAME = ".backup.lock"
RETENTION_LOCK_FILENAME = ".retention.lock"
SCHEDULER_LOCK_FILENAME = ".scheduler.lock"
CODE_ROOT = Path(__file__).resolve().parent
ROOT = CODE_ROOT.parent if CODE_ROOT.name == "backend" else CODE_ROOT

EXPECTED_TABLES: frozenset[str] = frozenset({
    "events",
    "jobs",
    "incidents",
    "audit",
    "labels",
    "models",
    "model_bytes",
    "tokens",
    "users",
    "worker_health",
    "rate_limits",
    "rate_events",
    "devices",
    "device_pairings",
    "delivery_receipts",
})

LEGACY_CORE_TABLES: frozenset[str] = frozenset({
    "events",
    "jobs",
    "incidents",
    "audit",
    "labels",
    "models",
    "tokens",
    "users",
    "worker_health",
})

CRITICAL_UNIQUES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("events", ("source", "external")),
    ("jobs", ("event",)),
    ("incidents", ("session",)),
    ("labels", ("incident",)),
    ("device_pairings", ("code_hash",)),
)

CRITICAL_FKS: tuple[tuple[str, str, str, str], ...] = (
    ("jobs", "event", "events", "id"),
    ("labels", "incident", "incidents", "id"),
    ("model_bytes", "id", "models", "id"),
    ("delivery_receipts", "device_id", "devices", "id"),
)

REQUIRED_MANIFEST_FIELDS: frozenset[str] = frozenset({
    "manifest_version",
    "backup_id",
    "created_at",
    "created_ts",
    "engine",
    "app_version",
    "schema_revision",
    "schema_head",
    "backup_format",
    "compressed",
    "encrypted",
    "encryption_key_id",
    "files",
    "total_size_bytes",
    "duration_seconds",
    "verification",
    "restore_test",
    "artifacts",
    "row_counts",
    "snapshot_digest",
})

FORBIDDEN_MANIFEST_KEYS: frozenset[str] = frozenset({
    "password",
    "passwd",
    "secret",
    "source_key",
    "encryption_key",
    "backup_encryption_key",
    "database_url",
    "dsn",
    "connection_string",
    "token",
    "token_hash",
    "code_hash",
    "api_key",
    "pgpassword",
})

_BACKUP_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{5,80}$")
_SAFE_REL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$")
_HEX64_RE = re.compile(r"^[a-f0-9]{64}$")
_DSN_CRED_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:/\s@]+:)([^@\s/]+)(@)")
_SECRET_KV_RE = re.compile(
    r"(?i)\b(PGPASSWORD|BACKUP_ENCRYPTION_KEY|SOURCE_KEY|DB_PASSWORD|APP_DB_PASSWORD|"
    r"MIGRATE_DB_PASSWORD|BACKUP_DB_PASSWORD|ADMIN_PASSWORD|ANALYST_PASSWORD|"
    r"VIEWER_PASSWORD|MODEL_SIGNING_KEY)\s*=\s*([^\s;&'\"]+)"
)
_FORBIDDEN_DB_NAMES: frozenset[str] = frozenset({
    "agent.db",
    "agent.db-wal",
    "agent.db-shm",
    "agent.db-journal",
})
_FORBIDDEN_DIR_NAMES: frozenset[str] = frozenset({
    ".git",
    "backend",
    "web",
    "dist",
    "migrations",
    "db-init",
    "node_modules",
    ".venv",
    ".python",
})
_KNOWN_BACKUP_FORMATS: frozenset[str] = frozenset({
    "sqlite_online",
    "sqlite_online_gzip",
    "pg_custom",
})

_THREAD_LOCKS_GUARD = threading.Lock()
_THREAD_LOCKS: dict[str, threading.Lock] = {}


class BackupError(RuntimeError):
    """Base error for backup, verification, restore, retention, and scheduling failures."""


class ConfigError(BackupError):
    """Raised when backup or retention configuration is invalid or unsafe."""


class EncryptionError(BackupError):
    """Raised when backup encryption configuration is missing or authentication fails."""


class IntegrityError(BackupError):
    """Raised when manifest validation, checksum, format, or DB integrity fails."""


class LockBusyError(BackupError):
    """Raised when an overlapping backup, retention, or scheduler lock cannot be acquired."""


class StorageError(BackupError):
    """Raised when available storage is insufficient or unsafe."""


def utc_now_iso(stamp: float | None = None) -> str:
    ts = time.time() if stamp is None else float(stamp)
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_utc_iso(value: str) -> float:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise IntegrityError("Invalid UTC timestamp format in manifest")
    try:
        dt = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise IntegrityError("Invalid UTC timestamp value in manifest") from exc
    return dt.timestamp()


def redact_text(value: Any) -> str:
    text = "" if value is None else str(value)
    text = _DSN_CRED_RE.sub(r"\1***\3", text)
    text = _SECRET_KV_RE.sub(r"\1=***", text)
    # Strip control characters that could break logs
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", " ", text)[:1000]


def is_hosted_env(env: dict[str, str] | None = None) -> bool:
    src = os.environ if env is None else env
    return src.get("SECURENET_HOSTED") == "1" or src.get("VERCEL") == "1"


def parse_bool_env(name: str, default: bool, env: dict[str, str] | None = None) -> bool:
    src = os.environ if env is None else env
    raw = src.get(name)
    if raw is None or not raw.strip():
        return default
    val = raw.strip().lower()
    if val in ("1", "true", "yes", "on"):
        return True
    if val in ("0", "false", "no", "off"):
        return False
    raise ConfigError(f"Invalid boolean value for {name}")


def parse_int_env(
    name: str, default: int, minimum: int, maximum: int, env: dict[str, str] | None = None
) -> int:
    src = os.environ if env is None else env
    raw = src.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        val = int(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"Invalid integer for {name}") from exc
    if not minimum <= val <= maximum:
        raise ConfigError(f"{name} must be between {minimum} and {maximum}")
    return val


def parse_float_env(
    name: str, default: float, minimum: float, maximum: float, env: dict[str, str] | None = None
) -> float:
    src = os.environ if env is None else env
    raw = src.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        val = float(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"Invalid number for {name}") from exc
    if not math.isfinite(val) or not minimum <= val <= maximum:
        raise ConfigError(f"{name} must be between {minimum} and {maximum}")
    return val


def restrict_permissions(path: Path, is_dir: bool = False) -> None:
    """Apply restrictive POSIX permissions (0700 dir, 0600 file). Best-effort on Windows."""
    if os.name == "nt":
        return
    try:
        os.chmod(path, 0o700 if is_dir else 0o600)
    except OSError:
        pass


def fsync_file(path: Path) -> None:
    mode = "r+b" if os.name == "nt" else "rb"
    with open(path, mode) as fh:
        os.fsync(fh.fileno())


def fsync_dir(path: Path) -> None:
    if os.name == "nt":
        return
    try:
        fd = os.open(str(path), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def atomic_write_bytes(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    restrict_permissions(target.parent, is_dir=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        restrict_permissions(tmp_path, is_dir=False)
        os.replace(tmp_path, target)
        fsync_dir(target.parent)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def atomic_write_json(target: Path, payload: dict[str, Any]) -> None:
    encoded = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    atomic_write_bytes(target, encoded)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def validate_backup_id(backup_id: str) -> str:
    if not isinstance(backup_id, str) or not _BACKUP_ID_RE.fullmatch(backup_id):
        raise IntegrityError("Invalid backup ID format")
    if ".." in backup_id or "/" in backup_id or "\\" in backup_id:
        raise IntegrityError("Unsafe backup ID")
    return backup_id


def validate_safe_filename(name: str) -> str:
    if not isinstance(name, str) or not _SAFE_REL_RE.fullmatch(name):
        raise IntegrityError(f"Unsafe filename in backup manifest: {redact_text(name)}")
    if ".." in name:
        raise IntegrityError("Path traversal sequence rejected")
    return name


def _check_no_null_bytes(raw: str, label: str) -> None:
    if "\x00" in raw or any(ord(ch) < 32 for ch in raw):
        raise ConfigError(f"Invalid control character in {label}")


def is_agent_db_path(path: Path) -> bool:
    name = path.name.lower()
    if name in _FORBIDDEN_DB_NAMES:
        return True
    try:
        resolved = path.resolve(strict=False)
        if resolved.name.lower() in _FORBIDDEN_DB_NAMES:
            return True
        if (resolved.parent / "agent-bridge.lock").exists() or (
            resolved.parent / "agent.lock"
        ).exists() and name.startswith("agent"):
            return True
    except OSError:
        return True
    return False


def validate_backup_directory(raw_dir: str | Path, create: bool = False) -> Path:
    if raw_dir is None or str(raw_dir).strip() == "":
        raise ConfigError("BACKUP_DIRECTORY must be configured")
    raw_str = str(raw_dir).strip()
    _check_no_null_bytes(raw_str, "BACKUP_DIRECTORY")
    candidate = Path(raw_str)
    if candidate.is_symlink():
        raise ConfigError("BACKUP_DIRECTORY must not be a symlink")
    resolved = candidate.resolve(strict=False)
    if resolved == resolved.parent:
        raise ConfigError("BACKUP_DIRECTORY must not be a filesystem root")
    # Refuse storing backups inside project source/static directories
    for forbidden in _FORBIDDEN_DIR_NAMES:
        fdir = (ROOT / forbidden).resolve(strict=False)
        if resolved == fdir or fdir in resolved.parents:
            raise ConfigError(f"BACKUP_DIRECTORY must not reside inside '{forbidden}'")
    if resolved == ROOT.resolve(strict=False):
        raise ConfigError("BACKUP_DIRECTORY must not be the repository root itself")
    if create:
        resolved.mkdir(parents=True, exist_ok=True)
        restrict_permissions(resolved, is_dir=True)
    elif resolved.exists() and not resolved.is_dir():
        raise ConfigError("BACKUP_DIRECTORY exists and is not a directory")
    return resolved


def resolve_child_safe(base_dir: Path, name: str, must_exist: bool = False) -> Path:
    clean = validate_safe_filename(name)
    base_resolved = base_dir.resolve(strict=False)
    candidate = base_resolved / clean
    if candidate.is_symlink():
        raise IntegrityError("Symlink entries are not permitted inside backup storage")
    resolved = candidate.resolve(strict=False)
    if resolved.parent != base_resolved:
        raise IntegrityError("Backup path escaped target directory")
    if must_exist and not resolved.exists():
        raise IntegrityError(f"Missing expected backup file: {clean}")
    return resolved


def resolve_backup_dir(backup_root: Path, backup_id: str) -> Path:
    clean_id = validate_backup_id(backup_id)
    base_resolved = backup_root.resolve(strict=False)
    target = base_resolved / clean_id
    if target.is_symlink():
        raise IntegrityError("Backup directory symlink rejected")
    resolved = target.resolve(strict=False)
    if resolved.parent != base_resolved:
        raise IntegrityError("Backup ID escaped BACKUP_DIRECTORY")
    return resolved


def is_sqlite_url(raw: str) -> bool:
    return raw.strip().lower().startswith("sqlite:")


def sqlite_path_from_url(raw: str) -> Path:
    if not is_sqlite_url(raw):
        raise ConfigError("Expected a SQLite URL")
    trimmed = raw.strip()
    if ":memory:" in trimmed.lower():
        raise ConfigError("In-memory SQLite databases cannot be backed up via file path")
    # Handle sqlite:///relative, sqlite:////abs, sqlite:///C:/abs
    prefix = "sqlite:///"
    if not trimmed.lower().startswith(prefix):
        raise ConfigError("Unsupported SQLite URL format")
    rest = unquote(trimmed[len(prefix):].split("?", 1)[0])
    if not rest:
        raise ConfigError("Empty SQLite database path")
    return Path(rest)


def is_postgresql_url(raw: str) -> bool:
    low = raw.strip().lower()
    return low.startswith(("postgresql://", "postgresql+psycopg://", "postgres://"))


def check_free_space_mb(directory: Path) -> float:
    probe = directory
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    usage = shutil.disk_usage(probe)
    return usage.free / (1024 * 1024)


def ensure_free_space(directory: Path, required_mb: float) -> float:
    free_mb = check_free_space_mb(directory)
    if free_mb < required_mb:
        raise StorageError(
            f"Insufficient free disk space: {free_mb:.1f} MiB available, {required_mb:.1f} MiB required"
        )
    return free_mb


def known_migration_revisions() -> set[str]:
    versions_dir = CODE_ROOT / "migrations" / "versions"
    revs: set[str] = set()
    if not versions_dir.is_dir():
        return revs
    rev_re = re.compile(r'^revision\s*=\s*["\']([^"\']+)["\']', re.MULTILINE)
    for path in versions_dir.glob("*.py"):
        match = rev_re.search(path.read_text(encoding="utf-8"))
        if match:
            revs.add(match.group(1))
    return revs


def get_expected_head_revision() -> str:
    versions_dir = CODE_ROOT / "migrations" / "versions"
    if not versions_dir.is_dir():
        return "0003_device_baselines"
    rev_re = re.compile(r'^revision\s*=\s*["\']([^"\']+)["\']', re.MULTILINE)
    down_re = re.compile(r'^down_revision\s*=\s*(?:["\']([^"\']+)["\']|None)', re.MULTILINE)
    revs: set[str] = set()
    parents: set[str] = set()
    for path in sorted(versions_dir.glob("*.py")):
        text = path.read_text(encoding="utf-8")
        rm = rev_re.search(text)
        if not rm:
            continue
        revs.add(rm.group(1))
        dm = down_re.search(text)
        if dm and dm.group(1):
            parents.add(dm.group(1))
    heads = sorted(revs - parents)
    if len(heads) == 1:
        return heads[0]
    return "0003_device_baselines"


def parse_encryption_key_material(raw: str) -> bytes:
    cleaned = raw.strip()
    if not cleaned:
        raise EncryptionError("Backup encryption key is empty")
    if re.fullmatch(r"[0-9a-fA-F]{64}", cleaned):
        return bytes.fromhex(cleaned)
    try:
        decoded = base64.b64decode(cleaned, validate=True)
    except Exception:
        try:
            padded = cleaned + "=" * (-len(cleaned) % 4)
            decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
        except Exception as exc:
            raise EncryptionError(
                "BACKUP_ENCRYPTION_KEY must be 64 hex characters or base64-encoded 32 bytes"
            ) from exc
    if len(decoded) != 32:
        raise EncryptionError("BACKUP_ENCRYPTION_KEY must decode to exactly 32 bytes (AES-256)")
    return decoded


def load_encryption_key(env: dict[str, str] | None = None, required: bool = False) -> bytes | None:
    src = os.environ if env is None else env
    raw_key = (src.get("BACKUP_ENCRYPTION_KEY") or "").strip()
    key_file = (src.get("BACKUP_ENCRYPTION_KEY_FILE") or "").strip()
    if raw_key and key_file:
        raise EncryptionError("Set either BACKUP_ENCRYPTION_KEY or BACKUP_ENCRYPTION_KEY_FILE, not both")
    if key_file:
        _check_no_null_bytes(key_file, "BACKUP_ENCRYPTION_KEY_FILE")
        p = Path(key_file)
        if not p.is_file():
            raise EncryptionError("BACKUP_ENCRYPTION_KEY_FILE does not exist")
        if os.name != "nt":
            mode = stat.S_IMODE(p.stat().st_mode)
            if mode & 0o077:
                raise EncryptionError("BACKUP_ENCRYPTION_KEY_FILE permissions are too permissive (require 0600)")
        raw_key = p.read_text(encoding="utf-8").strip()
    if not raw_key:
        if required:
            raise EncryptionError(
                "Backup encryption is required (BACKUP_ENCRYPTION_REQUIRED=1) but no encryption key is configured"
            )
        return None
    return parse_encryption_key_material(raw_key)


def encryption_key_id(key: bytes) -> str:
    return hmac.new(key, b"sentinel-backup-key-id-v1", hashlib.sha256).hexdigest()[:12]


def _chunk_nonce(prefix: bytes, index: int) -> bytes:
    return prefix + struct.pack(">I", index)


def _chunk_aad(header_bytes: bytes, index: int, is_final: int) -> bytes:
    return ENCRYPTED_MAGIC + header_bytes + struct.pack(">II", index, is_final)


def encrypt_file(src_path: Path, dst_path: Path, key: bytes, payload_name: str) -> str:
    """Encrypt src_path to dst_path using chunked AES-256-GCM (cryptography.hazmat)."""
    if len(key) != 32:
        raise EncryptionError("Encryption key must be 32 bytes")
    key_id = encryption_key_id(key)
    nonce_prefix = os.urandom(NONCE_PREFIX_LEN)
    header = {
        "v": 1,
        "alg": "AES-256-GCM",
        "chunk_size": ENCRYPTED_CHUNK_SIZE,
        "key_id": key_id,
        "nonce_prefix": base64.b64encode(nonce_prefix).decode("ascii"),
        "payload_name": validate_safe_filename(payload_name),
    }
    header_bytes = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    aead = AESGCM(key)

    dst_path.parent.mkdir(parents=True, exist_ok=True)
    with open(src_path, "rb") as src, open(dst_path, "wb") as dst:
        dst.write(ENCRYPTED_MAGIC)
        dst.write(HEADER_LEN_STRUCT.pack(len(header_bytes)))
        dst.write(header_bytes)
        index = 0
        current = src.read(ENCRYPTED_CHUNK_SIZE)
        while True:
            nxt = src.read(ENCRYPTED_CHUNK_SIZE)
            is_final = 1 if not nxt else 0
            nonce = _chunk_nonce(nonce_prefix, index)
            aad = _chunk_aad(header_bytes, index, is_final)
            ct = aead.encrypt(nonce, current, aad)
            dst.write(CHUNK_HDR_STRUCT.pack(len(ct), is_final))
            dst.write(ct)
            if is_final:
                break
            current = nxt
            index += 1
            if index >= 0xFFFFFFFF:
                raise EncryptionError("Backup exceeds maximum encrypted chunk count")
        dst.flush()
        os.fsync(dst.fileno())
    restrict_permissions(dst_path, is_dir=False)
    return key_id


def decrypt_file(src_path: Path, dst_path: Path, key: bytes) -> dict[str, Any]:
    """Decrypt and authenticate a chunked AES-256-GCM backup file. Deletes partial output on error."""
    if key is None or len(key) != 32:
        raise EncryptionError("Valid 32-byte backup decryption key required")
    aead = AESGCM(key)
    expected_key_id = encryption_key_id(key)
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(src_path, "rb") as src, open(dst_path, "wb") as dst:
            magic = src.read(len(ENCRYPTED_MAGIC))
            if magic != ENCRYPTED_MAGIC:
                raise IntegrityError("Unsupported or corrupted encrypted backup header")
            len_raw = src.read(HEADER_LEN_STRUCT.size)
            if len(len_raw) != HEADER_LEN_STRUCT.size:
                raise IntegrityError("Truncated encrypted backup header length")
            header_len = HEADER_LEN_STRUCT.unpack(len_raw)[0]
            if header_len <= 0 or header_len > 16384:
                raise IntegrityError("Invalid encrypted backup header size")
            header_bytes = src.read(header_len)
            if len(header_bytes) != header_len:
                raise IntegrityError("Truncated encrypted backup header")
            try:
                header = json.loads(header_bytes.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise IntegrityError("Corrupted encrypted backup header JSON") from exc
            if (
                not isinstance(header, dict)
                or header.get("v") != 1
                or header.get("alg") != "AES-256-GCM"
                or not isinstance(header.get("key_id"), str)
                or not isinstance(header.get("nonce_prefix"), str)
            ):
                raise IntegrityError("Unsupported encrypted backup format metadata")
            if not hmac.compare_digest(header["key_id"].encode("ascii"), expected_key_id.encode("ascii")):
                raise EncryptionError("Incorrect backup encryption key (key ID mismatch)")
            try:
                nonce_prefix = base64.b64decode(header["nonce_prefix"], validate=True)
            except Exception as exc:
                raise IntegrityError("Corrupted encrypted backup nonce prefix") from exc
            if len(nonce_prefix) != NONCE_PREFIX_LEN:
                raise IntegrityError("Invalid encrypted backup nonce prefix length")
            chunk_size = header.get("chunk_size")
            if not isinstance(chunk_size, int) or not 1024 <= chunk_size <= 64 * 1024 * 1024:
                raise IntegrityError("Invalid encrypted backup chunk size")

            index = 0
            saw_final = False
            while True:
                ch_raw = src.read(CHUNK_HDR_STRUCT.size)
                if not ch_raw:
                    break
                if len(ch_raw) != CHUNK_HDR_STRUCT.size:
                    raise IntegrityError("Truncated encrypted backup chunk header")
                ct_len, is_final = CHUNK_HDR_STRUCT.unpack(ch_raw)
                if is_final not in (0, 1) or ct_len < 16 or ct_len > chunk_size + 16:
                    raise IntegrityError("Corrupted encrypted backup chunk metadata")
                ct = src.read(ct_len)
                if len(ct) != ct_len:
                    raise IntegrityError("Truncated encrypted backup ciphertext")
                nonce = _chunk_nonce(nonce_prefix, index)
                aad = _chunk_aad(header_bytes, index, is_final)
                try:
                    pt = aead.decrypt(nonce, ct, aad)
                except InvalidTag as exc:
                    raise EncryptionError("Backup decryption authentication failed (wrong key or tampered file)") from exc
                dst.write(pt)
                index += 1
                if is_final == 1:
                    saw_final = True
                    # Reject trailing unexpected bytes after authenticated final chunk
                    trailing = src.read(1)
                    if trailing:
                        raise IntegrityError("Unexpected trailing data after encrypted backup stream")
                    break
            if not saw_final:
                raise IntegrityError("Truncated encrypted backup stream (missing final authenticated chunk)")
            dst.flush()
            os.fsync(dst.fileno())
        restrict_permissions(dst_path, is_dir=False)
        return header
    except BaseException:
        try:
            dst_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def verify_encrypted_file_integrity(src_path: Path, key: bytes) -> dict[str, Any]:
    """Authenticate an encrypted backup file in bounded memory without writing plaintext to disk."""
    if key is None or len(key) != 32:
        raise EncryptionError("Valid 32-byte backup decryption key required")
    aead = AESGCM(key)
    expected_key_id = encryption_key_id(key)
    with open(src_path, "rb") as src:
        magic = src.read(len(ENCRYPTED_MAGIC))
        if magic != ENCRYPTED_MAGIC:
            raise IntegrityError("Unsupported or corrupted encrypted backup header")
        len_raw = src.read(HEADER_LEN_STRUCT.size)
        if len(len_raw) != HEADER_LEN_STRUCT.size:
            raise IntegrityError("Truncated encrypted backup header length")
        header_len = HEADER_LEN_STRUCT.unpack(len_raw)[0]
        if header_len <= 0 or header_len > 16384:
            raise IntegrityError("Invalid encrypted backup header size")
        header_bytes = src.read(header_len)
        if len(header_bytes) != header_len:
            raise IntegrityError("Truncated encrypted backup header")
        header = json.loads(header_bytes.decode("utf-8"))
        if not hmac.compare_digest(str(header.get("key_id", "")).encode("ascii"), expected_key_id.encode("ascii")):
            raise EncryptionError("Incorrect backup encryption key (key ID mismatch)")
        nonce_prefix = base64.b64decode(header["nonce_prefix"], validate=True)
        chunk_size = int(header["chunk_size"])
        index = 0
        saw_final = False
        while True:
            ch_raw = src.read(CHUNK_HDR_STRUCT.size)
            if not ch_raw:
                break
            if len(ch_raw) != CHUNK_HDR_STRUCT.size:
                raise IntegrityError("Truncated encrypted backup chunk header")
            ct_len, is_final = CHUNK_HDR_STRUCT.unpack(ch_raw)
            if is_final not in (0, 1) or ct_len < 16 or ct_len > chunk_size + 16:
                raise IntegrityError("Corrupted encrypted backup chunk metadata")
            ct = src.read(ct_len)
            if len(ct) != ct_len:
                raise IntegrityError("Truncated encrypted backup ciphertext")
            try:
                aead.decrypt(_chunk_nonce(nonce_prefix, index), ct, _chunk_aad(header_bytes, index, is_final))
            except InvalidTag as exc:
                raise EncryptionError("Backup decryption authentication failed (wrong key or tampered file)") from exc
            index += 1
            if is_final == 1:
                saw_final = True
                if src.read(1):
                    raise IntegrityError("Unexpected trailing data after encrypted backup stream")
                break
        if not saw_final:
            raise IntegrityError("Truncated encrypted backup stream (missing final authenticated chunk)")
        return header


@contextlib.contextmanager
def file_lock(lock_path: Path, timeout: float = 0.0, label: str = "operation") -> Iterator[None]:
    """Acquire an exclusive non-overlapping lock across threads and OS processes."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    resolved_key = str(lock_path.resolve(strict=False))
    with _THREAD_LOCKS_GUARD:
        tlock = _THREAD_LOCKS.setdefault(resolved_key, threading.Lock())
    deadline = time.monotonic() + max(0.0, timeout)

    acquired_thread = tlock.acquire(blocking=False)
    while not acquired_thread and time.monotonic() < deadline:
        time.sleep(0.05)
        acquired_thread = tlock.acquire(blocking=False)
    if not acquired_thread:
        raise LockBusyError(f"Another {label} is already running")

    fh = None
    locked_os = False
    try:
        fh = open(lock_path, "a+b")
        restrict_permissions(lock_path, is_dir=False)
        if os.name == "nt":
            import msvcrt

            fh.seek(0, os.SEEK_END)
            if fh.tell() == 0:
                fh.write(b"0")
                fh.flush()
            while True:
                try:
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                    locked_os = True
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise LockBusyError(f"Another {label} is already running")
                    time.sleep(0.05)
        else:
            import fcntl

            while True:
                try:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked_os = True
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise LockBusyError(f"Another {label} is already running")
                    time.sleep(0.05)
        yield
    finally:
        if fh is not None:
            if locked_os:
                try:
                    if os.name == "nt":
                        import msvcrt

                        fh.seek(0)
                        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl

                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
            try:
                fh.close()
            except OSError:
                pass
        tlock.release()


def _check_manifest_no_secrets(obj: Any, path: str = "manifest") -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in FORBIDDEN_MANIFEST_KEYS:
                raise IntegrityError(f"Forbidden sensitive field '{k}' found in {path}")
            _check_manifest_no_secrets(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            _check_manifest_no_secrets(item, f"{path}[{i}]")
    elif isinstance(obj, str):
        if _DSN_CRED_RE.search(obj):
            raise IntegrityError(f"Credentialed connection string detected in {path}")


def validate_manifest_dict(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise IntegrityError("Backup manifest must be a JSON object")
    missing = sorted(REQUIRED_MANIFEST_FIELDS - set(data.keys()))
    if missing:
        raise IntegrityError(f"Backup manifest missing required fields: {missing}")
    _check_manifest_no_secrets(data)
    if data["manifest_version"] != MANIFEST_FORMAT_VERSION:
        raise IntegrityError(f"Unsupported manifest version: {data['manifest_version']!r}")
    validate_backup_id(data["backup_id"])
    parse_utc_iso(data["created_at"])
    if data["engine"] not in ("sqlite", "postgresql"):
        raise IntegrityError(f"Unsupported backup engine: {data['engine']!r}")
    if data["backup_format"] not in _KNOWN_BACKUP_FORMATS:
        raise IntegrityError(f"Unsupported backup format: {data['backup_format']!r}")
    if not isinstance(data["encrypted"], bool) or not isinstance(data["compressed"], bool):
        raise IntegrityError("Manifest encrypted/compressed flags must be booleans")
    if data["encrypted"] and not isinstance(data["encryption_key_id"], str):
        raise IntegrityError("Encrypted backup manifest missing encryption_key_id")
    files = data["files"]
    if not isinstance(files, list) or not files:
        raise IntegrityError("Backup manifest must list at least one backup file")
    seen_names: set[str] = set()
    total = 0
    has_db = False
    for entry in files:
        if not isinstance(entry, dict):
            raise IntegrityError("Invalid manifest file entry")
        name = validate_safe_filename(entry.get("name", ""))
        if name in seen_names or name == MANIFEST_FILENAME:
            raise IntegrityError(f"Duplicate or reserved filename in manifest: {name}")
        seen_names.add(name)
        role = entry.get("role")
        if role not in ("database", "artifacts"):
            raise IntegrityError(f"Invalid manifest file role: {role!r}")
        if role == "database":
            has_db = True
        size = entry.get("size_bytes")
        if not isinstance(size, int) or size <= 0:
            raise IntegrityError(f"Invalid file size in manifest for {name}")
        sha = entry.get("sha256")
        if not isinstance(sha, str) or not _HEX64_RE.fullmatch(sha):
            raise IntegrityError(f"Invalid SHA-256 checksum in manifest for {name}")
        if entry.get("uncompressed_sha256") is not None:
            if not isinstance(entry["uncompressed_sha256"], str) or not _HEX64_RE.fullmatch(
                entry["uncompressed_sha256"]
            ):
                raise IntegrityError(f"Invalid uncompressed SHA-256 in manifest for {name}")
        total += size
    if not has_db:
        raise IntegrityError("Backup manifest missing database file entry")
    if data["total_size_bytes"] != total:
        raise IntegrityError("Backup manifest total_size_bytes mismatch")
    if not isinstance(data["duration_seconds"], (int, float)) or data["duration_seconds"] < 0:
        raise IntegrityError("Invalid backup duration_seconds in manifest")
    if not isinstance(data["artifacts"], list):
        raise IntegrityError("Manifest artifacts field must be a list")
    if not isinstance(data["row_counts"], dict):
        raise IntegrityError("Manifest row_counts field must be an object")
    return data


def read_manifest(backup_dir: Path) -> dict[str, Any]:
    manifest_path = resolve_child_safe(backup_dir, MANIFEST_FILENAME, must_exist=True)
    if manifest_path.stat().st_size > 2 * 1024 * 1024:
        raise IntegrityError("Backup manifest exceeds maximum allowed size")
    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise IntegrityError("Backup manifest is missing or invalid JSON") from exc
    return validate_manifest_dict(raw)


def status_file_path(backup_dir: Path, env: dict[str, str] | None = None) -> Path:
    src = os.environ if env is None else env
    override = (src.get("BACKUP_STATUS_PATH") or "").strip()
    if override:
        _check_no_null_bytes(override, "BACKUP_STATUS_PATH")
        return Path(override)
    return backup_dir / STATUS_FILENAME


def read_status(backup_dir: Path, env: dict[str, str] | None = None) -> dict[str, Any]:
    p = status_file_path(backup_dir, env)
    if not p.is_file():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def update_status(backup_dir: Path, patch: dict[str, Any], env: dict[str, str] | None = None) -> dict[str, Any]:
    p = status_file_path(backup_dir, env)
    current = read_status(backup_dir, env)
    current.update(patch)
    current["updated_at"] = utc_now_iso()
    atomic_write_json(p, current)
    return current


@dataclass(frozen=True)
class BackupConfig:
    enabled: bool
    directory: str
    interval_hours: float
    retention_days: int
    max_count: int
    timeout_seconds: int
    verify_enabled: bool
    encryption_required: bool
    min_free_space_mb: int
    max_retries: int
    compress: bool
    hardened: bool
    hosted: bool

    def public_summary(self, encryption_configured: bool) -> dict[str, Any]:
        """Safe subset suitable for admin HTTP API (no filesystem paths or keys)."""
        return {
            "enabled": self.enabled,
            "directory_configured": bool(self.directory),
            "interval_hours": self.interval_hours,
            "retention_days": self.retention_days,
            "max_count": self.max_count,
            "timeout_seconds": self.timeout_seconds,
            "verify_enabled": self.verify_enabled,
            "encryption_required": self.encryption_required,
            "encryption_configured": encryption_configured,
            "min_free_space_mb": self.min_free_space_mb,
            "compress": self.compress,
        }


def public_backup_overview(env: dict[str, str] | None = None) -> dict[str, Any]:
    """Read-only, redacted backup status summary for the admin Storage dashboard.

    Never exposes filesystem paths, encryption keys, connection strings, or raw dumps.
    """
    src = os.environ if env is None else env
    warnings: list[str] = []
    enc_configured = False
    try:
        enc_configured = bool((src.get("BACKUP_ENCRYPTION_KEY") or "").strip() or (src.get("BACKUP_ENCRYPTION_KEY_FILE") or "").strip())
    except Exception:
        enc_configured = False

    try:
        cfg = load_backup_config(env=src, validate_for_scheduler=False)
    except BackupError as exc:
        return {
            "status": "misconfigured",
            "config_valid": False,
            "enabled": False,
            "encryption_configured": enc_configured,
            "encryption_required": is_hosted_env(src),
            "directory_configured": False,
            "warnings": [redact_text(exc)],
            "verified_count": 0,
            "total_count": 0,
            "total_size_bytes": 0,
            "last_success_ts": None,
            "last_success_id": None,
            "last_success_verified": False,
            "last_failure_ts": None,
            "last_failure_code": None,
            "next_scheduled_ts": None,
            "free_space_mb": None,
            "low_storage_warning": False,
            "scheduler_active": False,
            "external_backup_recommended": is_hosted_env(src),
        }

    if cfg.hosted:
        warnings.append(
            "Serverless hosted deployment: rely on managed PostgreSQL automated backups and external scheduled dumps."
        )
        return {
            **cfg.public_summary(enc_configured),
            "status": "external_managed",
            "config_valid": True,
            "warnings": warnings,
            "verified_count": 0,
            "total_count": 0,
            "total_size_bytes": 0,
            "last_success_ts": None,
            "last_success_id": None,
            "last_success_verified": False,
            "last_failure_ts": None,
            "last_failure_code": None,
            "next_scheduled_ts": None,
            "free_space_mb": None,
            "low_storage_warning": False,
            "scheduler_active": False,
            "external_backup_recommended": True,
        }

    # Defer missing-key warning until we inspect whether the dedicated backup executor is already writing encrypted backups.
    if not cfg.directory:
        if cfg.encryption_required and not enc_configured:
            warnings.append("Backup encryption is required, but no encryption key is configured.")
        warnings.append("BACKUP_DIRECTORY is not configured; automated local backups are disabled.")
        return {
            **cfg.public_summary(enc_configured),
            "status": "unconfigured",
            "config_valid": True,
            "warnings": warnings,
            "verified_count": 0,
            "total_count": 0,
            "total_size_bytes": 0,
            "last_success_ts": None,
            "last_success_id": None,
            "last_success_verified": False,
            "last_success_encrypted": False,
            "last_failure_ts": None,
            "last_failure_code": None,
            "next_scheduled_ts": None,
            "free_space_mb": None,
            "low_storage_warning": False,
            "scheduler_active": False,
            "external_backup_recommended": False,
        }

    broot = validate_backup_directory(cfg.directory, create=False)
    if not broot.exists():
        if cfg.encryption_required and not enc_configured:
            warnings.append("Backup encryption is required, but no encryption key is configured.")
        warnings.append("Configured backup storage is not yet initialized.")
        return {
            **cfg.public_summary(enc_configured),
            "status": "unavailable" if cfg.enabled else "disabled",
            "config_valid": True,
            "warnings": warnings,
            "verified_count": 0,
            "total_count": 0,
            "total_size_bytes": 0,
            "last_success_ts": None,
            "last_success_id": None,
            "last_success_verified": False,
            "last_success_encrypted": False,
            "last_failure_ts": None,
            "last_failure_code": None,
            "next_scheduled_ts": None,
            "free_space_mb": None,
            "low_storage_warning": False,
            "scheduler_active": False,
            "external_backup_recommended": False,
        }

    st = read_status(broot, env=src)
    valid_count = 0
    verified_count = 0
    invalid_count = 0
    total_bytes = 0
    latest_verified: dict[str, Any] | None = None
    for child in broot.iterdir():
        if not child.is_dir() or child.is_symlink() or child.name.startswith("."):
            continue
        try:
            validate_backup_id(child.name)
            m = read_manifest(child)
            valid_count += 1
            total_bytes += int(m.get("total_size_bytes", 0))
            if (m.get("verification") or {}).get("status") == "verified":
                verified_count += 1
                if latest_verified is None or float(m.get("created_ts", 0.0)) > float(latest_verified.get("created_ts", 0.0)):
                    latest_verified = m
        except IntegrityError:
            invalid_count += 1

    latest_encrypted = bool(latest_verified and latest_verified.get("encrypted"))
    if cfg.encryption_required and not enc_configured and not latest_encrypted:
        warnings.append("Backup encryption is required, but no encryption key is configured.")
    elif cfg.encryption_required and latest_verified and not latest_encrypted:
        warnings.append("Latest verified backup is unencrypted while encryption is required.")

    free_mb = round(check_free_space_mb(broot), 1)
    low_space = free_mb < cfg.min_free_space_mb
    if low_space:
        warnings.append(f"Low backup storage: {free_mb:.1f} MiB free (minimum {cfg.min_free_space_mb} MiB).")
    if invalid_count:
        warnings.append(f"{invalid_count} backup archive(s) have missing or invalid manifests.")
    last_fail_ts = st.get("last_failure_ts")
    last_ok_ts = st.get("last_success_ts") or (latest_verified["created_ts"] if latest_verified else None)
    if last_fail_ts and (not last_ok_ts or float(last_fail_ts) > float(last_ok_ts)):
        warnings.append("The most recent backup attempt failed.")

    hb_ts = st.get("scheduler_heartbeat_ts")
    scheduler_active = bool(cfg.enabled and isinstance(hb_ts, (int, float)) and (time.time() - float(hb_ts)) < 180.0)
    if cfg.enabled and not scheduler_active:
        warnings.append("Automated backups are enabled, but no active scheduler heartbeat has been observed.")
    if valid_count == 0:
        status_val = "no_backups"
    elif last_fail_ts and (not last_ok_ts or float(last_fail_ts) > float(last_ok_ts)):
        status_val = "degraded"
    elif verified_count > 0:
        status_val = "healthy"
    else:
        status_val = "unverified"

    return {
        **cfg.public_summary(enc_configured),
        "status": status_val,
        "config_valid": True,
        "warnings": warnings,
        "verified_count": verified_count,
        "total_count": valid_count,
        "invalid_count": invalid_count,
        "total_size_bytes": total_bytes,
        "last_success_ts": last_ok_ts,
        "last_success_id": st.get("last_success_id") or (latest_verified["backup_id"] if latest_verified else None),
        "last_success_verified": bool(st.get("last_success_verified", latest_verified is not None)),
        "last_success_encrypted": latest_encrypted,
        "last_failure_ts": last_fail_ts,
        "last_failure_code": st.get("last_failure_code"),
        "next_scheduled_ts": st.get("next_scheduled_ts"),
        "free_space_mb": free_mb,
        "low_storage_warning": low_space,
        "scheduler_active": scheduler_active,
        "external_backup_recommended": False,
    }


def load_backup_config(
    env: dict[str, str] | None = None,
    validate_for_scheduler: bool = False,
) -> BackupConfig:
    src = os.environ if env is None else env
    hosted = is_hosted_env(src)
    hardened = hosted or parse_bool_env("BACKUP_HARDENED", False, src)
    enabled = parse_bool_env("BACKUP_ENABLED", False, src)
    raw_dir = (src.get("BACKUP_DIRECTORY") or "").strip()
    if raw_dir:
        _check_no_null_bytes(raw_dir, "BACKUP_DIRECTORY")
    interval_hours = parse_float_env("BACKUP_INTERVAL_HOURS", 24.0, 1.0, 720.0, src)
    retention_days = parse_int_env("BACKUP_RETENTION_DAYS", 7, 1, 3650, src)
    max_count = parse_int_env("BACKUP_MAX_COUNT", 14, 1, 1000, src)
    timeout_seconds = parse_int_env("BACKUP_TIMEOUT_SECONDS", 300, 5, 7200, src)
    verify_enabled = parse_bool_env("BACKUP_VERIFY_ENABLED", True, src)
    enc_default = hardened
    encryption_required = parse_bool_env("BACKUP_ENCRYPTION_REQUIRED", enc_default, src)
    if hardened and not encryption_required:
        raise ConfigError("BACKUP_ENCRYPTION_REQUIRED cannot be disabled in hardened/hosted mode")
    min_free_space_mb = parse_int_env("BACKUP_MIN_FREE_SPACE_MB", 256, 1, 1048576, src)
    max_retries = parse_int_env("BACKUP_MAX_RETRIES", 2, 0, 5, src)
    compress = parse_bool_env("BACKUP_COMPRESS", True, src)

    if validate_for_scheduler and enabled:
        if not raw_dir:
            raise ConfigError("BACKUP_ENABLED=1 requires BACKUP_DIRECTORY to be configured")
        validate_backup_directory(raw_dir, create=False)
        if encryption_required:
            load_encryption_key(src, required=True)
    elif raw_dir and not hosted:
        validate_backup_directory(raw_dir, create=False)

    return BackupConfig(
        enabled=enabled,
        directory=raw_dir,
        interval_hours=interval_hours,
        retention_days=retention_days,
        max_count=max_count,
        timeout_seconds=timeout_seconds,
        verify_enabled=verify_enabled,
        encryption_required=encryption_required,
        min_free_space_mb=min_free_space_mb,
        max_retries=max_retries,
        compress=compress,
        hardened=hardened,
        hosted=hosted,
    )


def pg_client_version(tool: str = "pg_dump", timeout: int = 10) -> tuple[int, str]:
    import subprocess

    try:
        proc = subprocess.run(
            [tool, "--version"],
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
        )
    except FileNotFoundError as exc:
        raise BackupError(f"PostgreSQL client tool '{tool}' is not installed or not in PATH") from exc
    except subprocess.TimeoutExpired as exc:
        raise BackupError(f"Timed out checking '{tool} --version'") from exc
    if proc.returncode != 0:
        raise BackupError(f"Failed checking '{tool} --version': {redact_text(proc.stderr)}")
    raw = (proc.stdout or proc.stderr).strip()
    m = re.search(r"(\d+)(?:\.(\d+))?", raw)
    if not m:
        raise BackupError(f"Could not parse version output from '{tool}': {redact_text(raw)}")
    return int(m.group(1)), raw


@contextlib.contextmanager
def pgpass_environment(raw_url: str, connect_timeout: int = 10, app_name: str = "sentinel-backup") -> Iterator[tuple[dict[str, str], list[str]]]:
    """Build safe subprocess env + non-secret CLI target args using a temporary 0600 PGPASSFILE.

    Never puts database passwords in argv or inherited process environment.
    """
    from sqlalchemy.engine import make_url

    url = make_url(raw_url)
    if not url.drivername.startswith("postgresql") and url.drivername != "postgres":
        raise ConfigError("Expected a PostgreSQL connection URL")
    host = url.host or "localhost"
    port = str(url.port or 5432)
    database = url.database or ""
    username = url.username or ""
    password = url.password or ""
    if not database:
        raise ConfigError("PostgreSQL URL must specify a database name")

    def _esc(val: str) -> str:
        return val.replace("\\", "\\\\").replace(":", "\\:")

    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("PGPASSWORD", "PGPASSFILE", "DATABASE_URL", "BACKUP_ENCRYPTION_KEY", "SOURCE_KEY")
    }
    env["PGCONNECT_TIMEOUT"] = str(max(1, int(connect_timeout)))
    env["PGAPPNAME"] = app_name
    for qkey, qval in (url.query or {}).items():
        if qkey == "sslmode" and qval in ("disable", "allow", "prefer", "require", "verify-ca", "verify-full"):
            env["PGSSLMODE"] = str(qval)
        elif qkey == "sslrootcert" and isinstance(qval, str):
            env["PGSSLROOTCERT"] = qval

    args = ["--host", host, "--port", port, "--dbname", database]
    if username:
        args.extend(["--username", username])

    tmp_dir: Path | None = None
    try:
        if password:
            tmp_dir = Path(tempfile.mkdtemp(prefix="sentinel-pgpass-"))
            restrict_permissions(tmp_dir, is_dir=True)
            pgpass = tmp_dir / "pgpass"
            line = f"{_esc(host)}:{_esc(port)}:{_esc(database)}:{_esc(username)}:{_esc(password)}\n"
            pgpass.write_text(line, encoding="utf-8")
            restrict_permissions(pgpass, is_dir=False)
            env["PGPASSFILE"] = str(pgpass)
        yield env, args
    finally:
        if tmp_dir is not None:
            pgpass = tmp_dir / "pgpass"
            try:
                if pgpass.exists():
                    # Overwrite briefly before unlinking
                    pgpass.write_bytes(b"\x00" * max(1, pgpass.stat().st_size))
                    pgpass.unlink(missing_ok=True)
            except OSError:
                pass
            shutil.rmtree(tmp_dir, ignore_errors=True)
