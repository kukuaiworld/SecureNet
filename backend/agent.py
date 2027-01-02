"""Local-only Windows collector and loopback bridge. No packet payloads, command lines or credentials."""
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse
import ctypes
import hashlib
import hmac
import ipaddress
import json
import os
import random
import re
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import uuid

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import httpx
import psutil

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LOCAL_PORTS = ("8000", "8080")
_ORIGIN_RE = re.compile(r"^https?://[A-Za-z0-9.\-\[\]:]+$")
_DEVICE_ID_RE = re.compile(r"^[a-f0-9]{12,64}$")
_HEX64_RE = re.compile(r"^[a-f0-9]{64}$")
_HEX128_RE = re.compile(r"^[a-f0-9]{128}$")
_PERMANENT_STATUSES = frozenset({409, 413, 422})
_RETRY_STATUSES = frozenset({429, 503})
_ALLOWED_PATHS = {
    "/status": "GET",
    "/samples": "GET",
    "/pair": "POST",
    "/auto": "POST",
    "/pair/complete": "POST",
    "/ack": "POST",
    "/disconnect": "POST",
    "/unpair": "POST",
}


def _env_int(name, default, minimum, maximum):
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"Invalid integer for {name}") from exc
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return value


def _env_float(name, default, minimum, maximum):
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw.strip())
    except ValueError as exc:
        raise ValueError(f"Invalid number for {name}") from exc
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return value


def validate_loopback_host(host):
    raw = (host or "").strip()
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError as exc:
        raise ValueError("BRIDGE_HOST must be a loopback IP address (127.0.0.1 or ::1)") from exc
    if not addr.is_loopback:
        raise ValueError("BRIDGE_HOST must bind exclusively to a loopback address")
    return str(addr)


def validate_receipt_public_key(raw):
    value = (raw or "").strip().lower()
    if not value:
        return None
    if not _HEX64_RE.fullmatch(value):
        raise ValueError("BRIDGE_RECEIPT_PUBLIC_KEY must be a 64-character lowercase hex Ed25519 public key")
    # Ensure bytes represent a valid Ed25519 public key.
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(value))
    return value


def _default_trusted_origins():
    ports = set(DEFAULT_LOCAL_PORTS)
    api_port = os.getenv("API_PORT", "").strip()
    if api_port.isdigit() and 1 <= int(api_port) <= 65535:
        ports.add(api_port)
    frontend_port = os.getenv("FRONTEND_PORT", "").strip()
    if frontend_port.isdigit() and 1 <= int(frontend_port) <= 65535:
        ports.add(frontend_port)
    origins = []
    for port in sorted(ports):
        origins.append(f"http://127.0.0.1:{port}")
        origins.append(f"http://localhost:{port}")
    sentinel_url = os.getenv("SENTINEL_URL", "").strip()
    if sentinel_url:
        parsed = urlparse(sentinel_url)
        if parsed.scheme in ("http", "https") and parsed.netloc and not parsed.username and not parsed.password:
            candidate = f"{parsed.scheme}://{parsed.netloc}"
            if _ORIGIN_RE.fullmatch(candidate) and candidate not in origins:
                origins.append(candidate)
    return frozenset(origins)


def parse_trusted_origins(raw=None):
    source = os.getenv("BRIDGE_TRUSTED_ORIGINS", "") if raw is None else raw
    if not source.strip():
        return _default_trusted_origins()
    origins = []
    for entry in source.split(","):
        origin = entry.strip()
        if not origin:
            continue
        if "*" in origin or not _ORIGIN_RE.fullmatch(origin):
            raise ValueError(f"Invalid BRIDGE_TRUSTED_ORIGINS entry: {origin}")
        origins.append(origin)
    if not origins:
        raise ValueError("BRIDGE_TRUSTED_ORIGINS must contain at least one valid origin")
    return frozenset(origins)


def load_bridge_config():
    return {
        "host": validate_loopback_host(os.getenv("BRIDGE_HOST", "127.0.0.1")),
        "port": _env_int("BRIDGE_PORT", 18761, 1024, 65535),
        "trusted_origins": parse_trusted_origins(),
        "receipt_public_key": validate_receipt_public_key(os.getenv("BRIDGE_RECEIPT_PUBLIC_KEY", "")),
        "approval_ttl": _env_int("BRIDGE_APPROVAL_TTL_SECONDS", 300, 30, 1800),
        "timeout_seconds": _env_float("BRIDGE_TIMEOUT_SECONDS", 5.0, 0.5, 30.0),
        "max_body_bytes": _env_int("BRIDGE_MAX_BODY_BYTES", 65536, 1024, 1048576),
        "rate_limit": _env_int("BRIDGE_RATE_LIMIT", 60, 1, 1000),
        "rate_window": _env_int("BRIDGE_RATE_WINDOW_SECONDS", 60, 1, 3600),
        "pairing_rate_limit": _env_int("BRIDGE_PAIRING_RATE_LIMIT", 5, 1, 100),
        "pairing_rate_window": _env_int("BRIDGE_PAIRING_RATE_WINDOW_SECONDS", 300, 10, 3600),
        "session_ttl": _env_int("BRIDGE_SESSION_TTL_SECONDS", 3600, 60, 86400),
        "max_batch": _env_int("BRIDGE_MAX_BATCH", 20, 1, 50),
        "max_upload_bytes": _env_int("BRIDGE_MAX_UPLOAD_BYTES", 245760, 4096, 4194304),
        "direct_max_bytes": _env_int("AGENT_DIRECT_MAX_BODY_BYTES", 32768, 1024, 1048576),
        "receipt_max_age": _env_int("BRIDGE_RECEIPT_MAX_AGE_SECONDS", 300, 30, 900),
        "queue_max": _env_int("AGENT_QUEUE_MAX", 5000, 10, 100000),
        "db_path": Path(os.getenv("AGENT_DB_PATH") or (ROOT / "agent.db")),
        "cred_path": Path(os.getenv("AGENT_CRED_PATH") or (ROOT / "agent-creds.dpapi")),
    }


def _digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def public_key_fingerprint(hex_pubkey: str) -> str:
    return hashlib.sha256(bytes.fromhex(hex_pubkey)).hexdigest()[:16]


def _device_id():
    name = os.environ.get("COMPUTERNAME") or (os.uname().nodename if hasattr(os, "uname") else "local")
    return hashlib.sha256(name.encode("utf-8")).hexdigest()[:12]


def _dpapi_protect(raw: bytes) -> bytes:
    if os.name != "nt":
        return raw
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_buf = ctypes.create_string_buffer(raw, len(raw))
    in_blob = DATA_BLOB(len(raw), ctypes.cast(in_buf, ctypes.POINTER(ctypes.c_byte)))
    out_blob = DATA_BLOB()
    # CRYPTPROTECT_UI_FORBIDDEN = 0x1
    if not crypt32.CryptProtectData(ctypes.byref(in_blob), "SentinelAgent", None, None, None, 0x1, ctypes.byref(out_blob)):
        raise OSError("DPAPI CryptProtectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect(blob: bytes) -> bytes:
    if os.name != "nt":
        return blob
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_buf = ctypes.create_string_buffer(blob, len(blob))
    in_blob = DATA_BLOB(len(blob), ctypes.cast(in_buf, ctypes.POINTER(ctypes.c_byte)))
    out_blob = DATA_BLOB()
    if not crypt32.CryptUnprotectData(ctypes.byref(in_blob), None, None, None, None, 0x1, ctypes.byref(out_blob)):
        raise OSError("DPAPI CryptUnprotectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _restrict_file_mode(path: Path):
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


class CredentialStore:
    """Stores device pairing metadata and backend Ed25519 public key via Windows DPAPI (0600 on POSIX)."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self._lock = threading.RLock()

    def exists(self) -> bool:
        with self._lock:
            return self.path.is_file()

    def save(self, data: dict):
        required = {"device_id", "key_version", "receipt_public_key", "paired_origin", "paired_ts"}
        if not required.issubset(data):
            raise ValueError("Missing credential fields")
        if not _DEVICE_ID_RE.fullmatch(str(data["device_id"])):
            raise ValueError("Invalid device_id")
        pubkey = validate_receipt_public_key(str(data["receipt_public_key"]))
        if not pubkey:
            raise ValueError("Invalid receipt_public_key")
        # Never persist short-lived browser bridge tokens or any private signing secret.
        clean = {
            "device_id": str(data["device_id"]),
            "key_version": int(data["key_version"]),
            "receipt_public_key": pubkey,
            "paired_origin": str(data["paired_origin"]),
            "paired_ts": float(data["paired_ts"]),
            "label": str(data.get("label", "Windows PC"))[:64],
        }
        protected = _dpapi_protect(json.dumps(clean, separators=(",", ":")).encode("utf-8"))
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(dir=str(self.path.parent), prefix=".cred-", suffix=".tmp")
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(protected)
                _restrict_file_mode(Path(tmp_name))
                os.replace(tmp_name, self.path)
                _restrict_file_mode(self.path)
            except BaseException:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise

    def load(self):
        with self._lock:
            if not self.path.is_file():
                return None
            raw = self.path.read_bytes()
        data = json.loads(_dpapi_unprotect(raw).decode("utf-8"))
        if (not isinstance(data, dict)
                or not _DEVICE_ID_RE.fullmatch(str(data.get("device_id", "")))
                or not validate_receipt_public_key(str(data.get("receipt_public_key", "")))):
            raise ValueError("Corrupted credential store")
        return data

    def delete(self):
        with self._lock:
            if self.path.exists():
                self.path.unlink()


class EventQueue:
    """Durable SQLite event queue shared by direct collector and local bridge modes."""

    def __init__(self, db_path: Path, max_size: int = 5000):
        self.db_path = Path(db_path)
        self.max_size = max(10, int(max_size))
        self._lock = threading.RLock()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False, timeout=15.0)
        _restrict_file_mode(self.db_path)
        with self._lock:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA busy_timeout=15000")
            self.conn.execute("CREATE TABLE IF NOT EXISTS queue(id TEXT PRIMARY KEY, payload TEXT NOT NULL)")
            self.conn.execute("CREATE TABLE IF NOT EXISTS checkpoints(channel TEXT PRIMARY KEY, record INTEGER)")
            self.conn.execute("CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            cols = {row[1] for row in self.conn.execute("PRAGMA table_info(queue)").fetchall()}
            migrations = [
                ("status", "TEXT NOT NULL DEFAULT 'pending'"),
                ("retry_count", "INTEGER NOT NULL DEFAULT 0"),
                ("created_ts", "REAL NOT NULL DEFAULT 0"),
                ("last_attempt_ts", "REAL"),
                ("next_retry_ts", "REAL NOT NULL DEFAULT 0"),
                ("acked_ts", "REAL"),
                ("last_error", "TEXT"),
            ]
            for name, ddl in migrations:
                if name not in cols:
                    self.conn.execute(f"ALTER TABLE queue ADD COLUMN {name} {ddl}")
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_queue_status_retry ON queue(status, next_retry_ts)")
            self.conn.commit()

    def close(self):
        with self._lock:
            self.conn.close()

    def _get_meta_int(self, key: str, default: int = 0) -> int:
        row = self.conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        try:
            return int(row[0]) if row else default
        except (TypeError, ValueError):
            return default

    def _get_meta_float(self, key: str):
        row = self.conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        try:
            return float(row[0]) if row else None
        except (TypeError, ValueError):
            return None

    def _set_meta(self, key: str, value):
        self.conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", (key, str(value)))

    def get_checkpoint(self, channel: str):
        with self._lock:
            row = self.conn.execute("SELECT record FROM checkpoints WHERE channel=?", (channel,)).fetchone()
            return row[0] if row else None

    def set_checkpoint(self, channel: str, record: int):
        with self._lock:
            self.conn.execute("INSERT OR REPLACE INTO checkpoints(channel, record) VALUES (?, ?)", (channel, int(record)))
            self.conn.commit()

    @staticmethod
    def _is_routine_event(body: dict) -> bool:
        """Return True for periodic host/network telemetry; never for security evidence."""
        if not isinstance(body, dict):
            return False
        kind = body.get("kind")
        ctx = body.get("context")
        layer = ctx.get("layer") if isinstance(ctx, dict) else None
        return (kind == "snapshot" and layer == "host") or (kind == "flow" and layer == "network")

    def enqueue(self, body: dict, created_ts=None) -> bool:
        ext_id = str(body["external"])
        stamp = float(time.time() if created_ts is None else created_ts)
        is_routine = self._is_routine_event(body)
        reserve = max(1, min(100, self.max_size // 10)) if self.max_size >= 20 else 0
        routine_cap = max(1, self.max_size - reserve)
        with self._lock:
            if self.conn.execute("SELECT 1 FROM queue WHERE id=?", (ext_id,)).fetchone():
                return True
            total = self.conn.execute("SELECT COUNT(*) FROM queue").fetchone()[0]
            # Reclaim eligible acknowledged rows before enforcing either routine threshold or max_size.
            target_cap = routine_cap if is_routine else self.max_size
            if total >= target_cap:
                need = total - target_cap + 1
                self.conn.execute(
                    "DELETE FROM queue WHERE id IN ("
                    "SELECT id FROM queue WHERE status='acked' ORDER BY acked_ts, rowid LIMIT ?)",
                    (need,),
                )
                total = self.conn.execute("SELECT COUNT(*) FROM queue").fetchone()[0]
            if reserve > 0 and is_routine and total >= routine_cap:
                skipped = self._get_meta_int("skipped_routine_count") + 1
                self._set_meta("skipped_routine_count", skipped)
                self.conn.commit()
                return False
            if total >= self.max_size:
                overflow = self._get_meta_int("overflow_count") + 1
                self._set_meta("overflow_count", overflow)
                self.conn.commit()
                return False
            self.conn.execute(
                "INSERT OR IGNORE INTO queue(id, payload, status, retry_count, created_ts, next_retry_ts) "
                "VALUES (?, ?, 'pending', 0, ?, 0)",
                (ext_id, json.dumps(body, separators=(",", ":")), stamp),
            )
            self.conn.commit()
            return True

    def due_batch(self, limit: int = 20, now_ts=None) -> list:
        stamp = float(time.time() if now_ts is None else now_ts)
        with self._lock:
            rows = self.conn.execute(
                "SELECT payload FROM queue WHERE status='pending' AND next_retry_ts <= ? "
                "ORDER BY created_ts, rowid LIMIT ?",
                (stamp, int(limit)),
            ).fetchall()
        return [json.loads(r[0]) for r in rows]

    def due_batch_bytes(self, limit: int = 20, max_bytes: int = 245760,
                        envelope_overhead: int = 2048, now_ts=None) -> tuple[list, list]:
        """Return (events, oversized_ids) bounded by both count and UTF-8 serialized JSON bytes."""
        stamp = float(time.time() if now_ts is None else now_ts)
        budget = max(0, int(max_bytes) - max(0, int(envelope_overhead)))
        with self._lock:
            rows = self.conn.execute(
                "SELECT id, payload FROM queue WHERE status='pending' AND next_retry_ts <= ? "
                "ORDER BY created_ts, rowid LIMIT ?",
                (stamp, int(limit)),
            ).fetchall()
        selected = []
        oversized = []
        used = 2  # JSON array brackets "[]"
        for ext_id, raw_payload in rows:
            item_bytes = len(raw_payload.encode("utf-8"))
            sep = 1 if selected else 0
            if item_bytes + 2 > budget:
                oversized.append(ext_id)
                continue
            if selected and (used + sep + item_bytes > budget):
                break
            selected.append(json.loads(raw_payload))
            used += sep + item_bytes
        return selected, oversized

    def mark_acked(self, external_ids, now_ts=None) -> int:
        stamp = float(time.time() if now_ts is None else now_ts)
        ids = [str(x) for x in set(external_ids) if isinstance(x, str) and x]
        if not ids:
            return 0
        with self._lock:
            changed = 0
            for i in range(0, len(ids), 200):
                chunk = ids[i:i + 200]
                placeholders = ",".join("?" for _ in chunk)
                cur = self.conn.execute(
                    f"UPDATE queue SET status='acked', acked_ts=?, last_error=NULL "
                    f"WHERE id IN ({placeholders}) AND status != 'acked'",
                    [stamp, *chunk],
                )
                changed += cur.rowcount
            self._set_meta("last_sync_ts", stamp)
            self.conn.commit()
        return changed

    def mark_failed(self, items, now_ts=None) -> int:
        stamp = float(time.time() if now_ts is None else now_ts)
        changed = 0
        with self._lock:
            for item in items:
                ext_id, code, detail = item
                cur = self.conn.execute(
                    "UPDATE queue SET status='failed', last_attempt_ts=?, retry_count=retry_count+1, last_error=? "
                    "WHERE id=? AND status='pending'",
                    (stamp, f"HTTP {int(code)}: {str(detail)[:120]}", str(ext_id)),
                )
                changed += cur.rowcount
            self.conn.commit()
        return changed

    def schedule_retry(self, external_ids, wait_seconds: float, now_ts=None, error: str = "retry") -> int:
        stamp = float(time.time() if now_ts is None else now_ts)
        # Bound delay so retry scheduling cannot indefinitely suppress pending events.
        nxt = stamp + max(0.0, min(60.0, float(wait_seconds)))
        ids = [str(x) for x in set(external_ids) if isinstance(x, str) and x]
        if not ids:
            return 0
        changed = 0
        with self._lock:
            for i in range(0, len(ids), 200):
                chunk = ids[i:i + 200]
                placeholders = ",".join("?" for _ in chunk)
                cur = self.conn.execute(
                    f"UPDATE queue SET retry_count=retry_count+1, last_attempt_ts=?, next_retry_ts=?, last_error=? "
                    f"WHERE id IN ({placeholders}) AND status='pending'",
                    [stamp, nxt, str(error)[:120], *chunk],
                )
                changed += cur.rowcount
            self.conn.commit()
        return changed

    def purge_acked(self, keep: int = 200):
        with self._lock:
            self.conn.execute(
                "DELETE FROM queue WHERE status='acked' AND id NOT IN ("
                "SELECT id FROM queue WHERE status='acked' ORDER BY acked_ts DESC, rowid DESC LIMIT ?)",
                (int(keep),),
            )
            self.conn.commit()

    def stats(self) -> dict:
        with self._lock:
            rows = self.conn.execute(
                "SELECT status, COUNT(*), COALESCE(SUM(retry_count), 0) FROM queue GROUP BY status"
            ).fetchall()
            counts = {"pending": 0, "failed": 0, "acked": 0}
            retries = 0
            for st, cnt, ret in rows:
                counts[st] = int(cnt)
                retries += int(ret or 0)
            overflow = self._get_meta_int("overflow_count")
            skipped_routine = self._get_meta_int("skipped_routine_count")
            last_sync = self._get_meta_float("last_sync_ts")
        return {
            "pending_count": counts.get("pending", 0),
            "failed_count": counts.get("failed", 0),
            "acked_count": counts.get("acked", 0),
            "retry_count": retries,
            "overflow_count": overflow,
            "skipped_routine_count": skipped_routine,
            "queue_capacity": self.max_size,
            "last_sync_ts": last_sync,
        }


def verify_receipt(receipt, creds, pinned_pubkey=None, now_ts=None, max_age: int = 300):
    """Verify an Ed25519 backend-signed delivery receipt covering both accepted and rejected events."""
    if not isinstance(receipt, dict):
        return False, "Missing receipt", [], []
    if not isinstance(creds, dict):
        return False, "Device not paired", [], []
    payload = receipt.get("payload")
    sig = receipt.get("sig")
    if not isinstance(payload, dict) or not isinstance(sig, str) or not _HEX128_RE.fullmatch(sig):
        return False, "Malformed receipt", [], []
    if payload.get("v") != 2 or set(payload.keys()) != {
        "v", "device_id", "origin", "key_version", "ts", "accepted_ids", "rejected"
    }:
        return False, "Unsupported receipt format", [], []
    dev_id = payload.get("device_id")
    origin = payload.get("origin")
    accepted_ids = payload.get("accepted_ids")
    rejected_items = payload.get("rejected")
    ts = payload.get("ts")
    kv = payload.get("key_version")
    if (not isinstance(dev_id, str) or not isinstance(origin, str)
            or not isinstance(accepted_ids, list) or len(accepted_ids) > 50
            or not all(isinstance(x, str) and 1 <= len(x) <= 100 for x in accepted_ids)
            or not isinstance(rejected_items, list) or len(rejected_items) > 50):
        return False, "Malformed receipt payload", [], []
    clean_rejected = []
    for entry in rejected_items:
        if (not isinstance(entry, dict) or set(entry.keys()) != {"external", "status"}
                or not isinstance(entry.get("external"), str)
                or not (1 <= len(entry["external"]) <= 100)
                or isinstance(entry.get("status"), bool)
                or entry.get("status") not in _PERMANENT_STATUSES):
            return False, "Malformed rejected entry", [], []
        clean_rejected.append((entry["external"], int(entry["status"]), "Rejected by backend"))
    if not accepted_ids and not clean_rejected:
        return False, "Empty receipt", [], []
    if isinstance(ts, bool) or isinstance(kv, bool):
        return False, "Malformed receipt timestamp", [], []
    try:
        ts_int = int(ts)
        kv_int = int(kv)
    except (TypeError, ValueError):
        return False, "Malformed receipt timestamp", [], []
    stamp = float(time.time() if now_ts is None else now_ts)
    if abs(stamp - ts_int) > max_age:
        return False, "Receipt expired", [], []
    if not hmac.compare_digest(dev_id.encode(), str(creds["device_id"]).encode()):
        return False, "Receipt device mismatch", [], []
    if not hmac.compare_digest(origin.encode(), str(creds["paired_origin"]).encode()):
        return False, "Receipt origin mismatch", [], []
    if kv_int != int(creds["key_version"]):
        return False, "Receipt key version mismatch", [], []
    cred_pubkey = str(creds.get("receipt_public_key", ""))
    if pinned_pubkey and not hmac.compare_digest(cred_pubkey.encode(), str(pinned_pubkey).encode()):
        return False, "Pinned receipt key mismatch", [], []
    active_pubkey = pinned_pubkey or cred_pubkey
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(active_pubkey))
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        pub.verify(bytes.fromhex(sig), canonical)
    except (ValueError, InvalidSignature):
        return False, "Receipt signature invalid", [], []
    return True, "ok", sorted(set(accepted_ids)), clean_rejected


def emit(queue: EventQueue, device_id: str, kind, layer, title, external=None, stamp=None, **fields):
    body = dict(
        kind=kind,
        actor="host." + device_id,
        ip="127.0.0.1",
        target=title,
        ts=stamp or time.time(),
        external=external or uuid.uuid4().hex,
        context=dict(device=device_id, client="sentinel-windows", layer=layer, **fields),
    )
    return queue.enqueue(body, created_ts=body["ts"])


def logs(queue: EventQueue, device_id: str, channel, codes):
    """Compatibility wrapper forwarding to windows_events.collect_channel when supported."""
    import windows_events
    ck = windows_events.SHORT_CHANNELS.get(str(channel).lower())
    if ck:
        res = windows_events.collect_channel(queue, device_id, ck)
        return res["status"] in ("AVAILABLE", "NO_MATCHING_EVENTS")
    return False


def _retry_delay(retry_after_header, step: int, rng=None) -> float:
    try:
        header_wait = float(retry_after_header) if retry_after_header not in (None, "") else 0.0
    except (TypeError, ValueError):
        header_wait = 0.0
    if header_wait < 0:
        header_wait = 0.0
    jitter = (rng or random).uniform(0.0, 1.0)
    return min(60.0, max(header_wait, float(2 ** min(max(0, step), 5)))) + jitter


_backoff_step = 0


def flush_direct(client, queue: EventQueue, now_ts=None, max_body_bytes: int = 32768) -> float:
    global _backoff_step
    stamp = float(time.time() if now_ts is None else now_ts)
    batch = queue.due_batch(limit=200, now_ts=stamp)
    for item in batch:
        key = item["external"]
        encoded_size = len(json.dumps(item, separators=(",", ":")).encode("utf-8"))
        if encoded_size > max_body_bytes:
            queue.mark_failed([(key, 413, "Event exceeds max body bytes")], now_ts=stamp)
            print("Event exceeded direct byte limit; marked failed", encoded_size, flush=True)
            continue
        response = client.post("/api/events", json=item)
        if response.status_code in _RETRY_STATUSES:
            delay = _retry_delay(response.headers.get("Retry-After", ""), _backoff_step)
            _backoff_step = min(_backoff_step + 1, 6)
            queue.schedule_retry([key], delay, now_ts=stamp, error=f"HTTP {response.status_code}")
            print("Rate limited or busy; retrying in", round(delay, 1), "s", flush=True)
            return delay
        if response.status_code in (401, 403):
            delay = _retry_delay(response.headers.get("Retry-After", "30"), _backoff_step)
            _backoff_step = min(_backoff_step + 1, 6)
            queue.schedule_retry([key], delay, now_ts=stamp, error=f"HTTP {response.status_code} auth")
            print("Authentication rejected by backend; HTTP", response.status_code, flush=True)
            return delay
        if response.status_code in _PERMANENT_STATUSES:
            queue.mark_failed([(key, response.status_code, "Rejected by backend")], now_ts=stamp)
            print("Event rejected permanently; HTTP", response.status_code, flush=True)
            continue
        response.raise_for_status()
        _backoff_step = 0
        queue.mark_acked([key], now_ts=stamp)
    queue.purge_acked(keep=200)
    return 0.0


class BridgeState:
    def __init__(self, queue: EventQueue, creds: CredentialStore, device_id: str,
                 config: dict, local_approval: str = None, clock=None, label: str = "Windows PC",
                 on_approval_code=None, on_paired=None):
        self.queue = queue
        self.creds = creds
        self.device_id = device_id
        self.label = str(label)[:64]
        self.config = config
        self.clock = clock or time.time
        self._lock = threading.RLock()
        self._on_approval_code = on_approval_code
        self._on_paired = on_paired
        self._token_hash = None
        self._session_expires_ts = 0.0
        self._session_origin = None
        self._pairing_pending = False
        self._rate_buckets = {}
        self.backoff_step = 0
        self.security_log = False
        self.defender_log = False
        self.channel_status = {k: "UNKNOWN_ERROR" for k in ("security", "defender", "system", "application")}
        self.in_event_log_readers = None
        self.last_collection_ts = None
        self.collected_events = 0
        self.last_heartbeat_ts = None
        self.host_telemetry = None
        self._approval_hash = ""
        self._approval_expires_ts = 0.0
        self._approval_used = False
        self.initial_approval_code = self.rotate_approval_code(local_approval, emit_callback=False)

    def rotate_approval_code(self, explicit_code: str = None, emit_callback: bool = True) -> str:
        code = explicit_code if explicit_code is not None else secrets.token_urlsafe(9)
        ttl = int(self.config.get("approval_ttl", 300))
        stamp = float(self.clock())
        with self._lock:
            self._approval_hash = _digest(code)
            self._approval_expires_ts = stamp + ttl
            self._approval_used = False
        if emit_callback and self._on_approval_code:
            self._on_approval_code(code, self._approval_expires_ts)
        return code

    def clear_console_approval_ref(self):
        # Drop plaintext once printed on local startup so it does not linger in state.
        self.initial_approval_code = None

    def ensure_fresh_approval_if_needed(self):
        stamp = float(self.clock())
        with self._lock:
            session_active = bool(self._token_hash and self._session_expires_ts > stamp)
            needs = self._approval_used or stamp >= self._approval_expires_ts
        if not session_active and needs:
            self.rotate_approval_code(emit_callback=True)

    def _consume_rate(self, bucket_key: str, limit: int, window: int):
        stamp = float(self.clock())
        with self._lock:
            if len(self._rate_buckets) > 256:
                expired = [k for k, v in self._rate_buckets.items() if v["expires"] <= stamp]
                for k in expired:
                    del self._rate_buckets[k]
                while len(self._rate_buckets) > 256:
                    oldest = min(self._rate_buckets.items(), key=lambda kv: kv[1]["expires"])[0]
                    del self._rate_buckets[oldest]
            entry = self._rate_buckets.get(bucket_key)
            if not entry or entry["expires"] <= stamp:
                self._rate_buckets[bucket_key] = {"hits": 1, "expires": stamp + window}
                return True, 0
            entry["hits"] += 1
            if entry["hits"] > limit:
                return False, max(1, int(entry["expires"] - stamp + 0.999))
            return True, 0

    def _load_creds_safe(self):
        try:
            return self.creds.load()
        except (OSError, ValueError):
            return None

    def snapshot(self) -> dict:
        stamp = float(self.clock())
        creds = self._load_creds_safe()
        with self._lock:
            session_active = bool(self._token_hash and self._session_expires_ts > stamp)
            sess_exp = self._session_expires_ts if session_active else None
            sec = self.security_log
            dfd = self.defender_log
            ch_st = dict(self.channel_status)
            in_elr = self.in_event_log_readers
            coll_ts = self.last_collection_ts
            coll_cnt = self.collected_events
            hb = self.last_heartbeat_ts
            host_tel = dict(self.host_telemetry) if isinstance(self.host_telemetry, dict) else None
        stats = self.queue.stats()
        fp = public_key_fingerprint(creds["receipt_public_key"]) if creds else None
        snap = {
            "device_id": self.device_id,
            "label": self.label,
            "paired": bool(creds),
            "key_version": int(creds["key_version"]) if creds else None,
            "receipt_key_fingerprint": fp,
            "receipt_key_pinned": bool(self.config.get("receipt_public_key")),
            "session_active": session_active,
            "session_expires_at": sess_exp,
            "security_log": sec,
            "defender_log": dfd,
            "channel_status": ch_st,
            "in_event_log_readers": in_elr,
            "last_collection_ts": coll_ts,
            "collected_events": coll_cnt,
            "last_heartbeat_ts": hb,
            **stats,
        }
        if host_tel is not None:
            snap["host_telemetry"] = host_tel
        return snap

    def verify_token(self, token: str, origin: str):
        stamp = float(self.clock())
        if not token:
            return 401, "Bridge authorization required"
        with self._lock:
            if not self._token_hash or self._session_expires_ts <= stamp:
                self._token_hash = None
                self._session_expires_ts = 0.0
                self._session_origin = None
                self._pairing_pending = False
                return 401, "Bridge session expired"
            if not hmac.compare_digest(_digest(token).encode(), self._token_hash.encode()):
                return 403, "Invalid bridge token"
            if self._session_origin and origin != self._session_origin:
                return 403, "Origin mismatch for active bridge session"
        return 200, "ok"

    def automatic_session(self, body, origin):
        """Only available for a locally enabled collector and its selected site."""
        if not origin or origin != self.config.get("auto_origin"):
            return 403, {"detail": "Automatic monitoring is off on this PC"}
        with self._lock:
            if body.get("auto") == "challenge":
                self._challenge = secrets.token_hex(32)
                self._challenge_until = self.clock() + 45
                return 200, {"challenge": self._challenge}
            nonce = getattr(self, "_challenge", None)
            proof = body.get("proof")
            if (not nonce or self.clock() >= self._challenge_until or
                    not isinstance(proof, str) or not _HEX128_RE.fullmatch(proof)):
                return 403, {"detail": "Fresh administrator login required"}
            verifier = Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.config["receipt_public_key"]))
            try:
                verifier.verify(bytes.fromhex(proof), f"sentinel-monitor-v1|{origin}|{nonce}".encode())
            except InvalidSignature:
                return 403, {"detail": "Invalid administrator authorization"}
            self._challenge = None
            return self._issue_session(origin)

    def start_session(self, approval_code: str, origin: str):
        if not isinstance(approval_code, str) or not approval_code:
            return 403, {"detail": "Invalid or expired approval code"}
        stamp = float(self.clock())
        with self._lock:
            if self._approval_used or stamp >= self._approval_expires_ts:
                return 403, {"detail": "Invalid or expired approval code"}
            if not hmac.compare_digest(_digest(approval_code).encode(), self._approval_hash.encode()):
                return 403, {"detail": "Invalid or expired approval code"}
            return self._issue_session(origin)

    def _issue_session(self, origin):
        with self._lock:
            stamp = float(self.clock())
            self._challenge = None
            self._last_poll = 0
            self._approval_used = True
            token = secrets.token_urlsafe(32)
            sess_exp = stamp + self.config["session_ttl"]
            self._token_hash = _digest(token)
            self._session_expires_ts = sess_exp
            self._session_origin = origin
            self._pairing_pending = True
        creds = self._load_creds_safe()
        return 200, {
            "device_id": self.device_id,
            "device_label": self.label,
            "bridge_token": token,
            "session_expires_at": sess_exp,
            "paired": bool(creds),
            "key_version": int(creds["key_version"]) if creds else None,
        }

    def complete_pairing(self, payload: dict, origin: str):
        if not isinstance(payload, dict):
            return 422, {"detail": "Invalid payload"}
        with self._lock:
            if not self._pairing_pending:
                return 403, {"detail": "Fresh local approval required to update pairing"}
        dev_id = payload.get("device_id")
        kv = payload.get("key_version")
        raw_pubkey = payload.get("receipt_public_key")
        paired_origin = payload.get("paired_origin")
        sess_exp = payload.get("session_expires_at")
        if dev_id != self.device_id:
            return 403, {"detail": "Device mismatch"}
        if paired_origin != origin:
            return 403, {"detail": "Origin mismatch"}
        if isinstance(kv, bool) or not isinstance(kv, int) or kv < 1:
            return 422, {"detail": "Invalid key version"}
        try:
            pubkey = validate_receipt_public_key(str(raw_pubkey or ""))
        except ValueError:
            return 422, {"detail": "Invalid receipt public key"}
        if not pubkey:
            return 422, {"detail": "Invalid receipt public key"}
        pinned = self.config.get("receipt_public_key")
        if pinned and not hmac.compare_digest(pubkey.encode(), pinned.encode()):
            return 403, {"detail": "Receipt public key does not match pinned configuration"}
        existing = self._load_creds_safe()
        if existing and kv < int(existing["key_version"]):
            return 409, {"detail": "Key version downgrade rejected"}
        stamp = float(self.clock())
        self.creds.save({
            "device_id": dev_id,
            "key_version": kv,
            "receipt_public_key": pubkey,
            "paired_origin": paired_origin,
            "paired_ts": stamp,
            "label": self.label,
        })
        with self._lock:
            self._pairing_pending = False
            if isinstance(sess_exp, (int, float)) and not isinstance(sess_exp, bool) and sess_exp > stamp:
                self._session_expires_ts = min(float(sess_exp), stamp + self.config["session_ttl"])
        fp = public_key_fingerprint(pubkey)
        if self._on_paired:
            self._on_paired(dev_id, kv, fp)
        return 200, {
            "ok": True,
            "device_id": self.device_id,
            "key_version": kv,
            "receipt_key_fingerprint": fp,
            "status": "paired",
        }

    def acknowledge(self, payload: dict):
        if not isinstance(payload, dict):
            return 422, {"detail": "Invalid payload"}
        creds = self._load_creds_safe()
        if not creds:
            return 403, {"detail": "Device not paired"}
        stamp = float(self.clock())
        acked = 0
        failed = 0
        receipt = payload.get("receipt")
        if receipt is not None:
            ok, reason, accepted_ids, rejected_items = verify_receipt(
                receipt,
                creds,
                pinned_pubkey=self.config.get("receipt_public_key"),
                now_ts=stamp,
                max_age=self.config["receipt_max_age"],
            )
            if not ok:
                return 403, {"detail": reason}
            if accepted_ids:
                acked = self.queue.mark_acked(accepted_ids, now_ts=stamp)
                self.queue.purge_acked(keep=200)
            if rejected_items:
                failed = self.queue.mark_failed(rejected_items, now_ts=stamp)
            with self._lock:
                self.backoff_step = 0
        # Unsigned browser-supplied rejected lists are ignored; only signed receipts mutate event status.
        retry_status = payload.get("retry_status")
        pending_ids = payload.get("pending_ids")
        if retry_status in _RETRY_STATUSES and isinstance(pending_ids, list):
            clean_ids = [x for x in pending_ids[:50] if isinstance(x, str) and 1 <= len(x) <= 100]
            if clean_ids:
                with self._lock:
                    step = self.backoff_step
                    self.backoff_step = min(self.backoff_step + 1, 6)
                delay = _retry_delay(payload.get("retry_after"), step)
                self.queue.schedule_retry(clean_ids, delay, now_ts=stamp, error=f"HTTP {retry_status}")
        return 200, {"ok": True, "acked": acked, "failed": failed, **self.queue.stats()}

    def disconnect(self):
        with self._lock:
            self._challenge = None
            self._token_hash = None
            self._session_expires_ts = 0.0
            self._session_origin = None
            self._pairing_pending = False
        if self._on_approval_code:
            self.rotate_approval_code(emit_callback=True)
        return 200, {"ok": True}

    def unpair(self):
        with self._lock:
            self._challenge = None
            self.config.pop("auto_origin", None)
            self._token_hash = None
            self._session_expires_ts = 0.0
            self._session_origin = None
            self._pairing_pending = False
        self.creds.delete()
        if self._on_approval_code:
            self.rotate_approval_code(emit_callback=True)
        return 200, {"ok": True}


class _BridgeHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = os.name != "nt"
    daemon_threads = True


def create_bridge_server(state: BridgeState, host: str = None, port: int = None):
    bind_host = validate_loopback_host(state.config["host"] if host is None else host)
    bind_port = state.config["port"] if port is None else int(port)
    timeout_s = float(state.config["timeout_seconds"])
    max_body = int(state.config["max_body_bytes"])
    trusted = state.config["trusted_origins"]

    class Handler(BaseHTTPRequestHandler):
        timeout = timeout_s
        protocol_version = "HTTP/1.1"

        def version_string(self):
            return ""

        def log_message(self, format, *args):
            return

        def _expected_host(self):
            actual_port = self.server.server_address[1]
            host_part = f"[{bind_host}]" if ":" in bind_host else bind_host
            return f"{host_part}:{actual_port}"

        def _drain_unread_post(self):
            if self.command != "POST" or getattr(self, "_body_consumed", False):
                return
            self._body_consumed = True
            if (self.headers.get("Transfer-Encoding") or "").strip():
                return
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                return
            drain = min(max(0, length), 131072)
            while drain > 0:
                try:
                    chunk = self.rfile.read(min(8192, drain))
                except OSError:
                    break
                if not chunk:
                    break
                drain -= len(chunk)

        def _send_json(self, status_code: int, payload: dict, origin: str = None, extra_headers: dict = None):
            if status_code >= 400:
                self._drain_unread_post()
            self.close_connection = True
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8") if payload is not None else b""
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            if origin and origin in trusted:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Private-Network", "true")
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Bridge-Token")
                self.send_header("Vary", "Origin")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, str(v))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _gate(self, method: str):
            host_hdr = (self.headers.get("Host") or "").strip().lower()
            if host_hdr != self._expected_host().lower():
                self._send_json(403, {"detail": "Invalid Host header"})
                return None, None
            origin = (self.headers.get("Origin") or "").strip()
            if not origin or origin not in trusted:
                self._send_json(403, {"detail": "Untrusted origin"})
                return None, None
            path = urlparse(self.path).path
            if path not in _ALLOWED_PATHS:
                self._send_json(404, {"detail": "Not found"}, origin=origin)
                return None, None
            if method != "OPTIONS" and _ALLOWED_PATHS[path] != method:
                self._send_json(405, {"detail": "Method not allowed"}, origin=origin)
                return None, None
            if path in ("/pair", "/pair/complete") and method == "POST":
                ok, wait = state._consume_rate(
                    f"pair:{origin}", state.config["pairing_rate_limit"], state.config["pairing_rate_window"]
                )
            else:
                ok, wait = state._consume_rate(
                    f"api:{path}:{origin}", state.config["rate_limit"], state.config["rate_window"]
                )
            if not ok:
                self._send_json(429, {"detail": "Too many requests"}, origin=origin, extra_headers={"Retry-After": wait})
                return None, None
            return path, origin

        def _read_json_body(self, origin: str):
            te = (self.headers.get("Transfer-Encoding") or "").strip().lower()
            if te:
                self._send_json(400, {"detail": "Unsupported Transfer-Encoding"}, origin=origin)
                return None
            cl_raw = self.headers.get("Content-Length")
            if cl_raw is None:
                return {}
            try:
                length = int(cl_raw)
            except ValueError:
                self._send_json(400, {"detail": "Invalid Content-Length"}, origin=origin)
                return None
            if length < 0:
                self._send_json(400, {"detail": "Invalid Content-Length"}, origin=origin)
                return None
            if length > max_body:
                self._send_json(413, {"detail": "Payload too large"}, origin=origin)
                return None
            self._body_consumed = True
            remaining = length
            chunks = []
            while remaining > 0:
                chunk = self.rfile.read(min(8192, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b"".join(chunks)
            if len(raw) > max_body:
                self._send_json(413, {"detail": "Payload too large"}, origin=origin)
                return None
            if not raw:
                return {}
            try:
                return json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                self._send_json(422, {"detail": "Invalid JSON"}, origin=origin)
                return None

        def do_OPTIONS(self):
            path, origin = self._gate("OPTIONS")
            if not path:
                return
            self._send_json(204, None, origin=origin)

        def do_GET(self):
            path, origin = self._gate("GET")
            if not path:
                return
            code, msg = state.verify_token((self.headers.get("X-Bridge-Token") or "").strip(), origin)
            if code != 200:
                self._send_json(code, {"detail": msg}, origin=origin)
                return
            snap = state.snapshot()
            if path == "/status":
                self._send_json(200, snap, origin=origin)
                return
            with state._lock:
                state._last_poll = state.clock()
            # Strictly read-only: never deletes or mutates queue rows.
            status_bytes = len(json.dumps(snap, separators=(",", ":")).encode("utf-8"))
            envelope_overhead = status_bytes + 512
            events_out, _oversized = state.queue.due_batch_bytes(
                limit=state.config["max_batch"],
                max_bytes=state.config.get("max_upload_bytes", 245760),
                envelope_overhead=envelope_overhead,
                now_ts=state.clock(),
            )
            self._send_json(200, {"events": events_out, "status": snap}, origin=origin)

        def do_POST(self):
            path, origin = self._gate("POST")
            if not path:
                return
            try:
                if path in ("/pair", "/auto"):
                    body = self._read_json_body(origin)
                    if body is None:
                        return
                    if path == "/auto":
                        code, resp = state.automatic_session(body, origin)
                    else:
                        code, resp = state.start_session(body.get("approval_code", ""), origin)
                    self._send_json(code, resp, origin=origin)
                    return
                auth_code, auth_msg = state.verify_token((self.headers.get("X-Bridge-Token") or "").strip(), origin)
                if auth_code != 200:
                    self._send_json(auth_code, {"detail": auth_msg}, origin=origin)
                    return
                body = self._read_json_body(origin)
                if body is None:
                    return
                if path == "/pair/complete":
                    code, resp = state.complete_pairing(body, origin)
                elif path == "/ack":
                    code, resp = state.acknowledge(body)
                elif path == "/disconnect":
                    code, resp = state.disconnect()
                else:
                    code, resp = state.unpair()
                self._send_json(code, resp, origin=origin)
            except (OSError, ValueError, sqlite3.Error):
                self._send_json(500, {"detail": "Bridge error"}, origin=origin)

        def do_PUT(self):
            self._gate("PUT")

        def do_DELETE(self):
            self._gate("DELETE")

        def do_PATCH(self):
            self._gate("PATCH")

    server = _BridgeHTTPServer((bind_host, bind_port), Handler)
    server.timeout = timeout_s
    return server


class HostTelemetryRunner:
    """Coordinates HostMonitor, ProcessMonitor, and NetworkMonitor on independent intervals."""

    def __init__(self, device_id: str, host_cfg: dict, mono_clock=None, wall_clock=None):
        import host_monitor
        import network_monitor
        import process_monitor
        import host_telemetry

        self.device_id = device_id
        self.cfg = host_cfg
        self._ht = host_telemetry
        self.mono_clock = mono_clock or time.monotonic
        self.wall_clock = wall_clock or time.time
        self.host_mon = host_monitor.HostMonitor(
            history_max_samples=host_cfg["history_max_samples"],
            sample_interval=host_cfg["sample_interval"],
            mono_clock=self.mono_clock,
            wall_clock=self.wall_clock,
        )
        self.proc_mon = process_monitor.ProcessMonitor(wall_clock=self.wall_clock)
        self.net_mon = network_monitor.NetworkMonitor(mono_clock=self.mono_clock, salt=device_id)
        self._last_host_ts = -1e9
        self._last_proc_ts = -1e9
        self._last_net_ts = -1e9
        self._last_upload_ts = -1e9
        self._last_host_sample = None
        self._last_proc_sample = None
        self._last_net_sample = None
        self.latest_telemetry = None
        self.sample_ok = 0
        self.sample_err = 0

    def tick(self, ch_results: dict | None = None, force_upload: bool = False):
        """Run any due collectors independently; return (telemetry_or_None, should_emit)."""
        now_m = float(self.mono_clock())
        if self._last_host_sample is None or (now_m - self._last_host_ts) >= self.cfg["sample_interval"]:
            try:
                self._last_host_sample = self.host_mon.sample()
                self._last_host_ts = now_m
                self.sample_ok += 1
            except Exception:
                self.sample_err += 1
        if self._last_proc_sample is None or (now_m - self._last_proc_ts) >= self.cfg["process_interval"]:
            try:
                self._last_proc_sample = self.proc_mon.sample()
                self._last_proc_ts = now_m
            except Exception:
                self.sample_err += 1
        if self._last_net_sample is None or (now_m - self._last_net_ts) >= self.cfg["network_interval"]:
            try:
                self._last_net_sample = self.net_mon.sample()
                self._last_net_ts = now_m
            except Exception:
                self.sample_err += 1

        if self._last_host_sample is None:
            return None, False

        try:
            tel = self._ht.build_host_telemetry(
                self.device_id,
                self._last_host_sample,
                self._last_proc_sample,
                self._last_net_sample,
                windows_channel_health=ch_results,
                max_bytes=self.cfg["max_payload_bytes"],
            )
            self.latest_telemetry = tel
        except Exception:
            self.sample_err += 1
            return self.latest_telemetry, False

        should_emit = force_upload or (now_m - self._last_upload_ts) >= self.cfg["upload_interval"]
        if should_emit:
            self._last_upload_ts = now_m
        return tel, should_emit

    def build_flow_summary(self, duration_s: float) -> dict:
        """Build privacy-preserving aggregate flow summary from cached monitor samples."""
        ns = self._last_net_sample or {}
        hs = self._last_host_sample or {}
        nio = hs.get("network_io") or {}
        ps = self._last_proc_sample or {}
        dt = max(0.1, float(duration_s or self.cfg["sample_interval"]))
        sent_bps = nio.get("bytes_sent_per_sec")
        recv_bps = nio.get("bytes_recv_per_sec")
        top_cats = [
            {"process": f"cat:{cat}"[:64], "connections": int(cnt)}
            for cat, cnt in sorted((ps.get("categories") or {}).items(), key=lambda kv: (-kv[1], kv[0]))[:5]
        ]
        return {
            "protocol": "TCP",
            "duration": round(dt, 2),
            "new_connections": int(ns.get("observed_new_count") or 0),
            "short_lived": int(ns.get("observed_closed_count") or 0),
            "owners": len(ps.get("categories") or {}),
            "top_processes": top_cats,
            "connections": int(ns.get("established_count") or 0),
            "destinations": int(ns.get("unique_destinations") or 0),
            "ports": int(ns.get("unique_remote_ports") or 0),
            "sent": int(round(sent_bps * dt)) if isinstance(sent_bps, (int, float)) else 0,
            "received": int(round(recv_bps * dt)) if isinstance(recv_bps, (int, float)) else 0,
        }


def enable_login_monitor(cfg):
    origin = os.getenv("SENTINEL_URL", "").rstrip("/")
    if not origin.startswith("https://") or origin not in cfg["trusted_origins"]:
        raise ValueError("Set SENTINEL_URL to an explicitly trusted HTTPS site")
    with httpx.Client(timeout=12, trust_env=False, follow_redirects=False) as client:
        resp = client.get(origin + "/api/monitor-key")
        resp.raise_for_status()
        key = validate_receipt_public_key(resp.json()["public_key"])
    if not key or (cfg["receipt_public_key"] and key != cfg["receipt_public_key"]):
        raise ValueError("Monitor verification key mismatch")
    cfg.update(auto_origin=origin, receipt_public_key=key, trusted_origins=frozenset([origin]))
    print("Automatic Windows sync enabled during administrator sessions on", origin, flush=True)


def main():
    import msvcrt

    bridge_mode = "--bridge" in sys.argv
    cfg = load_bridge_config()
    if bridge_mode and "--auto-connect" in sys.argv:
        enable_login_monitor(cfg)
    import host_telemetry
    host_cfg = host_telemetry.load_host_monitor_config(bridge_max_body_bytes=cfg["max_body_bytes"])
    dev_id = _device_id()
    queue = EventQueue(cfg["db_path"], max_size=cfg["queue_max"])
    creds = CredentialStore(cfg["cred_path"])
    state = None
    server = None
    client = None

    def print_approval(code, exp_ts):
        ttl = max(0, int(exp_ts - time.time()))
        print(f"Fresh single-use approval code (valid {ttl}s): {code}", flush=True)

    def print_paired(device_id, kv, fp):
        print(f"Paired device={device_id} key_version={kv} receipt_key_fingerprint={fp}", flush=True)

    if bridge_mode:
        state = BridgeState(
            queue, creds, dev_id, cfg,
            on_approval_code=print_approval,
            on_paired=print_paired,
        )
        server = create_bridge_server(state)
        print("Sentinel local bridge listening on http://" + cfg["host"] + ":" + str(cfg["port"]), flush=True)
        print("Device ID:", dev_id, flush=True)
        print("Trusted origins:", ", ".join(sorted(cfg["trusted_origins"])), flush=True)
        print("Receipt key pinned:", bool(cfg["receipt_public_key"]), flush=True)
        print(f"Single-use approval code (valid {cfg['approval_ttl']}s): {state.initial_approval_code}", flush=True)
        state.clear_console_approval_ref()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
    else:
        env = dict(
            line.strip().split("=", 1)
            for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines()
            if "=" in line and not line.strip().startswith("#")
        )
        client = httpx.Client(
            base_url=os.getenv("SENTINEL_URL", "http://127.0.0.1:8080").rstrip("/"),
            headers={"X-Source-Key": env["SOURCE_KEY"]},
            trust_env=False,
            timeout=_env_float("AGENT_HTTP_TIMEOUT_SECONDS", 4.0, 1.0, 30.0),
        )

    guard = open(ROOT / ("agent-bridge.lock" if bridge_mode else "agent.lock"), "a+b")
    msvcrt.locking(guard.fileno(), msvcrt.LK_NBLCK, 1)
    import windows_diagnostics
    import windows_events
    coll_cfg = windows_events.load_collector_settings()
    membership = windows_diagnostics.check_event_log_readers(timeout=coll_cfg["query_timeout"])
    in_elr = membership.get("in_event_log_readers")
    if state is not None:
        with state._lock:
            state.in_event_log_readers = in_elr
    total_collected = 0
    runner = HostTelemetryRunner(dev_id, host_cfg) if host_cfg["enabled"] else None
    last_event_poll = -1e9
    previous = time.monotonic()
    ch_results = {k: "UNKNOWN_ERROR" for k in ("security", "defender", "system", "application")}
    cycle_ts = time.time()
    sleep_step = min(coll_cfg["poll_interval"], host_cfg["sample_interval"]) if runner else coll_cfg["poll_interval"]
    try:
        while True:
            try:
                now_m = time.monotonic()
                if state is not None:
                    state.ensure_fresh_approval_if_needed()
                    if "--auto-connect" in sys.argv:
                        with state._lock:
                            active = (state._token_hash and not state._pairing_pending
                                      and state._session_expires_ts > state.clock()
                                      and state.clock() - getattr(state, "_last_poll", 0) < 30)
                        if not active:
                            time.sleep(1)
                            continue
                cycle_collected = 0
                event_polled = False
                if (now_m - last_event_poll) >= coll_cfg["poll_interval"]:
                    new_ch = {}
                    for ck in ("security", "defender", "system", "application"):
                        res = windows_events.collect_channel(
                            queue, dev_id, ck,
                            batch_size=coll_cfg["batch_size"],
                            timeout_seconds=coll_cfg["query_timeout"],
                        )
                        new_ch[ck] = res["status"]
                        cycle_collected += int(res.get("collected", 0))
                    ch_results = new_ch
                    total_collected += cycle_collected
                    cycle_ts = time.time()
                    last_event_poll = now_m
                    event_polled = True
                security = ch_results["security"] in windows_diagnostics.HEALTHY_STATUSES
                defender = ch_results["defender"] in windows_diagnostics.HEALTHY_STATUSES

                ok1 = True
                ok2 = True
                tcp_count = 0
                should_emit = False
                if runner is not None:
                    tel, should_emit = runner.tick(ch_results=ch_results)
                    if state is not None:
                        with state._lock:
                            state.security_log = security
                            state.defender_log = defender
                            state.channel_status = dict(ch_results)
                            state.last_collection_ts = cycle_ts
                            state.collected_events = total_collected
                            state.last_heartbeat_ts = time.time()
                            if tel is not None:
                                state.host_telemetry = tel
                    if tel is not None and should_emit:
                        tick = time.monotonic()
                        proc_block = tel.get("process") or {}
                        net_block = tel.get("network") or {}
                        sys_block = tel.get("system") or {}
                        tcp_count = int(net_block.get("established_count") or 0)
                        ok1 = emit(
                            queue, dev_id, "snapshot", "host", "Windows host telemetry",
                            processes=int(proc_block.get("active_count") or sys_block.get("active_processes") or 0),
                            started=int(proc_block.get("new_count") or 0),
                            security_log=security, defender_log=defender,
                            channel_status=ch_results,
                            last_collection_ts=cycle_ts,
                            collected_events=total_collected,
                            host_telemetry=tel,
                        )
                        flow_summary = runner.build_flow_summary(tick - previous)
                        ok2 = emit(queue, dev_id, "flow", "network", "Established TCP connections", **flow_summary)
                        previous = tick
                elif event_polled:
                    # HOST_MONITOR_ENABLED=false: preserve Windows Event Log monitoring without psutil collection.
                    ok1 = emit(
                        queue, dev_id, "snapshot", "host", "Windows event channel status",
                        security_log=security, defender_log=defender,
                        channel_status=ch_results,
                        last_collection_ts=cycle_ts,
                        collected_events=total_collected,
                    )
                    if state is not None:
                        with state._lock:
                            state.security_log = security
                            state.defender_log = defender
                            state.channel_status = dict(ch_results)
                            state.last_collection_ts = cycle_ts
                            state.collected_events = total_collected
                            state.last_heartbeat_ts = cycle_ts
                            state.host_telemetry = None
                if not (ok1 and ok2):
                    stats = queue.stats()
                    print(f"Queue pressure; overflow={stats['overflow_count']} skipped_routine={stats['skipped_routine_count']}", flush=True)
                cov = windows_diagnostics.compute_monitoring_coverage(ch_results)
                if bridge_mode:
                    if cycle_collected or event_polled or should_emit:
                        print(f"Sample queued {tcp_count} TCP | coverage {cov['available']}/{cov['total']} | events +{cycle_collected}", flush=True)
                else:
                    retry_wait = flush_direct(client, queue, max_body_bytes=cfg["direct_max_bytes"])
                    if retry_wait:
                        time.sleep(max(0.0, retry_wait - sleep_step))
                    elif cycle_collected or event_polled or should_emit:
                        print(f"Sample delivered {tcp_count} TCP | coverage {cov['available']}/{cov['total']} | events +{cycle_collected}", flush=True)
            except (OSError, httpx.HTTPError, sqlite3.Error) as exc:
                print(type(exc).__name__, flush=True)
            time.sleep(sleep_step)
    except KeyboardInterrupt:
        print("Shutting down Sentinel agent...", flush=True)
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
        if client is not None:
            client.close()
        queue.close()
        guard.close()


if __name__ == "__main__":
    main()
