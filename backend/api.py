import asyncio
import hashlib
import hmac
import ipaddress
import json
import logging
import math
import os
import re
import secrets
import threading
from contextlib import asynccontextmanager, nullcontext
from pathlib import Path
from typing import Literal
from datetime import datetime, timezone
from fastapi import FastAPI, Depends, HTTPException, Header, Response, Cookie
from fastapi.staticfiles import StaticFiles
from fastapi import Request
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from pydantic import BaseModel, AwareDatetime, Field, IPvAnyAddress, ConfigDict, TypeAdapter, ValidationError, field_validator
from pwdlib import PasswordHash
from sqlalchemy import select, func, update, delete, inspect, text, case
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from db import (meta, engine, events, jobs, cases, audit, labels, models, users,
                tokens, rate_limits, rate_events, device_pairings, devices, delivery_receipts,
                device_baselines, lock, now, uid, log, active)
from detector import train, load, secret
from db import heartbeat, hosted
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

passwords = PasswordHash.recommended()
APP_VERSION = "1.0.0"
WORKER_STALE_SECONDS = 16
COOKIE_SECURE = hosted or os.getenv("HTTPS") == "1"
demo = os.getenv("DEMO") == "1"
PERMISSIONS_POLICY = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
_ORIGIN_RE = re.compile(r"^https?://[A-Za-z0-9.\-\[\]:]+$")

def _parse_trusted_origins():
    raw = os.getenv("TRUSTED_ORIGINS", "")
    items = []
    if raw.strip():
        for entry in raw.split(","):
            origin = entry.strip()
            if not origin:
                continue
            if origin == "*" or "*" in origin or not _ORIGIN_RE.fullmatch(origin):
                raise RuntimeError(f"Invalid TRUSTED_ORIGINS entry: {origin}")
            items.append(origin)
        return frozenset(items)
    if hosted:
        for env_name in ("VERCEL_PROJECT_PRODUCTION_URL", "VERCEL_URL"):
            host = os.getenv(env_name, "").strip()
            if host:
                origin = f"https://{host}"
                if _ORIGIN_RE.fullmatch(origin):
                    items.append(origin)
        return frozenset(items)
    api_port = os.getenv("API_PORT", "8000").strip() or "8000"
    frontend_port = os.getenv("FRONTEND_PORT", "8080").strip() or "8080"
    for port in {"8000", frontend_port, api_port}:
        if port.isdigit() and 1 <= int(port) <= 65535:
            items.append(f"http://127.0.0.1:{port}")
            items.append(f"http://localhost:{port}")
    return frozenset(items)

TRUSTED_ORIGINS = _parse_trusted_origins()

def _apply_security_headers(response, path, origin=None):
    response.headers["Content-Security-Policy"] = CSP_POLICY
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = PERMISSIONS_POLICY
    if hosted or path.startswith("/api/") or path == "/health":
        response.headers["Cache-Control"] = "private, no-store"
    else:
        response.headers["Cache-Control"] = "no-cache"
    if COOKIE_SECURE:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if origin and origin in TRUSTED_ORIGINS:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
        response.headers["Vary"] = "Origin"
    return response

def _csrf_key():
    return hashlib.sha256(b"sentinel-csrf:" + source_key.encode()).digest()

def _session_csrf(sid):
    return hmac.new(_csrf_key(), digest(sid).encode(), hashlib.sha256).hexdigest()

_ALL_HIDDEN_CONTEXT_KEYS = frozenset({"token_fingerprint", "session_id"})
_VIEWER_HIDDEN_CONTEXT_KEYS = frozenset({"request_id", "process_id", "threads", "port", "destination"})

def _redact_event(item, who):
    ctx = item.get("context")
    if isinstance(ctx, dict):
        hidden = _ALL_HIDDEN_CONTEXT_KEYS | (_VIEWER_HIDDEN_CONTEXT_KEYS if who == "viewer" else frozenset())
        item["context"] = {k: v for k, v in ctx.items() if k not in hidden}
    return item

def _parse_trusted_proxies(raw):
    nets = []
    for entry in raw.split(","):
        item = entry.strip()
        if not item:
            continue
        nets.append(ipaddress.ip_network(item, strict=False))
    return tuple(nets)

TRUSTED_PROXIES = _parse_trusted_proxies(os.getenv("TRUSTED_PROXIES", ""))

def _valid_ip(value):
    try:
        return ipaddress.ip_address(value.strip())
    except (AttributeError, ValueError):
        return None

def _is_trusted_proxy(addr):
    return any(addr in net for net in TRUSTED_PROXIES)

def client_ip(request: Request):
    peer_raw = request.client.host if request.client else ""
    peer = _valid_ip(peer_raw)
    if peer is None:
        return "127.0.0.1"
    if _is_trusted_proxy(peer):
        forwarded = request.headers.get("x-forwarded-for", "")
        for part in reversed(forwarded.split(",")):
            candidate_ip = _valid_ip(part)
            if candidate_ip is None:
                break
            if not _is_trusted_proxy(candidate_ip):
                return str(candidate_ip)
    return str(peer)

INCIDENT_TRANSITIONS = {
    "open": {
        "viewer": frozenset({"flagged"}),
        "analyst": frozenset({"flagged", "malicious", "benign", "inconclusive"}),
        "admin": frozenset({"flagged", "malicious", "benign", "inconclusive"}),
    },
    "flagged": {
        "viewer": frozenset(),
        "analyst": frozenset({"malicious", "benign", "inconclusive"}),
        "admin": frozenset({"malicious", "benign", "inconclusive"}),
    },
    "inconclusive": {
        "viewer": frozenset(),
        "analyst": frozenset({"malicious", "benign"}),
        "admin": frozenset({"malicious", "benign"}),
    },
    "malicious": {
        "viewer": frozenset(),
        "analyst": frozenset(),
        "admin": frozenset(),
    },
    "benign": {
        "viewer": frozenset(),
        "analyst": frozenset(),
        "admin": frozenset(),
    },
}

def _source_digest():
    h = hashlib.sha256()
    root = Path(__file__).resolve().parent
    for name in ("api.py", "db.py", "detector.py", "worker.py"):
        path = root / name
        if path.is_file():
            h.update(name.encode())
            h.update(b"\0")
            h.update(path.read_bytes())
            h.update(b"\0")
    return h.hexdigest()

SOURCE_SHA256 = None if hosted else _source_digest()

_BASE = Path(__file__).resolve().parent
_DIST = _BASE.parent / "dist" if _BASE.name == "backend" and not hosted else Path("dist")


def _frontend_info():
    path = _DIST / "version.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return {"version": data.get("version"), "assets": data.get("assets") or {}}
    except (OSError, ValueError):
        pass
    return {"version": None, "assets": {}}
source_key = os.environ["SOURCE_KEY"]
if hosted:
    names = ["SOURCE_KEY","MODEL_SIGNING_KEY","VIEWER_PASSWORD","ANALYST_PASSWORD","ADMIN_PASSWORD"]
    if len({secret(name) for name in names}) != len(names):
        raise RuntimeError("Hosted secrets must be independent")
if len(source_key) < 24:
    raise RuntimeError("Source key too short")

def _env_int(name, default, minimum, maximum):
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise RuntimeError(f"Invalid integer for {name}") from exc
    if not minimum <= value <= maximum:
        raise RuntimeError(f"{name} must be between {minimum} and {maximum}")
    return value

def _env_float(name, default, minimum, maximum):
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw.strip())
    except ValueError as exc:
        raise RuntimeError(f"Invalid number for {name}") from exc
    if not math.isfinite(value) or not minimum <= value <= maximum:
        raise RuntimeError(f"{name} must be between {minimum} and {maximum}")
    return value

RATE_HASH_KEY = hashlib.sha256(b"sentinel-rate-limit:" + source_key.encode()).digest()
RATE_LOGIN_IP_LIMIT = _env_int("RATE_LOGIN_IP_LIMIT", 20, 1, 10000)
RATE_LOGIN_IP_WINDOW = _env_int("RATE_LOGIN_IP_WINDOW", 60, 1, 3600)
RATE_LOGIN_FAIL_LIMIT = _env_int("RATE_LOGIN_FAIL_LIMIT", 5, 1, 1000)
RATE_LOGIN_FAIL_WINDOW = _env_int("RATE_LOGIN_FAIL_WINDOW", 300, 1, 86400)
RATE_LOGIN_BACKOFF_BASE = _env_int("RATE_LOGIN_BACKOFF_BASE", 15, 1, 600)
RATE_LOGIN_BACKOFF_MAX = _env_int("RATE_LOGIN_BACKOFF_MAX", 300, 1, 3600)
if RATE_LOGIN_BACKOFF_MAX < RATE_LOGIN_BACKOFF_BASE:
    raise RuntimeError("RATE_LOGIN_BACKOFF_MAX must be >= RATE_LOGIN_BACKOFF_BASE")
RATE_LOGIN_ROLE_FAIL_LIMIT = _env_int("RATE_LOGIN_ROLE_FAIL_LIMIT", 40, 1, 10000)
RATE_LOGIN_ROLE_BACKOFF_MAX = _env_int("RATE_LOGIN_ROLE_BACKOFF_MAX", 60, 1, 600)
RATE_EVENTS_LIMIT = _env_int("RATE_EVENTS_LIMIT", 300, 1, 100000)
RATE_EVENTS_WINDOW = _env_int("RATE_EVENTS_WINDOW", 60, 1, 3600)
RATE_WINDOWS_LIMIT = _env_int("RATE_WINDOWS_LIMIT", 60, 1, 10000)
RATE_WINDOWS_WINDOW = _env_int("RATE_WINDOWS_WINDOW", 60, 1, 3600)
RATE_REPLAY_LIMIT = _env_int("RATE_REPLAY_LIMIT", 5, 1, 1000)
RATE_TRAIN_LIMIT = _env_int("RATE_TRAIN_LIMIT", 3, 1, 100)
RATE_TRAIN_WINDOW = _env_int("RATE_TRAIN_WINDOW", 300, 1, 86400)
RATE_MODELS_LIMIT = _env_int("RATE_MODELS_LIMIT", 10, 1, 1000)
RATE_REVIEW_LIMIT = _env_int("RATE_REVIEW_LIMIT", 60, 1, 10000)
RATE_FLAG_LIMIT = _env_int("RATE_FLAG_LIMIT", 10, 1, 1000)
RATE_DASHBOARD_LIMIT = _env_int("RATE_DASHBOARD_LIMIT", 120, 1, 10000)
RATE_INCIDENT_DETAIL_LIMIT = _env_int("RATE_INCIDENT_DETAIL_LIMIT", 60, 1, 10000)
RATE_SESSION_LIMIT = _env_int("RATE_SESSION_LIMIT", 60, 1, 10000)
RATE_BENCHMARK_LIMIT = _env_int("RATE_BENCHMARK_LIMIT", 30, 1, 10000)
RATE_CLEANUP_INTERVAL = _env_int("RATE_CLEANUP_INTERVAL_SECONDS", 30, 1, 3600)
RATE_MAX_BUCKETS = _env_int("RATE_MAX_BUCKETS", 10000, 10, 500000)
RATE_MAX_REJECTION_ROWS = _env_int("RATE_MAX_REJECTION_ROWS", 1000, 10, 100000)
RATE_LOG_RETENTION = _env_int("RATE_LOG_RETENTION_SECONDS", 3600, 60, 86400)
MAX_BODY_BYTES_DEFAULT = _env_int("MAX_BODY_BYTES_DEFAULT", 16384, 256, 1048576)
MAX_BODY_BYTES_EVENT = _env_int("MAX_BODY_BYTES_EVENT", 32768, 256, 1048576)
MAX_BODY_BYTES_WINDOWS = _env_int("MAX_BODY_BYTES_WINDOWS", 262144, 512, 4194304)
REQUEST_BODY_TIMEOUT = _env_float("REQUEST_BODY_TIMEOUT_SECONDS", 5.0, 0.1, 60.0)
MAX_WINDOWS_BATCH = _env_int("MAX_WINDOWS_BATCH", 20, 1, 50)
MAX_PENDING_JOBS = _env_int("MAX_PENDING_JOBS", 5000, 10, 1000000)
MAX_CONCURRENT_LOGIN = _env_int("MAX_CONCURRENT_LOGIN", 4, 1, 64)
MAX_CONCURRENT_TRAIN = _env_int("MAX_CONCURRENT_TRAIN", 1, 1, 8)
MAX_DASHBOARD_INCIDENTS = _env_int("MAX_DASHBOARD_INCIDENTS", 500, 10, 2000)
MAX_DASHBOARD_STREAM = _env_int("MAX_DASHBOARD_STREAM", 100, 10, 1000)
MAX_DASHBOARD_SESSIONS = _env_int("MAX_DASHBOARD_SESSIONS", 100, 10, 1000)
MAX_DASHBOARD_AUDIT = _env_int("MAX_DASHBOARD_AUDIT", 100, 10, 1000)
MAX_DASHBOARD_SENSORS = _env_int("MAX_DASHBOARD_SENSORS", 20, 5, 200)
MAX_SESSION_EVENTS = _env_int("MAX_SESSION_EVENTS", 500, 10, 2000)
INCIDENT_VIEW_LOG_COOLDOWN = _env_int("INCIDENT_VIEW_LOG_COOLDOWN_SECONDS", 60, 0, 3600)
BRIDGE_PORT = _env_int("BRIDGE_PORT", 18761, 1024, 65535)
BRIDGE_PAIRING_TTL = _env_int("BRIDGE_PAIRING_TTL_SECONDS", 300, 60, 900)
BRIDGE_SESSION_TTL = _env_int("BRIDGE_SESSION_TTL_SECONDS", 3600, 60, 86400)
RATE_PAIRING_LIMIT = _env_int("RATE_PAIRING_LIMIT", 10, 1, 100)
RATE_DEVICES_LIMIT = _env_int("RATE_DEVICES_LIMIT", 60, 1, 1000)
RATE_STORAGE_LIMIT = _env_int("RATE_STORAGE_LIMIT", 30, 1, 1000)
_RECEIPT_SEED = hmac.new(
    (os.getenv("DEVICE_RECEIPT_KEY") or source_key).encode("utf-8"),
    b"sentinel-ed25519-receipt-v2",
    hashlib.sha256,
).digest()
_RECEIPT_PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(_RECEIPT_SEED)
_RECEIPT_PUBLIC_KEY_BYTES = _RECEIPT_PRIVATE_KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
RECEIPT_PUBLIC_KEY_HEX = _RECEIPT_PUBLIC_KEY_BYTES.hex()
RECEIPT_KEY_FINGERPRINT = hashlib.sha256(_RECEIPT_PUBLIC_KEY_BYTES).hexdigest()[:16]
CSP_POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    f"connect-src 'self' http://127.0.0.1:{BRIDGE_PORT}; "
    "img-src 'self' data:; font-src 'self'; frame-ancestors 'none'; "
    "object-src 'none'; base-uri 'none'; form-action 'self'"
)

def _sign_receipt(device_id, origin, accepted_ids, rejected_items, ts, key_version):
    clean_accepted = sorted(set(accepted_ids))
    clean_rejected = sorted(
        [
            {"external": str(r["external"]), "status": int(r["status"])}
            for r in (rejected_items or [])
        ],
        key=lambda x: (x["external"], x["status"]),
    )
    payload = {
        "v": 2,
        "device_id": device_id,
        "origin": origin,
        "key_version": int(key_version),
        "ts": int(ts),
        "accepted_ids": clean_accepted,
        "rejected": clean_rejected,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = _RECEIPT_PRIVATE_KEY.sign(canonical).hex()
    return {"payload": payload, "sig": sig}

_rl_sqlite_lock = threading.RLock()
_rl_cleanup_lock = threading.Lock()
_rl_last_cleanup = 0.0
_login_semaphore = threading.BoundedSemaphore(MAX_CONCURRENT_LOGIN)
_train_semaphore = threading.BoundedSemaphore(MAX_CONCURRENT_TRAIN)

def _anon_ref(namespace, raw):
    return hmac.new(RATE_HASH_KEY, f"{namespace}:{raw}".encode(), hashlib.sha256).hexdigest()[:12]

def _bucket_id(category, raw_key):
    return f"{category}:{hmac.new(RATE_HASH_KEY, f'{category}:{raw_key}'.encode(), hashlib.sha256).hexdigest()}"

def _dialect_insert(c, tbl):
    return pg_insert(tbl) if c.dialect.name == "postgresql" else sqlite_insert(tbl)

def _cleanup_rate_tables(c, stamp, force=False):
    global _rl_last_cleanup
    if not force:
        with _rl_cleanup_lock:
            if stamp - _rl_last_cleanup < RATE_CLEANUP_INTERVAL:
                return
            _rl_last_cleanup = stamp
    c.execute(delete(rate_limits).where(rate_limits.c.expires <= stamp))
    c.execute(delete(rate_events).where(rate_events.c.expires <= stamp))
    rl_count = c.scalar(select(func.count()).select_from(rate_limits)) or 0
    if rl_count > RATE_MAX_BUCKETS:
        drop_ids = [r[0] for r in c.execute(
            select(rate_limits.c.id).order_by(rate_limits.c.expires, rate_limits.c.window_start)
            .limit(rl_count - RATE_MAX_BUCKETS)).all()]
        if drop_ids:
            c.execute(delete(rate_limits).where(rate_limits.c.id.in_(drop_ids)))
    re_count = c.scalar(select(func.count()).select_from(rate_events)) or 0
    if re_count > RATE_MAX_REJECTION_ROWS:
        drop_ids = [r[0] for r in c.execute(
            select(rate_events.c.id).order_by(rate_events.c.expires, rate_events.c.ts)
            .limit(re_count - RATE_MAX_REJECTION_ROWS)).all()]
        if drop_ids:
            c.execute(delete(rate_events).where(rate_events.c.id.in_(drop_ids)))

def _log_rejection(endpoint, category, raw_ref, reason, retry_after):
    stamp = now()
    client_ref = _anon_ref(category, raw_ref)
    minute = int(stamp // 60)
    row_id = hashlib.sha256(f"{endpoint}|{category}|{client_ref}|{reason}|{minute}".encode()).hexdigest()
    logging.warning(
        "rate_limit endpoint=%s category=%s ref=%s reason=%s retry_after=%s",
        endpoint, category, client_ref, reason, retry_after,
    )
    try:
        ctx = _rl_sqlite_lock if engine.dialect.name == "sqlite" else nullcontext()
        with ctx:
            with engine.begin() as c:
                stmt = _dialect_insert(c, rate_events).values(
                    id=row_id, ts=stamp, endpoint=endpoint, category=category,
                    client_ref=client_ref, reason=reason, retry_after=int(retry_after),
                    count=1, expires=stamp + RATE_LOG_RETENTION,
                )
                stmt = stmt.on_conflict_do_update(
                    index_elements=[rate_events.c.id],
                    set_={
                        "ts": stamp,
                        "retry_after": int(retry_after),
                        "count": rate_events.c.count + 1,
                        "expires": stamp + RATE_LOG_RETENTION,
                    },
                )
                c.execute(stmt)
                _cleanup_rate_tables(c, stamp)
    except SQLAlchemyError:
        pass

def _rl_guard():
    return _rl_sqlite_lock if engine.dialect.name == "sqlite" else None

def consume_limit(category, raw_key, limit, window, endpoint, raw_ref=None):
    stamp = now()
    bucket = _bucket_id(category, raw_key)
    ref = raw_ref if raw_ref is not None else raw_key
    try:
        guard = _rl_guard()
        if guard is not None:
            guard.acquire()
        try:
            with engine.begin() as c:
                stmt = _dialect_insert(c, rate_limits).values(
                    id=bucket, category=category, window_start=stamp,
                    hits=1, blocked_until=0.0, expires=stamp + window,
                )
                stmt = stmt.on_conflict_do_update(
                    index_elements=[rate_limits.c.id],
                    set_={
                        "window_start": case(
                            (rate_limits.c.expires <= stamp, stamp),
                            else_=rate_limits.c.window_start,
                        ),
                        "hits": case(
                            (rate_limits.c.expires <= stamp, 1),
                            (rate_limits.c.hits < limit + 1, rate_limits.c.hits + 1),
                            else_=rate_limits.c.hits,
                        ),
                        "blocked_until": case(
                            (rate_limits.c.expires <= stamp, 0.0),
                            else_=rate_limits.c.blocked_until,
                        ),
                        "expires": case(
                            (rate_limits.c.expires <= stamp, stamp + window),
                            else_=rate_limits.c.expires,
                        ),
                    },
                ).returning(rate_limits.c.hits, rate_limits.c.window_start, rate_limits.c.expires)
                row = c.execute(stmt).one()
                _cleanup_rate_tables(c, stamp)
        finally:
            if guard is not None:
                guard.release()
    except SQLAlchemyError:
        raise HTTPException(503, "Service temporarily unavailable", headers={"Retry-After": "5"})
    if row.hits > limit:
        retry_after = max(1, int(math.ceil(row.expires - stamp)))
        _log_rejection(endpoint, category, ref, "rate_exceeded", retry_after)
        raise HTTPException(429, "Too many requests", headers={"Retry-After": str(retry_after)})

def check_backoff(category, raw_key, endpoint, raw_ref=None):
    stamp = now()
    bucket = _bucket_id(category, raw_key)
    ref = raw_ref if raw_ref is not None else raw_key
    try:
        with engine.connect() as c:
            blocked_until = c.scalar(select(rate_limits.c.blocked_until).where(rate_limits.c.id == bucket))
    except SQLAlchemyError:
        raise HTTPException(503, "Service temporarily unavailable", headers={"Retry-After": "5"})
    if blocked_until and blocked_until > stamp:
        retry_after = max(1, int(math.ceil(blocked_until - stamp)))
        _log_rejection(endpoint, category, ref, "backoff_active", retry_after)
        raise HTTPException(429, "Too many requests", headers={"Retry-After": str(retry_after)})

def record_failure(category, raw_key, fail_limit, window, backoff_base, backoff_max):
    stamp = now()
    bucket = _bucket_id(category, raw_key)
    try:
        guard = _rl_guard()
        if guard is not None:
            guard.acquire()
        try:
            with engine.begin() as c:
                stmt = _dialect_insert(c, rate_limits).values(
                    id=bucket, category=category, window_start=stamp,
                    hits=1, blocked_until=0.0, expires=stamp + window,
                )
                stmt = stmt.on_conflict_do_update(
                    index_elements=[rate_limits.c.id],
                    set_={
                        "window_start": case(
                            (rate_limits.c.expires <= stamp, stamp),
                            else_=rate_limits.c.window_start,
                        ),
                        "hits": case(
                            (rate_limits.c.expires <= stamp, 1),
                            (rate_limits.c.hits < fail_limit + 10, rate_limits.c.hits + 1),
                            else_=rate_limits.c.hits,
                        ),
                        "blocked_until": case(
                            (rate_limits.c.expires <= stamp, 0.0),
                            else_=rate_limits.c.blocked_until,
                        ),
                        "expires": stamp + window,
                    },
                ).returning(rate_limits.c.hits)
                hits = c.execute(stmt).scalar_one()
                if hits >= fail_limit:
                    delay = min(backoff_max, backoff_base * (2 ** min(10, hits - fail_limit)))
                    until = stamp + delay
                    c.execute(update(rate_limits).where(rate_limits.c.id == bucket).values(
                        blocked_until=until, expires=max(stamp + window, until + 1)))
                _cleanup_rate_tables(c, stamp)
        finally:
            if guard is not None:
                guard.release()
    except SQLAlchemyError:
        pass

def clear_limit(category, raw_key):
    bucket = _bucket_id(category, raw_key)
    try:
        guard = _rl_guard()
        if guard is not None:
            guard.acquire()
        try:
            with engine.begin() as c:
                c.execute(delete(rate_limits).where(rate_limits.c.id == bucket))
        finally:
            if guard is not None:
                guard.release()
    except SQLAlchemyError:
        pass

async def read_json_limited(request: Request, max_bytes: int, endpoint: str, ref: str):
    cl_header = request.headers.get("content-length")
    if cl_header:
        try:
            if int(cl_header) > max_bytes:
                _log_rejection(endpoint, "payload", ref, "body_too_large", 0)
                raise HTTPException(413, "Payload too large")
        except ValueError:
            pass
    chunks = []
    total = 0
    try:
        async def _collect():
            nonlocal total
            async for chunk in request.stream():
                if not chunk:
                    continue
                total += len(chunk)
                if total > max_bytes:
                    _log_rejection(endpoint, "payload", ref, "body_too_large", 0)
                    raise HTTPException(413, "Payload too large")
                chunks.append(chunk)
        await asyncio.wait_for(_collect(), timeout=REQUEST_BODY_TIMEOUT)
    except asyncio.TimeoutError:
        raise HTTPException(408, "Request timeout")
    raw = b"".join(chunks)
    try:
        return json.loads(raw)
    except (UnicodeDecodeError, ValueError):
        raise RequestValidationError([{"loc": ("body",), "msg": "Invalid JSON", "type": "json_invalid"}])

@asynccontextmanager
async def lifespan(app):
    import migrate
    auto_migrate = os.getenv("AUTO_MIGRATE", "1" if engine.dialect.name == "sqlite" else "0") == "1"
    if auto_migrate:
        migrate.upgrade_database(engine)
    else:
        with engine.connect() as conn:
            migrate.validate_schema(conn, require_head=True)
    with engine.begin() as c:
        lock(c, "setup")
        for role in ["viewer", "analyst", "admin"]:
            existing = c.execute(select(users).where(users.c.id == role)).first()
            if hosted and existing and not passwords.verify(os.environ[role.upper()+"_PASSWORD"], existing.password):
                raise RuntimeError("Hosted account configuration mismatch")
            if not existing:
                password = os.environ[role.upper()+"_PASSWORD"]
                if len(password) < 12:
                    raise RuntimeError("Password too short")
                c.execute(users.insert().values(id=role, password=passwords.hash(password)))
        if not c.execute(select(models)).first():
            train(c, [], initial=True)
        if hosted:
            model = active(c)
            load(model.id, model.digest, c)
        if demo and not c.execute(select(events)).first():
            replay(c)
    try:
        import backup_common
        backup_common.load_backup_config(validate_for_scheduler=False)
    except Exception as exc:
        logging.warning("Backup configuration validation warning: %s", type(exc).__name__)
    yield

app = FastAPI(lifespan=lifespan, openapi_url=None if hosted else "/openapi.json")

if hosted:
    @app.exception_handler(RequestValidationError)
    async def invalid(request, exc):
        return JSONResponse({"detail": "Invalid request"}, status_code=422)

@app.middleware("http")
async def protect(request: Request, call_next):
    path = request.url.path
    origin = request.headers.get("origin", "").strip()
    is_m2m = path in ("/api/events", "/api/http/score") and request.method == "POST"
    if request.method == "OPTIONS" and path.startswith("/api/"):
        if origin and origin in TRUSTED_ORIGINS:
            resp = Response(status_code=204)
            resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
            resp.headers["Access-Control-Allow-Headers"] = "Content-Type, X-CSRF-Token"
            resp.headers["Access-Control-Max-Age"] = "600"
            return _apply_security_headers(resp, path, origin)
        return _apply_security_headers(JSONResponse({"detail": "Untrusted origin"}, status_code=403), path)
    if not is_m2m and request.method in ("POST", "PUT", "PATCH", "DELETE"):
        if origin and origin not in TRUSTED_ORIGINS:
            return _apply_security_headers(JSONResponse({"detail": "Untrusted origin"}, status_code=403), path)
        fetch_site = request.headers.get("sec-fetch-site")
        if fetch_site is not None and fetch_site.strip().lower() != "same-origin":
            return _apply_security_headers(JSONResponse({"detail": "Cross-site request blocked"}, status_code=403), path)
    try:
        response = await call_next(request)
    except Exception:
        logging.exception("Unhandled error path=%s", path)
        response = JSONResponse({"detail": "Internal server error"}, status_code=500)
    return _apply_security_headers(response, path, origin or None)

class Login(BaseModel):
    role: Literal["viewer", "analyst", "admin"]
    password: str = Field(max_length=256)

def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()

_schema_cache = {"ts": 0.0, "ok": False, "revision": None, "pending": None}
_schema_cache_lock = threading.Lock()
SCHEMA_CACHE_TTL = 15.0

def _cached_schema_status(c, stamp):
    with _schema_cache_lock:
        if _schema_cache["ts"] and (stamp - _schema_cache["ts"]) < SCHEMA_CACHE_TTL:
            return dict(_schema_cache)
    import migrate
    try:
        current = migrate.get_current_revision(c)
        head = migrate.get_head_revision()
        pending = len(migrate.get_pending_revisions(c))
        info = {"ts": stamp, "ok": current == head, "revision": current, "pending": pending}
    except Exception:
        info = {"ts": stamp, "ok": False, "revision": None, "pending": None}
    with _schema_cache_lock:
        _schema_cache.update(info)
    return info

@app.get("/health")
def health(response: Response, require_worker: bool = False):
    stamp = now()
    db_ok = False
    schema_ok = False
    schema_rev = None
    schema_pending = None
    dialect = None
    model_ok = False
    model_info = {}
    worker_ok = False
    worker_age = None
    active_workers = 0
    stale_workers = 0
    workers_info = []
    try:
        with engine.connect() as c:
            c.execute(text("SELECT 1"))
            dialect = c.dialect.name
            sinfo = _cached_schema_status(c, stamp)
            schema_ok = bool(sinfo["ok"])
            schema_rev = sinfo["revision"]
            schema_pending = sinfo["pending"]
            db_ok = schema_ok
            try:
                model = active(c)
                load(model.id, model.digest, c)
                model_ok = True
                model_info = {"id": model.id, "state": model.state}
            except Exception as exc:
                model_info = {"error": type(exc).__name__}
            try:
                hb_rows = c.execute(
                    select(heartbeat.c.id, heartbeat.c.ts).order_by(heartbeat.c.ts.desc()).limit(20)
                ).all()
                workers_info = []
                active_workers = 0
                stale_workers = 0
                for row in hb_rows:
                    age = round(max(0.0, stamp - row.ts), 2)
                    is_online = (stamp - row.ts) < WORKER_STALE_SECONDS
                    if is_online:
                        active_workers += 1
                    else:
                        stale_workers += 1
                    workers_info.append({"id": row.id, "status": "online" if is_online else "stale", "age_seconds": age})
                if hb_rows:
                    worker_age = workers_info[0]["age_seconds"]
                    worker_ok = active_workers > 0
            except Exception:
                worker_ok = False
                active_workers = 0
                stale_workers = 0
                workers_info = []
    except Exception:
        db_ok = False
    ok = db_ok and model_ok and (not require_worker or worker_ok)
    if not ok:
        response.status_code = 503
    if hosted:
        return {
            "ok": ok,
            "database": {"ok": db_ok},
            "model": {"ok": model_ok},
            "worker": {"ok": worker_ok},
        }
    ui = _frontend_info()
    return {
        "ok": ok,
        "version": APP_VERSION,
        "frontend_version": ui["version"],
        "version_match": ui["version"] == APP_VERSION,
        "frontend_assets": ui["assets"],
        "source_sha256": SOURCE_SHA256,
        "database": {
            "ok": db_ok,
            "dialect": dialect,
        },
        "model": {"ok": model_ok, **model_info},
        "worker": {
            "ok": worker_ok,
            "age_seconds": worker_age,
            "stale_after_seconds": WORKER_STALE_SECONDS,
            "active_workers": active_workers,
            "stale_workers": stale_workers,
            "workers": workers_info,
        },
    }

@app.get("/api/csrf")
def get_csrf(response: Response, csrf_pre: str = Cookie("")):
    token = csrf_pre if 32 <= len(csrf_pre) <= 128 else secrets.token_urlsafe(32)
    response.set_cookie("csrf_pre", token, httponly=True, samesite="strict", max_age=3600,
                        secure=COOKIE_SECURE)
    return {"csrf": token}

@app.post("/api/login")
async def login(request: Request, response: Response, sid: str = Cookie(""),
                csrf_pre: str = Cookie(""), x_csrf_token: str = Header("")):
    ip = client_ip(request)
    consume_limit("login_ip", ip, RATE_LOGIN_IP_LIMIT, RATE_LOGIN_IP_WINDOW, "/api/login", ip)
    if not csrf_pre or not x_csrf_token or not secrets.compare_digest(x_csrf_token.encode(), csrf_pre.encode()):
        raise HTTPException(403, "Invalid CSRF token")
    payload = await read_json_limited(request, MAX_BODY_BYTES_DEFAULT, "/api/login", ip)
    try:
        data = Login.model_validate(payload)
    except ValidationError as exc:
        raise RequestValidationError(exc.errors())
    ip_role = f"{ip}:{data.role}"
    check_backoff("login_fail", ip_role, "/api/login", ip_role)
    check_backoff("login_role_fail", data.role, "/api/login", data.role)
    if not _login_semaphore.acquire(blocking=False):
        _log_rejection("/api/login", "concurrency", ip, "busy", 2)
        raise HTTPException(503, "Service temporarily unavailable", headers={"Retry-After": "2"})
    try:
        with engine.connect() as c:
            account = c.execute(select(users).where(users.c.id == data.role)).one()
            stored_hash = account.password
        verified = passwords.verify(data.password, stored_hash)
    finally:
        _login_semaphore.release()
    if not verified:
        record_failure("login_fail", ip_role, RATE_LOGIN_FAIL_LIMIT, RATE_LOGIN_FAIL_WINDOW,
                       RATE_LOGIN_BACKOFF_BASE, RATE_LOGIN_BACKOFF_MAX)
        record_failure("login_role_fail", data.role, RATE_LOGIN_ROLE_FAIL_LIMIT, RATE_LOGIN_FAIL_WINDOW,
                       RATE_LOGIN_BACKOFF_BASE, RATE_LOGIN_ROLE_BACKOFF_MAX)
        logging.warning("Authentication failed for role=%s client_ip=%s", data.role, ip)
        with engine.begin() as c:
            recent = c.scalar(select(func.count()).select_from(audit).where(
                audit.c.action == "login_failed", audit.c.target == ip, audit.c.ts > now() - 60))
            if recent < 20:
                log(c, data.role, "login_failed", ip, "Invalid credentials")
        response.status_code = 401
        return {"detail": "Invalid credentials"}
    clear_limit("login_fail", ip_role)
    with engine.begin() as c:
        c.execute(delete(tokens).where(tokens.c.expires <= now()))
        if sid:
            c.execute(delete(tokens).where(tokens.c.id == digest(sid)))
        token = secrets.token_urlsafe(32)
        c.execute(tokens.insert().values(id=digest(token), who=data.role, expires=now()+28800))
        response.set_cookie("sid", token, httponly=True, samesite="strict", max_age=28800,
                            secure=COOKIE_SECURE)
        response.delete_cookie("csrf_pre", httponly=True, samesite="strict", secure=COOKIE_SECURE)
        log(c, data.role, "login", data.role, ip)
        observe(c, data.role, "login_success", "/login", token, ip)
    return {"role": data.role, "csrf": _session_csrf(token)}

def user(sid: str = Cookie("")):
    if not sid:
        raise HTTPException(401, "Sign in required")
    with engine.connect() as c:
        who = c.scalar(select(tokens.c.who).where(tokens.c.id == digest(sid), tokens.c.expires > now()))
        if not who:
            raise HTTPException(401, "Sign in required")
        return who

def user_csrf(who=Depends(user), sid: str = Cookie(""), x_csrf_token: str = Header("")):
    expected = _session_csrf(sid)
    if not x_csrf_token or not secrets.compare_digest(x_csrf_token.encode(), expected.encode()):
        raise HTTPException(403, "Invalid CSRF token")
    return who

def admin(who=Depends(user)):
    if who != "admin":
        raise HTTPException(403, "Administrator required")
    return who

def admin_csrf(who=Depends(user_csrf)):
    if who != "admin":
        raise HTTPException(403, "Administrator required")
    return who

def source_auth(x_source_key: str = Header("")):
    if not x_source_key or not secrets.compare_digest(x_source_key.encode(), source_key.encode()):
        raise HTTPException(403, "Unknown source")

@app.post("/api/logout")
def logout(request: Request, response: Response, sid: str = Cookie(""), x_csrf_token: str = Header("")):
    if sid:
        token_hash = digest(sid)
        with engine.begin() as c:
            who = c.scalar(select(tokens.c.who).where(tokens.c.id == token_hash, tokens.c.expires > now()))
            if who:
                expected = _session_csrf(sid)
                if not x_csrf_token or not secrets.compare_digest(x_csrf_token.encode(), expected.encode()):
                    raise HTTPException(403, "Invalid CSRF token")
                c.execute(delete(tokens).where(tokens.c.id == token_hash))
                ip = client_ip(request)
                log(c, who, "logout", who, ip)
                observe(c, who, "logout", "/logout", sid, ip)
            else:
                c.execute(delete(tokens).where(tokens.c.id == token_hash))
    response.delete_cookie("sid", httponly=True, samesite="strict", secure=COOKIE_SECURE)
    response.delete_cookie("csrf_pre", httponly=True, samesite="strict", secure=COOKIE_SECURE)
    return {"ok": True}

class ProcessCount(BaseModel):
    process: str = Field(max_length=64)
    connections: int = Field(ge=0,le=1000000)

class Context(BaseModel):
    model_config = ConfigDict(extra="forbid",str_strip_whitespace=True)
    layer: Literal["application","api","network","host"]="application"
    session_id: str = Field(default="",max_length=96)
    device: str = Field(default="",max_length=64)
    client: str = Field(default="",max_length=64)
    token_fingerprint: str = Field(default="",pattern="^([a-f0-9]{64})?$")
    destination: str = Field(default="",max_length=128)
    port: int = Field(default=0,ge=0,le=65535)
    protocol: str = Field(default="",max_length=16)
    method: str = Field(default="",max_length=12)
    status: int = Field(default=0,ge=0,le=599)
    object_id: str = Field(default="",max_length=96)
    duration: float = Field(default=0,ge=0,le=86400)
    connections: int = Field(default=0,ge=0,le=1000000)
    new_connections: int = Field(default=0,ge=0,le=1000000)
    short_lived: int = Field(default=0,ge=0,le=1000000)
    owners: int = Field(default=0,ge=0,le=1000000)
    top_processes: list[ProcessCount] = Field(default_factory=list,max_length=5)
    request_id: str = Field(default="",max_length=80)
    process_id: int = Field(default=0,ge=0)
    threads: int = Field(default=0,ge=0)
    destinations: int = Field(default=0,ge=0,le=1000000)
    ports: int = Field(default=0,ge=0,le=65536)
    processes: int = Field(default=0,ge=0,le=1000000)
    started: int = Field(default=0,ge=0,le=1000000)
    sent: int = Field(default=0,ge=0,le=10**15)
    received: int = Field(default=0,ge=0,le=10**15)
    security_log: bool = False
    defender_log: bool = False
    channel: str = Field(default="", max_length=24)
    event_id: int = Field(default=0, ge=0, le=65535)
    event_category: str = Field(default="", max_length=32)
    synthetic: bool = False
    channel_status: dict[str, str] = Field(default_factory=dict, max_length=8)
    last_collection_ts: float = Field(default=0, ge=0)
    collected_events: int = Field(default=0, ge=0, le=10**9)
    flow_features: dict[str,float] = Field(default_factory=dict,max_length=15)
    host_telemetry: dict | None = Field(default=None)

    @field_validator("host_telemetry")
    @classmethod
    def _validate_host_telemetry(cls, value):
        if value is None:
            return None
        import host_telemetry as _ht
        return _ht.validate_host_telemetry(value, max_bytes=_ht.DEFAULT_MAX_PAYLOAD_BYTES)

    @field_validator("channel_status")
    @classmethod
    def _validate_channel_status(cls, value):
        import windows_diagnostics
        allowed_keys = set(windows_diagnostics.DEFAULT_CHANNELS.keys())
        cleaned = {}
        for k, v in (value or {}).items():
            key = str(k).strip().lower()
            val = str(v).strip().upper()
            if key not in allowed_keys or val not in windows_diagnostics.ALL_STATUSES:
                raise ValueError("Invalid channel_status entry")
            cleaned[key] = val
        return cleaned

    @field_validator("channel")
    @classmethod
    def _validate_channel(cls, value):
        if not value:
            return ""
        import windows_diagnostics
        key = value.strip().lower()
        if key not in windows_diagnostics.DEFAULT_CHANNELS:
            raise ValueError("Invalid channel")
        return key

    @field_validator("event_category")
    @classmethod
    def _validate_event_category(cls, value):
        if not value:
            return ""
        import windows_events
        cat = value.strip().lower()
        if cat not in windows_events.VALID_CATEGORIES:
            raise ValueError("Invalid event_category")
        return cat

class Event(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    external: str = Field(min_length=1, max_length=100)
    actor: str = Field(pattern=r"^[A-Za-z0-9_@.-]{1,100}$")
    ts: AwareDatetime
    kind: Literal["login_failed", "login_success", "privilege_change", "download", "access", "logout","snapshot","flow","defender_alert","token_change"]
    context: Context = Field(default_factory=Context)
    ip: IPvAnyAddress
    size: int = Field(default=0, ge=0, le=2147483647)
    target: str = Field(default="", max_length=180)
    authorized: bool = True
    sensitive: bool = False

def stored_context(context):
    # Detector output is server-owned. External Context still forbids this field.
    raw = dict(context or {})
    result = raw.pop("detection", None)
    normalized = Context.model_validate(raw).model_dump()
    if result is not None:
        normalized["detection"] = result
    return normalized


def _validate_host_telemetry_binding(data: Event, expected_device: str | None = None):
    """Ensure context.host_telemetry is only present on authorized host snapshot events with matching identity."""
    ht = data.context.host_telemetry
    if ht is None:
        return
    if data.kind != "snapshot" or data.context.layer != "host":
        raise HTTPException(422, "host_telemetry is only valid for host snapshot events")
    ht_dev = ht.get("device_id")
    if data.context.device and ht_dev != data.context.device:
        raise HTTPException(422, "host_telemetry device_id does not match context.device")
    if expected_device and ht_dev != expected_device:
        raise HTTPException(422, "host_telemetry device_id does not match authenticated device")
    if bool(ht.get("synthetic", False)) != bool(data.context.synthetic):
        raise HTTPException(422, "host_telemetry synthetic flag does not match context.synthetic")


def enqueue(c, data, source, enforce_backpressure=False, *, detection=None):
    _validate_host_telemetry_binding(data)
    if data.context.flow_features:
        from pathlib import Path
        if hosted or not Path("flow.joblib").exists():
            raise HTTPException(503,"Flow model unavailable")
        from benchmark import FIELDS
        from detector import flow_bundle
        if (data.kind!="flow" or not set(flow_bundle()[3]).issubset(data.context.flow_features)
                or not set(data.context.flow_features).issubset(FIELDS)
                or any(not 0<=v<=1e25 for v in data.context.flow_features.values())):
            raise HTTPException(422,"Expected nonnegative UNSW values for "+", ".join(flow_bundle()[3]))
    if data.ts.timestamp() > now()+60:
        raise HTTPException(422, "Time too far in future")
    values = data.model_dump()
    if detection is not None:
        values["context"]["detection"] = detection
    values.update(source=source, ts=data.ts.timestamp(), ip=str(data.ip), actor=data.actor.lower(),
                  authorized=int(data.authorized), sensitive=int(data.sensitive))
    if enforce_backpressure:
        existing = c.execute(select(events).where(events.c.source == source,
                                                   events.c.external == data.external)).first()
        if existing:
            if any((stored_context(existing.context) if k=="context"
                    else getattr(existing,k)) != v for k,v in values.items()):
                raise HTTPException(409, "Event ID reused with different data")
            return {"id": existing.id, "duplicate": True}
        pending = c.scalar(select(func.count()).select_from(jobs).where(jobs.c.attempts < 5)) or 0
        if pending >= MAX_PENDING_JOBS:
            raise HTTPException(503, "Queue temporarily full", headers={"Retry-After": "10"})
    key = uid()
    try:
        with c.begin_nested():
            c.execute(events.insert().values(id=key, **values))
            c.execute(jobs.insert().values(event=key))
    except IntegrityError:
        existing = c.execute(select(events).where(events.c.source == source,
                                                   events.c.external == data.external)).first()
        if not existing:
            raise
        if any((stored_context(existing.context) if k=="context"
                else getattr(existing,k)) != v for k,v in values.items()):
            raise HTTPException(409, "Event ID reused with different data")
        return {"id": existing.id, "duplicate": True}
    return {"id": key, "duplicate": False}

WindowsBatch = TypeAdapter(list[Event])

class PairingConfirm(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    pairing_code: str = Field(min_length=16, max_length=128)
    device_id: str = Field(pattern=r"^[a-f0-9]{12,64}$")
    label: str = Field(default="Windows PC", min_length=1, max_length=64)
    bridge_token: str = Field(min_length=32, max_length=128)
    paired_origin: str = Field(default="", max_length=128)

class DeviceRotate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    bridge_token: str = Field(min_length=32, max_length=128)

class DeviceTelemetry(BaseModel):
    model_config = ConfigDict(extra="forbid")
    pending_count: int = Field(default=0, ge=0, le=1000000)
    retry_count: int = Field(default=0, ge=0, le=1000000)
    failed_count: int = Field(default=0, ge=0, le=1000000)
    queue_capacity: int = Field(default=0, ge=0, le=1000000)
    security_log: bool = False
    defender_log: bool = False
    channel_status: dict[str, str] = Field(default_factory=dict, max_length=8)
    in_event_log_readers: bool | None = None
    last_collection_ts: float | None = Field(default=None, ge=0)
    collected_events: int | None = Field(default=None, ge=0, le=10**9)
    host_telemetry: dict | None = Field(default=None)

    @field_validator("host_telemetry")
    @classmethod
    def _validate_status_host_telemetry(cls, value):
        if value is None:
            return None
        import host_telemetry as _ht
        return _ht.validate_host_telemetry(value, max_bytes=_ht.DEFAULT_MAX_PAYLOAD_BYTES)

    @field_validator("channel_status")
    @classmethod
    def _validate_status_channels(cls, value):
        import windows_diagnostics
        allowed_keys = set(windows_diagnostics.DEFAULT_CHANNELS.keys())
        cleaned = {}
        for k, v in (value or {}).items():
            key = str(k).strip().lower()
            val = str(v).strip().upper()
            if key not in allowed_keys or val not in windows_diagnostics.ALL_STATUSES:
                raise ValueError("Invalid channel_status entry")
            cleaned[key] = val
        return cleaned

_device_telemetry_cache = {}
_device_telemetry_lock = threading.Lock()
_behaviour_extractor = None
_behaviour_baselines = None
_behaviour_results = {}
_behaviour_cooldowns = {}


def _get_behaviour_engines():
    global _behaviour_extractor, _behaviour_baselines
    if _behaviour_extractor is None or _behaviour_baselines is None:
        import host_features
        import host_baseline
        _behaviour_extractor = host_features.HostFeatureExtractor(max_history=300)
        _behaviour_baselines = host_baseline.BaselineStore(
            min_samples=12, min_duration_seconds=3600.0, stale_after_seconds=86400.0
        )
    return _behaviour_extractor, _behaviour_baselines


def _record_host_behaviour(device_id: str, host_tel: dict, conn=None):
    """Ingest host_telemetry_v1 atomically using device_baselines as authoritative state.

    Scores BEFORE updating baseline; skips duplicates and delayed observations.
    """
    import host_anomaly
    import host_baseline
    import host_telemetry as _ht
    if not isinstance(host_tel, dict):
        return None
    try:
        obs_ts = _ht.parse_utc_timestamp(host_tel["ts"]).timestamp()
    except (KeyError, ValueError):
        return None
    is_syn = bool(host_tel.get("synthetic", False))
    with _device_telemetry_lock:
        ext, store = _get_behaviour_engines()
        ext.ingest(host_tel)
        beh = ext.extract(device_id, window_seconds=300, now_ts=obs_ts)
        if conn is not None:
            lock(conn, f"behaviour:{device_id}")
            base, _prev_assess, cd, last_obs = host_baseline.load_device_state_db(
                conn, device_baselines, device_id,
                min_samples=12, min_duration_seconds=3600.0, stale_after_seconds=86400.0,
            )
            if last_obs is not None and obs_ts <= float(last_obs):
                return _prev_assess
        else:
            base = store.get(device_id)
            cd = _behaviour_cooldowns.setdefault(device_id, {})
        assessment = host_anomaly.evaluate_host_behaviour(
            beh, base, health=host_tel.get("health"), now_ts=obs_ts,
            cooldown_state=cd, update_baseline=True, synthetic=is_syn,
        )
        if conn is not None:
            host_baseline.save_device_state_db(conn, device_baselines, device_id, base, assessment, cd, obs_ts)
        _behaviour_results[device_id] = assessment
        return assessment

def _merge_device_telemetry(device_id, st: DeviceTelemetry):
    fields = st.model_fields_set
    with _device_telemetry_lock:
        cur = dict(_device_telemetry_cache.get(device_id) or {})
        merged_ch = dict(cur.get("channel_status") or {})
        if "channel_status" in fields and st.channel_status:
            merged_ch.update(st.channel_status)
        if merged_ch:
            cur["channel_status"] = merged_ch
        if "in_event_log_readers" in fields and st.in_event_log_readers is not None:
            cur["in_event_log_readers"] = bool(st.in_event_log_readers)
        if "last_collection_ts" in fields and st.last_collection_ts is not None:
            cur["last_collection_ts"] = float(st.last_collection_ts)
        if "collected_events" in fields and st.collected_events is not None:
            cur["collected_events"] = int(st.collected_events)
        if "host_telemetry" in fields and st.host_telemetry is not None:
            import host_telemetry as _ht
            try:
                new_ts = _ht.parse_utc_timestamp(st.host_telemetry["ts"]).timestamp()
            except (KeyError, ValueError):
                new_ts = None
            prev_ht = cur.get("host_telemetry")
            prev_ts = None
            if isinstance(prev_ht, dict) and prev_ht.get("ts"):
                try:
                    prev_ts = _ht.parse_utc_timestamp(prev_ht["ts"]).timestamp()
                except ValueError:
                    prev_ts = None
            # Reject delayed older observations from overwriting newer host telemetry
            if new_ts is not None and (prev_ts is None or new_ts >= prev_ts):
                cur["host_telemetry"] = st.host_telemetry
        if "security_log" in fields:
            cur["security_log"] = bool(st.security_log)
        elif "security" in merged_ch:
            import windows_diagnostics
            cur["security_log"] = merged_ch["security"] in windows_diagnostics.HEALTHY_STATUSES
        if "defender_log" in fields:
            cur["defender_log"] = bool(st.defender_log)
        elif "defender" in merged_ch:
            import windows_diagnostics
            cur["defender_log"] = merged_ch["defender"] in windows_diagnostics.HEALTHY_STATUSES
        _device_telemetry_cache[device_id] = cur
        return dict(cur)

def _load_device_telemetry_with_fallback(c, dev_row):
    import windows_diagnostics
    dev_id = dev_row["id"]
    with _device_telemetry_lock:
        cached = dict(_device_telemetry_cache.get(dev_id) or {})
    ch_status = dict(cached.get("channel_status") or {})
    last_coll = cached.get("last_collection_ts")
    collected_cnt = cached.get("collected_events")
    host_tel = cached.get("host_telemetry")
    if not ch_status or last_coll is None or collected_cnt is None or host_tel is None:
        snaps = c.execute(
            select(events.c.context, events.c.ts)
            .where(events.c.source == "windows", events.c.kind == "snapshot", events.c.actor == f"host.{dev_id}")
            .order_by(events.c.ts.desc())
            .limit(20)
        ).all()
        for snap in snaps:
            if not isinstance(snap.context, dict):
                continue
            sctx = snap.context
            if not ch_status and isinstance(sctx.get("channel_status"), dict) and sctx["channel_status"]:
                ch_status = {
                    str(k).lower(): str(v).upper()
                    for k, v in sctx["channel_status"].items()
                    if str(k).lower() in windows_diagnostics.DEFAULT_CHANNELS
                    and str(v).upper() in windows_diagnostics.ALL_STATUSES
                }
            if last_coll is None and sctx.get("last_collection_ts"):
                last_coll = float(sctx["last_collection_ts"])
            elif last_coll is None and snap.ts:
                last_coll = float(snap.ts)
            if collected_cnt is None and sctx.get("collected_events") is not None:
                collected_cnt = int(sctx["collected_events"])
            if host_tel is None and isinstance(sctx.get("host_telemetry"), dict):
                host_tel = sctx["host_telemetry"]
            if ch_status and last_coll is not None and collected_cnt is not None and host_tel is not None:
                break
    sec_bool = cached.get("security_log", bool(dev_row["security_log"]))
    dfd_bool = cached.get("defender_log", bool(dev_row["defender_log"]))
    if "security" not in ch_status and sec_bool:
        ch_status["security"] = windows_diagnostics.AVAILABLE
    if "defender" not in ch_status and dfd_bool:
        ch_status["defender"] = windows_diagnostics.AVAILABLE
    result = {
        "channel_status": ch_status,
        "in_event_log_readers": cached.get("in_event_log_readers"),
        "last_collection_ts": last_coll,
        "collected_events": int(collected_cnt or 0),
        "security_log": sec_bool,
        "defender_log": dfd_bool,
        "monitoring_coverage": windows_diagnostics.compute_monitoring_coverage(ch_status),
    }
    if host_tel is not None:
        result["host_telemetry"] = host_tel
    return result

class WindowsEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    device_id: str = Field(pattern=r"^[a-f0-9]{12,64}$")
    bridge_token: str = Field(min_length=32, max_length=128)
    status: DeviceTelemetry = Field(default_factory=DeviceTelemetry)
    events: list[Event] = Field(default_factory=list)

def _resolve_paired_origin(requested_origin, request: Request):
    candidate = (requested_origin or request.headers.get("origin") or "").strip()
    if not candidate:
        candidate = f"{request.url.scheme}://{request.url.netloc}"
    if candidate not in TRUSTED_ORIGINS:
        raise HTTPException(403, "Untrusted origin")
    return candidate

@app.post("/api/devices/pairing")
def create_pairing(who=Depends(admin_csrf)):
    consume_limit("pairing", who, RATE_PAIRING_LIMIT, 300, "/api/devices/pairing", who)
    stamp = now()
    code = secrets.token_urlsafe(18)
    expires = stamp + BRIDGE_PAIRING_TTL
    pairing_id = uid()
    with engine.begin() as c:
        c.execute(delete(device_pairings).where(device_pairings.c.expires_ts <= stamp))
        c.execute(device_pairings.insert().values(
            id=pairing_id, code_hash=digest(code), created_by=who,
            created_ts=stamp, expires_ts=expires, used_ts=None, device_id=None,
        ))
        log(c, who, "pairing_created", pairing_id, f"ttl={BRIDGE_PAIRING_TTL}s")
    return {
        "pairing_id": pairing_id,
        "pairing_code": code,
        "expires_at": expires,
        "bridge_port": BRIDGE_PORT,
    }

@app.get("/api/monitor-key")
def monitor_key():
    """Public verification key for a collector launched with a trusted HTTPS origin."""
    return {"public_key": RECEIPT_PUBLIC_KEY_HEX}


@app.post("/api/devices/auto")
async def authorize_collector(request: Request, who=Depends(admin_csrf)):
    origin = _resolve_paired_origin(None, request)
    body = await read_json_limited(request, MAX_BODY_BYTES_DEFAULT, "/api/devices/auto", who)
    nonce = body.get("challenge") if isinstance(body, dict) else None
    if not isinstance(nonce, str) or not re.fullmatch(r"[a-f0-9]{64}", nonce):
        raise HTTPException(422, "Invalid collector challenge")
    proof = _RECEIPT_PRIVATE_KEY.sign(f"sentinel-monitor-v1|{origin}|{nonce}".encode()).hex()
    return {**await asyncio.to_thread(create_pairing, who), "proof": proof}


@app.post("/api/devices/confirm")
async def confirm_pairing(request: Request, who=Depends(admin_csrf)):
    consume_limit("pairing", who, RATE_PAIRING_LIMIT, 300, "/api/devices/confirm", who)
    payload = await read_json_limited(request, MAX_BODY_BYTES_DEFAULT, "/api/devices/confirm", who)
    try:
        data = PairingConfirm.model_validate(payload)
    except ValidationError as exc:
        raise RequestValidationError(exc.errors())
    origin = _resolve_paired_origin(data.paired_origin, request)
    stamp = now()
    sess_exp = stamp + BRIDGE_SESSION_TTL
    with engine.begin() as c:
        consumed = c.execute(
            update(device_pairings)
            .where(
                device_pairings.c.code_hash == digest(data.pairing_code),
                device_pairings.c.used_ts.is_(None),
                device_pairings.c.expires_ts > stamp,
            )
            .values(used_ts=stamp, device_id=data.device_id)
        ).rowcount
        if not consumed:
            raise HTTPException(409, "Pairing code invalid, expired, or already used")
        existing = c.execute(select(devices).where(devices.c.id == data.device_id).with_for_update()).first()
        if existing:
            kv = int(existing.key_version) + 1
            c.execute(update(devices).where(devices.c.id == data.device_id).values(
                label=data.label, status="paired", key_version=kv,
                paired_by=who, paired_origin=origin, paired_ts=stamp,
                last_seen_ts=stamp, token_hash=digest(data.bridge_token),
                session_expires_ts=sess_exp,
            ))
        else:
            kv = 1
            c.execute(devices.insert().values(
                id=data.device_id, label=data.label, status="paired", key_version=kv,
                paired_by=who, paired_origin=origin, paired_ts=stamp,
                last_seen_ts=stamp, last_sync_ts=None,
                pending_count=0, retry_count=0, failed_count=0, queue_capacity=0,
                security_log=0, defender_log=0,
                token_hash=digest(data.bridge_token), session_expires_ts=sess_exp,
            ))
        log(c, who, "device_paired", data.device_id, f"kv={kv}")
    return {
        "device_id": data.device_id,
        "key_version": kv,
        "receipt_public_key": RECEIPT_PUBLIC_KEY_HEX,
        "receipt_key_fingerprint": RECEIPT_KEY_FINGERPRINT,
        "paired_origin": origin,
        "session_expires_at": sess_exp,
    }

@app.post("/api/devices/{device_id}/rotate")
async def rotate_device(device_id: str, request: Request, who=Depends(admin_csrf)):
    consume_limit("pairing", who, RATE_PAIRING_LIMIT, 300, "/api/devices/{id}/rotate", who)
    payload = await read_json_limited(request, MAX_BODY_BYTES_DEFAULT, "/api/devices/{id}/rotate", who)
    try:
        data = DeviceRotate.model_validate(payload)
    except ValidationError as exc:
        raise RequestValidationError(exc.errors())
    stamp = now()
    sess_exp = stamp + BRIDGE_SESSION_TTL
    with engine.begin() as c:
        row = c.execute(select(devices).where(devices.c.id == device_id).with_for_update()).first()
        if not row:
            raise HTTPException(404, "Device not found")
        if row.status != "paired":
            raise HTTPException(409, "Device is not paired")
        kv = int(row.key_version) + 1
        c.execute(update(devices).where(devices.c.id == device_id).values(
            key_version=kv, token_hash=digest(data.bridge_token),
            session_expires_ts=sess_exp, last_seen_ts=stamp,
        ))
        log(c, who, "device_rotated", device_id, f"kv={kv}")
    return {
        "device_id": device_id,
        "key_version": kv,
        "receipt_public_key": RECEIPT_PUBLIC_KEY_HEX,
        "receipt_key_fingerprint": RECEIPT_KEY_FINGERPRINT,
        "paired_origin": row.paired_origin,
        "session_expires_at": sess_exp,
    }

@app.post("/api/devices/{device_id}/revoke")
def revoke_device_session(device_id: str, who=Depends(admin_csrf)):
    consume_limit("devices", who, RATE_DEVICES_LIMIT, 60, "/api/devices/{id}/revoke", who)
    with engine.begin() as c:
        row = c.execute(select(devices).where(devices.c.id == device_id).with_for_update()).first()
        if not row:
            raise HTTPException(404, "Device not found")
        c.execute(update(devices).where(devices.c.id == device_id).values(
            token_hash=None, session_expires_ts=None,
        ))
        log(c, who, "device_session_revoked", device_id)
    return {"ok": True}

@app.post("/api/devices/{device_id}/unpair")
def unpair_device(device_id: str, who=Depends(admin_csrf)):
    consume_limit("devices", who, RATE_DEVICES_LIMIT, 60, "/api/devices/{id}/unpair", who)
    with engine.begin() as c:
        row = c.execute(select(devices).where(devices.c.id == device_id).with_for_update()).first()
        if not row:
            raise HTTPException(404, "Device not found")
        kv = int(row.key_version) + 1
        c.execute(update(devices).where(devices.c.id == device_id).values(
            status="unpaired", key_version=kv, token_hash=None, session_expires_ts=None,
        ))
        log(c, who, "device_unpaired", device_id, f"kv={kv}")
    return {"ok": True}

@app.get("/api/devices")
def list_devices(request: Request, who=Depends(user)):
    import windows_diagnostics
    ip = client_ip(request)
    consume_limit("devices", f"{who}:{ip}", RATE_DEVICES_LIMIT, 60, "/api/devices", f"{who}:{ip}")
    stamp = now()
    with engine.connect() as c:
        items = []
        guidance_out = []
        for r in c.execute(select(devices).order_by(devices.c.paired_ts.desc()).limit(50)).mappings():
            session_active = bool(r["token_hash"] and r["session_expires_ts"] and r["session_expires_ts"] > stamp)
            tel = _load_device_telemetry_with_fallback(c, r)
            entry = {
                "id": r["id"],
                "label": r["label"],
                "status": r["status"],
                "session_active": session_active,
                "last_seen_ts": r["last_seen_ts"],
                "last_sync_ts": r["last_sync_ts"],
                "last_collection_ts": tel["last_collection_ts"],
                "collected_events": tel["collected_events"],
                "pending_count": r["pending_count"],
                "retry_count": r["retry_count"],
                "failed_count": r["failed_count"],
                "queue_capacity": r["queue_capacity"],
                "security_log": tel["security_log"],
                "defender_log": tel["defender_log"],
                "channel_status": tel["channel_status"],
                "monitoring_coverage": tel["monitoring_coverage"],
                "paired_ts": r["paired_ts"],
            }
            if "host_telemetry" in tel:
                entry["host_telemetry"] = tel["host_telemetry"]
            if who != "viewer":
                entry["key_version"] = r["key_version"]
                entry["paired_by"] = r["paired_by"]
                entry["paired_origin"] = r["paired_origin"]
                entry["session_expires_at"] = r["session_expires_ts"]
            if who == "admin":
                entry["in_event_log_readers"] = tel["in_event_log_readers"]
                if not guidance_out:
                    guidance_out = windows_diagnostics.build_permission_guidance(
                        tel["channel_status"], tel["in_event_log_readers"]
                    )
            items.append(entry)
        history = rows(c, select(delivery_receipts).order_by(delivery_receipts.c.ts.desc()).limit(50)) if who != "viewer" else []
    payload = {
        "bridge_port": BRIDGE_PORT,
        "receipt_key_fingerprint": RECEIPT_KEY_FINGERPRINT if who != "viewer" else None,
        "devices": items,
        "delivery_history": history,
    }
    if who == "admin":
        payload["permission_guidance"] = guidance_out
    return payload

@app.get("/api/devices/{device_id}/behaviour")
def device_behaviour(device_id: str, request: Request, window: int = 300, who=Depends(user)):
    import host_anomaly
    import host_baseline
    ip = client_ip(request)
    consume_limit("devices", f"{who}:{ip}", RATE_DEVICES_LIMIT, 60, "/api/devices/behaviour", f"{who}:{ip}")
    if not re.fullmatch(r"^[a-f0-9]{12,64}$", device_id or ""):
        raise HTTPException(422, "Invalid device_id")
    if window not in (10, 60, 300, 900, 3600):
        raise HTTPException(422, "Unsupported window")
    stamp = now()
    with engine.connect() as c:
        dev = c.execute(select(devices.c.id).where(devices.c.id == device_id)).first()
        if not dev:
            raise HTTPException(404, "Device not found")
        db_base, db_assess, _cd, db_last_obs = host_baseline.load_device_state_db(
            c, device_baselines, device_id,
            min_samples=12, min_duration_seconds=3600.0, stale_after_seconds=86400.0,
        )
    with _device_telemetry_lock:
        ext, store = _get_behaviour_engines()
        if db_last_obs is not None:
            base_summary = db_base.summary(now_ts=stamp)
            assessment = dict(db_assess) if isinstance(db_assess, dict) else None
            last_obs = db_last_obs
        else:
            base_summary = store.get(device_id).summary(now_ts=stamp)
            raw_a = _behaviour_results.get(device_id)
            assessment = dict(raw_a) if isinstance(raw_a, dict) else None
            last_obs = None
        feats = ext.extract(device_id, window_seconds=window, now_ts=stamp)
    # Read-only risk decay computation (never mutates DB or baseline state)
    current_risk = 0.0
    if assessment is not None:
        raw_score = float(assessment.get("risk_score", 0))
        elapsed = (stamp - float(last_obs)) if (last_obs is not None and stamp > float(last_obs)) else 0.0
        current_risk = host_anomaly.decay_risk(raw_score, elapsed, half_life_seconds=300.0)
        assessment["decayed_risk_score"] = current_risk
    return {
        "device_id": device_id,
        "current_risk_score": current_risk,
        "baseline": base_summary,
        "assessment": assessment,
        "behaviour": feats,
    }


@app.post("/api/http/score")
async def http_score(request: Request, x_source_key: str = Header(""), _=Depends(source_auth)):
    from detection_input import inspect_async
    path = "/api/http/score"
    ref = f"{_anon_ref('source',x_source_key)}:{client_ip(request)}"
    consume_limit("events",ref,RATE_EVENTS_LIMIT,RATE_EVENTS_WINDOW,path,ref)
    payload = await read_json_limited(request, MAX_BODY_BYTES_EVENT, path, ref)
    return await inspect_async(payload)


@app.post("/api/events", status_code=202)
async def ingest(request: Request, x_source_key: str = Header(""), _=Depends(source_auth)):
    ip = client_ip(request)
    src_ref = _anon_ref("source", x_source_key)
    consume_limit("events", f"{src_ref}:{ip}", RATE_EVENTS_LIMIT, RATE_EVENTS_WINDOW, "/api/events", f"{src_ref}:{ip}")
    payload = await read_json_limited(request, MAX_BODY_BYTES_EVENT, "/api/events", f"{src_ref}:{ip}")
    sample = payload.pop("sample", None) if isinstance(payload, dict) else None
    try:
        data = Event.model_validate(payload)
    except ValidationError as exc:
        raise RequestValidationError(exc.errors())
    detection = None
    if sample is not None:
        from detection_input import inspect_async
        if data.context.client=="sentinel-windows" or data.kind not in ("access", "flow"):
            raise HTTPException(422, "Samples require gateway access or flow events")
        detection = await inspect_async(sample)
        if (data.kind=="flow") != (detection["model"]=="infiltration9"):
            raise HTTPException(422, "Sample does not match event kind")
    try:
        with engine.begin() as c:
            res = enqueue(c, data, "windows" if data.context.client=="sentinel-windows" else "gateway",
                          enforce_backpressure=True, detection=detection)
            if not res.get("duplicate") and data.context.host_telemetry is not None:
                _record_host_behaviour(data.context.device, data.context.host_telemetry, conn=c)
            return res
    except HTTPException as exc:
        if exc.status_code == 503 and exc.detail == "Queue temporarily full":
            _log_rejection("/api/events", "backpressure", f"{src_ref}:{ip}", "queue_full", 10)
        raise

@app.post("/api/windows", status_code=202)
async def windows(request: Request, who=Depends(admin_csrf)):
    ip = client_ip(request)
    key = f"{who}:{ip}"
    consume_limit("windows", key, RATE_WINDOWS_LIMIT, RATE_WINDOWS_WINDOW, "/api/windows", key)
    payload = await read_json_limited(request, MAX_BODY_BYTES_WINDOWS, "/api/windows", key)
    layers = {"snapshot":"host","flow":"network","login_failed":"host",
              "login_success":"host","access":"host","privilege_change":"host","defender_alert":"host"}
    if isinstance(payload, dict):
        try:
            env = WindowsEnvelope.model_validate(payload)
        except ValidationError as exc:
            raise RequestValidationError(exc.errors())
        if len(env.events) > MAX_WINDOWS_BATCH:
            raise HTTPException(422, "Invalid batch size")
        stamp = now()
        receipt_ts = int(stamp)
        accepted_ids = []
        duplicate_ids = []
        rejected = []
        try:
            with engine.begin() as c:
                dev = c.execute(select(devices).where(devices.c.id == env.device_id).with_for_update()).first()
                if not dev or dev.status != "paired":
                    raise HTTPException(403, "Device not paired")
                if not dev.token_hash or not dev.session_expires_ts or dev.session_expires_ts <= stamp:
                    raise HTTPException(401, "Bridge session expired")
                if not secrets.compare_digest(digest(env.bridge_token).encode(), dev.token_hash.encode()):
                    raise HTTPException(403, "Invalid bridge session")
                for item in env.events:
                    ctx = item.context
                    if (ctx.client != "sentinel-windows" or ctx.device != env.device_id
                            or item.actor != "host." + env.device_id or layers.get(item.kind) != ctx.layer
                            or ctx.flow_features):
                        rejected.append({"external": item.external, "status": 422, "detail": "Invalid Windows telemetry"})
                        continue
                    try:
                        _validate_host_telemetry_binding(item, expected_device=env.device_id)
                        with c.begin_nested():
                            res = enqueue(c, item, "windows", enforce_backpressure=True)
                    except HTTPException as exc:
                        if exc.status_code == 503 and exc.detail == "Queue temporarily full":
                            _log_rejection("/api/windows", "backpressure", key, "queue_full", 10)
                            raise
                        rejected.append({"external": item.external, "status": exc.status_code, "detail": str(exc.detail)})
                        continue
                    accepted_ids.append(item.external)
                    if res.get("duplicate"):
                        duplicate_ids.append(item.external)
                st = env.status
                # Enforce device identity match on status-level host_telemetry too
                if st.host_telemetry is not None and st.host_telemetry.get("device_id") != env.device_id:
                    raise HTTPException(422, "Status host_telemetry device_id does not match authenticated device")
                merged = _merge_device_telemetry(env.device_id, st)
                # Also update latest host_telemetry cache + authoritative DB baseline from newest accepted non-duplicate snapshots
                dup_set = set(duplicate_ids)
                recorded_from_events = False
                for item in env.events:
                    if item.external in accepted_ids and item.context.host_telemetry is not None:
                        snap_st = DeviceTelemetry(host_telemetry=item.context.host_telemetry)
                        _merge_device_telemetry(env.device_id, snap_st)
                        if item.external not in dup_set:
                            _record_host_behaviour(env.device_id, item.context.host_telemetry, conn=c)
                            recorded_from_events = True
                if st.host_telemetry is not None and not recorded_from_events:
                    _record_host_behaviour(env.device_id, st.host_telemetry, conn=c)
                st_fields = st.model_fields_set
                updates = dict(last_seen_ts=stamp)
                for col in ("pending_count", "retry_count", "failed_count", "queue_capacity"):
                    if col in st_fields:
                        updates[col] = getattr(st, col)
                if "security_log" in merged:
                    updates["security_log"] = int(merged["security_log"])
                if "defender_log" in merged:
                    updates["defender_log"] = int(merged["defender_log"])
                if accepted_ids:
                    updates["last_sync_ts"] = stamp
                c.execute(update(devices).where(devices.c.id == env.device_id).values(**updates))
                batch_status = "accepted" if not rejected else ("partial" if accepted_ids else "rejected")
                if env.events:
                    c.execute(delivery_receipts.insert().values(
                        device_id=env.device_id, ts=stamp,
                        accepted_count=len(accepted_ids), duplicate_count=len(duplicate_ids),
                        failed_count=len(rejected), status=batch_status,
                    ))
                receipt = _sign_receipt(
                    env.device_id,
                    dev.paired_origin,
                    accepted_ids,
                    rejected,
                    receipt_ts,
                    int(dev.key_version),
                ) if (accepted_ids or rejected) else None
        except HTTPException:
            raise
        return {
            "accepted": len(accepted_ids),
            "accepted_ids": accepted_ids,
            "duplicate_ids": duplicate_ids,
            "rejected": rejected,
            "receipt": receipt,
        }
    try:
        batch = WindowsBatch.validate_python(payload)
    except ValidationError as exc:
        raise RequestValidationError(exc.errors())
    if not 1 <= len(batch) <= MAX_WINDOWS_BATCH:
        raise HTTPException(422,"Invalid batch size")
    try:
        with engine.begin() as c:
            for item in batch:
                ctx = item.context
                if (ctx.client != "sentinel-windows" or not ctx.device or
                        item.actor != "host."+ctx.device or layers.get(item.kind) != ctx.layer
                        or ctx.flow_features):
                    raise HTTPException(422,"Expected Windows telemetry")
                enqueue(c, item, "windows", enforce_backpressure=True)
    except HTTPException as exc:
        if exc.status_code == 503 and exc.detail == "Queue temporarily full":
            _log_rejection("/api/windows", "backpressure", key, "queue_full", 10)
        raise
    return {"accepted":len(batch)}

def observe(c, actor, kind, path, sid="", ip="127.0.0.1"):
    enqueue(c,Event(external=uid(),actor=actor,ts=datetime.now(timezone.utc),kind=kind,
        target=path,ip=ip,context=Context(layer="application" if path in ("/login","/logout") else "api",
        client="sentinel",token_fingerprint=digest(sid) if sid else "",
        method="GET" if path.startswith("/incidents") else "POST",
        status=401 if kind=="login_failed" else 200)), "console")

def replay(c):
    names = ["mira", "kai", "dana", "noor", "jay", "ravi", "leah", "sam", "aria", "omar"]
    prefix = uid()[:5]
    start = now()-120
    for i, name in enumerate(names):
        kinds = [["login_success", "privilege_change", "download"], ["access"],
                 ["login_failed"]*5+["login_success"], ["download"], ["access"]][i%5]
        for j, kind in enumerate(kinds):
            enqueue(c, Event(external=uid(), actor=name+"."+prefix, kind=kind,
                    ip=f"192.0.2.{i+1}", ts=datetime.fromtimestamp(start-i*1780+j*10, timezone.utc),
                    target="finance/export.csv" if kind in ("access","download") else "portal",
                    authorized=i%5 != 1, sensitive=i%5 == 4,
                    size=140000000 if i%5 == 3 else 0), "demo")

@app.post("/api/replay")
def replay_demo(who=Depends(admin_csrf)):
    if not demo:
        raise HTTPException(404)
    consume_limit("replay", who, RATE_REPLAY_LIMIT, 60, "/api/replay", who)
    with engine.begin() as c:
        replay(c)
        log(c, who, "replay", "demo")
    return {"ok": True}

def rows(c, query):
    return [dict(r) for r in c.execute(query).mappings()]

@app.get("/api/dashboard")
def dashboard(request: Request, who=Depends(user), sid: str = Cookie(""), hours: int = 6):
    ip = client_ip(request)
    consume_limit("dashboard", f"{who}:{ip}", RATE_DASHBOARD_LIMIT, 60, "/api/dashboard", f"{who}:{ip}")
    if hours not in (1, 6, 24):
        raise HTTPException(422, "Choose 1, 6 or 24 hours")
    with engine.connect() as c:
        stamp = now()
        width = hours * 150
        start = stamp - 24 * width
        bucket = func.floor((events.c.ts-start)/width)
        counts = [0]*24
        for i, n in c.execute(select(bucket, func.count()).where(
                events.c.ts.between(start, stamp)).group_by(bucket)):
            counts[max(0, min(23, int(i)))] = n
        stream = [_redact_event(item, who) for item in rows(c, select(
            events.c.id, events.c.actor, events.c.kind, events.c.ts, events.c.score,
            events.c.source, events.c.target, events.c.ip, events.c.context, events.c.session)
            .order_by(events.c.ts.desc()).limit(MAX_DASHBOARD_STREAM))]
        hb_rows = c.execute(
            select(heartbeat.c.id, heartbeat.c.ts).order_by(heartbeat.c.ts.desc()).limit(20)
        ).all()
        active_w = sum(1 for r in hb_rows if (stamp - r.ts) < WORKER_STALE_SECONDS)
        stale_w = len(hb_rows) - active_w
        worker_summary = {"active": active_w, "stale": stale_w}
        job_counts = c.execute(select(
            func.coalesce(func.sum(case((jobs.c.attempts < 5, 1), else_=0)), 0),
            func.coalesce(func.sum(case((jobs.c.attempts >= 5, 1), else_=0)), 0),
        ).select_from(jobs)).one()
        return dict(role=who, csrf=_session_csrf(sid), demo=demo, clock=stamp, hours=hours, counts=counts,
                    sensors=rows(c,select(events.c.ts,events.c.kind,events.c.context,events.c.features)
                        .where(events.c.source=="windows",events.c.kind.in_(["flow","snapshot"]))
                        .order_by(events.c.ts.desc()).limit(MAX_DASHBOARD_SENSORS)),
                    sessions=rows(c,select(events.c.session,func.min(events.c.ts).label("start"),
                        func.max(events.c.ts).label("end"),func.count().label("count"),
                        func.max(events.c.score).label("risk")).where(events.c.session.is_not(None))
                        .group_by(events.c.session).order_by(func.max(events.c.ts).desc()).limit(MAX_DASHBOARD_SESSIONS)),
                    worker=hb_rows[0].ts if hb_rows else None,
                    worker_summary=worker_summary,
                    database=c.dialect.name if who != "viewer" else None,
                    stream=stream,
                    events=c.scalar(select(func.count()).select_from(events)),
                    pending=int(job_counts[0]),
                    failed=int(job_counts[1]),
                    incidents=rows(c, select(cases).order_by(cases.c.ts.desc()).limit(MAX_DASHBOARD_INCIDENTS)),
                    models=rows(c, select(models).order_by(models.c.ts.desc())),
                    labels=c.scalar(select(func.count()).select_from(labels)),
                    audit=rows(c, select(audit).order_by(audit.c.ts.desc()).limit(MAX_DASHBOARD_AUDIT)) if who != "viewer" else [])

def incident(c, key):
    case = c.execute(select(cases).where(cases.c.id == key).with_for_update()).first()
    if not case:
        raise HTTPException(404, "Incident unavailable")
    return case

@app.get("/api/incidents/{key}")
def details(key: str, request: Request, who=Depends(user), sid: str=Cookie("")):
    ip = client_ip(request)
    consume_limit("incident_detail", f"{who}:{ip}", RATE_INCIDENT_DETAIL_LIMIT, 60, "/api/incidents/{key}", f"{who}:{ip}")
    with engine.begin() as c:
        case = incident(c, key)
        target_path = "/incidents/" + key
        recent_view = INCIDENT_VIEW_LOG_COOLDOWN > 0 and c.scalar(select(events.c.id).where(
            events.c.source == "console", events.c.actor == who, events.c.target == target_path,
            events.c.ts > now() - INCIDENT_VIEW_LOG_COOLDOWN).limit(1)) is not None
        if not recent_view:
            trace = uid()
            for layer, meta_fields in [
                ("api", dict(method=request.method, status=200, object_id=key)),
                ("network", dict(protocol="HTTP/" + request.scope["http_version"],
                                 port=request.client.port if request.client else 0,
                                 destination=request.url.hostname or "localhost")),
                ("host", dict(process_id=os.getpid(), threads=threading.active_count())),
            ]:
                enqueue(c, Event(external=uid(), actor=who, kind="access", ip=ip,
                    ts=datetime.now(timezone.utc), target=target_path,
                    context=Context(layer=layer, client="sentinel", token_fingerprint=digest(sid),
                                    request_id=trace, **meta_fields)), "console")
        timeline = select(events).where(events.c.id.in_(case.evidence["event_ids"])).order_by(events.c.ts, events.c.external)
        history = rows(c, select(audit).where(audit.c.target == key).order_by(audit.c.ts).limit(MAX_DASHBOARD_AUDIT)) if who != "viewer" else []
        return dict(events=[_redact_event(item, who) for item in rows(c, timeline)], history=history)

@app.get("/api/session")
def session_detail(request: Request, key: str, who=Depends(user)):
    ip = client_ip(request)
    consume_limit("session", f"{who}:{ip}", RATE_SESSION_LIMIT, 60, "/api/session", f"{who}:{ip}")
    with engine.connect() as c:
        items = rows(c, select(events).where(events.c.session == key)
                     .order_by(events.c.ts.desc(), events.c.external.desc()).limit(MAX_SESSION_EVENTS))[::-1]
        return [_redact_event(item, who) for item in items]

@app.get("/api/admin/db-health")
def admin_db_health(who=Depends(admin)):
    import migrate
    stamp = now()
    with engine.connect() as c:
        current_rev = migrate.get_current_revision(c)
        head_rev = migrate.get_head_revision()
        try:
            pending_revs = migrate.get_pending_revisions(c)
        except migrate.SchemaValidationError:
            pending_revs = []
        try:
            migrate.validate_schema(c, require_head=True)
            schema_ok = True
        except migrate.SchemaValidationError:
            schema_ok = False
        job_counts = c.execute(select(
            func.coalesce(func.sum(case((jobs.c.attempts < 5, 1), else_=0)), 0),
            func.coalesce(func.sum(case((jobs.c.attempts >= 5, 1), else_=0)), 0),
        ).select_from(jobs)).one()
        hb_rows = c.execute(select(heartbeat.c.id, heartbeat.c.ts).order_by(heartbeat.c.ts.desc()).limit(20)).all()
        active_w = sum(1 for r in hb_rows if (stamp - r.ts) < WORKER_STALE_SECONDS)
        stale_w = len(hb_rows) - active_w
        table_counts = {
            tbl: c.scalar(select(func.count()).select_from(meta.tables[tbl]))
            for tbl in ("events", "jobs", "incidents", "audit", "labels", "models", "devices", "delivery_receipts")
        }
        return {
            "dialect": c.dialect.name,
            "schema_ok": schema_ok,
            "revision": current_rev,
            "head": head_rev,
            "pending_migrations": pending_revs,
            "jobs": {"pending": int(job_counts[0]), "failed": int(job_counts[1])},
            "workers": {
                "active": active_w,
                "stale": stale_w,
                "instances": [
                    {"id": r.id, "status": "online" if (stamp - r.ts) < WORKER_STALE_SECONDS else "stale",
                     "age_seconds": round(max(0.0, stamp - r.ts), 2)}
                    for r in hb_rows
                ],
            },
            "table_counts": table_counts,
        }

_storage_cache = {"ts": 0.0, "payload": None}
_storage_cache_lock = threading.Lock()
STORAGE_CACHE_TTL = 30.0

def _format_bytes(num):
    if num is None:
        return None
    val = float(num)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{int(num)} B"

@app.get("/api/admin/storage")
def admin_storage(request: Request, who=Depends(admin)):
    ip = client_ip(request)
    consume_limit("storage", f"{who}:{ip}", RATE_STORAGE_LIMIT, 60, "/api/admin/storage", f"{who}:{ip}")
    stamp = now()
    with _storage_cache_lock:
        if _storage_cache["payload"] is not None and (stamp - _storage_cache["ts"]) < STORAGE_CACHE_TTL:
            return _storage_cache["payload"]
    import migrate
    import backup_common
    import retention

    warnings = []
    with engine.connect() as c:
        dialect = c.dialect.name
        try:
            current_rev = migrate.get_current_revision(c)
            head_rev = migrate.get_head_revision()
            migrate.validate_schema(c, require_head=True)
            health_ok = True
        except Exception:
            c.rollback()
            current_rev = None
            head_rev = migrate.get_head_revision()
            health_ok = False
        try:
            if dialect == "sqlite":
                ps = int(c.execute(text("PRAGMA page_size")).scalar_one())
                pc = int(c.execute(text("PRAGMA page_count")).scalar_one())
                db_size = ps * pc
            else:
                db_size = int(c.execute(text("SELECT pg_database_size(current_database())")).scalar_one())
        except Exception:
            c.rollback()
            db_size = None
        try:
            retention_info = retention.preview_retention_summary(c, now_ts=stamp)
        except Exception:
            c.rollback()
            retention_info = {
                "dry_run_only": True,
                "apply_enabled": False,
                "policy": {},
                "eligible_counts": {},
                "total_eligible": 0,
                "protected_counts": {},
                "holds_active": {},
                "unavailable": True,
            }
            warnings.append("Retention dry-run preview is currently unavailable.")

    backup_info = backup_common.public_backup_overview()
    warnings.extend(backup_info.get("warnings") or [])
    if not health_ok:
        warnings.append("Database schema validation failed or revision is behind head.")
    if retention_info.get("apply_enabled"):
        warnings.append("Destructive retention apply mode is enabled; ensure recent verified backups exist.")

    payload = {
        "checked_at": stamp,
        "database": {
            "dialect": dialect,
            "health_ok": health_ok,
            "revision": current_rev,
            "head": head_rev,
            "size_bytes": db_size,
            "size_display": _format_bytes(db_size),
        },
        "backup": backup_info,
        "retention": retention_info,
        "warnings": warnings,
    }
    with _storage_cache_lock:
        _storage_cache["ts"] = stamp
        _storage_cache["payload"] = payload
    return payload

@app.get("/api/benchmark")
def benchmark_report(request: Request, who=Depends(user)):
    ip = client_ip(request)
    consume_limit("benchmark", f"{who}:{ip}", RATE_BENCHMARK_LIMIT, 60, "/api/benchmark", f"{who}:{ip}")
    path=_BASE / "benchmark.json"
    if hosted or not path.exists():
        return {}
    return dict(json.loads(path.read_text()),installed=Path("flow.joblib").is_file())

class Review(BaseModel):
    opinion: Literal["suspicious", "looks legitimate"] = "suspicious"
    action: Literal["flagged", "malicious", "benign", "inconclusive"]
    note: str = Field(min_length=3, max_length=500)

@app.post("/api/incidents/{key}")
async def review(key: str, request: Request, who=Depends(user_csrf)):
    consume_limit("review", who, RATE_REVIEW_LIMIT, 60, "/api/incidents/{key}", who)
    payload = await read_json_limited(request, MAX_BODY_BYTES_DEFAULT, "/api/incidents/{key}", who)
    try:
        data = Review.model_validate(payload)
    except ValidationError as exc:
        raise RequestValidationError(exc.errors())
    if who == "viewer" and data.action != "flagged":
        raise HTTPException(403, "Analyst required")
    if len(data.note.strip()) < 3:
        raise HTTPException(422, "Provide a reason")
    with engine.begin() as c:
        case = incident(c, key)
        if case.status in ("malicious", "benign") or case.status == data.action:
            raise HTTPException(409, "Already reviewed")
        allowed = INCIDENT_TRANSITIONS.get(case.status, {}).get(who, frozenset())
        if data.action not in allowed:
            raise HTTPException(409, "Invalid status transition")
        if data.action=="flagged":
            lock(c,"report:"+who)
            if c.scalar(select(func.count()).select_from(audit).where(audit.c.who==who,
                    audit.c.action=="flagged",audit.c.ts>now()-60)) >= RATE_FLAG_LIMIT:
                _log_rejection("/api/incidents/{key}", "flag", who, "rate_exceeded", 60)
                raise HTTPException(429,"Please wait before submitting more reports", headers={"Retry-After": "60"})
        updated = c.execute(update(cases).where(
            cases.c.id == key, cases.c.status == case.status).values(status=data.action)).rowcount
        if not updated:
            raise HTTPException(409, "Already reviewed")
        is_synthetic = bool((case.evidence or {}).get("synthetic"))
        label_excluded = False
        if data.action in ("malicious", "benign"):
            if is_synthetic:
                label_excluded = True
            else:
                try:
                    with c.begin_nested():
                        c.execute(labels.insert().values(incident=key, verdict=data.action, features=case.features))
                except IntegrityError:
                    raise HTTPException(409, "Already reviewed")
        note_text = (data.opinion+" • " if data.action=="flagged" else "")+data.note.strip()
        if label_excluded:
            note_text += " [synthetic; excluded from training]"
        log(c, who, data.action, key, note_text)
    return {"ok": True, "label_excluded": label_excluded}

@app.post("/api/train")
def candidate(who=Depends(admin_csrf)):
    consume_limit("train", who, RATE_TRAIN_LIMIT, RATE_TRAIN_WINDOW, "/api/train", who)
    if not _train_semaphore.acquire(blocking=False):
        _log_rejection("/api/train", "concurrency", who, "busy", 5)
        raise HTTPException(503, "Service temporarily unavailable", headers={"Retry-After": "5"})
    try:
        with engine.begin() as c:
            lock(c, "registry")
            samples = c.execute(select(labels).order_by(labels.c.ts)).all()
            if len(samples) < 4:
                raise HTTPException(409, "Confirm at least four incidents first")
            try:
                key = train(c, samples)
            except ValueError as exc:
                raise HTTPException(409, str(exc))
            log(c, who, "trained", key)
        return {"id": key}
    finally:
        _train_semaphore.release()

@app.post("/api/models/{key}/{action}")
def promote(key: str, action: Literal["approve", "rollback"], who=Depends(admin_csrf)):
    consume_limit("models", who, RATE_MODELS_LIMIT, 60, "/api/models/{key}/{action}", who)
    with engine.begin() as c:
        lock(c, "registry")
        required = "candidate" if action == "approve" else "retired"
        model = c.execute(select(models).where(models.c.id == key, models.c.state == required)).first()
        if not model:
            raise HTTPException(409, "Invalid transition")
        load(model.id, model.digest, c)
        old = active(c)
        c.execute(update(models).where(models.c.id == old.id).values(state="retired"))
        c.execute(update(models).where(models.c.id == key).values(state="active"))
        log(c, who, action, key, "Previous "+old.id)
    return {"ok": True}

app.mount("/", StaticFiles(directory=_DIST, html=True, check_dir=False))
