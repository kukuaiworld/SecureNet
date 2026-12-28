import asyncio
import hashlib
import hmac
import ipaddress
import json
import logging
import math
import os
import secrets
import threading
from contextlib import asynccontextmanager, nullcontext
from pathlib import Path
from typing import Literal
from datetime import datetime, timezone
from fastapi import FastAPI, Depends, HTTPException, Header, Response, Cookie
from fastapi.staticfiles import StaticFiles
from fastapi import Request
from pydantic import BaseModel, AwareDatetime, Field, IPvAnyAddress, ConfigDict, TypeAdapter, ValidationError
from pwdlib import PasswordHash
from sqlalchemy import select, func, update, delete, inspect, text, case
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from db import (meta, engine, events, jobs, cases, audit, labels, models, users,
                tokens, rate_limits, rate_events, lock, now, uid, log, active)
from detector import train, load, secret
from db import heartbeat, hosted
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

passwords = PasswordHash.recommended()
APP_VERSION = "1.0.0"
WORKER_STALE_SECONDS = 16
COOKIE_SECURE = hosted or os.getenv("HTTPS") == "1"
demo = os.getenv("DEMO") == "1"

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

def _frontend_info():
    path = Path("dist/version.json")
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
    with engine.begin() as c:
        lock(c, "setup")
        meta.create_all(c)
        if 'context' not in {col['name'] for col in inspect(c).get_columns('events')}:
            c.execute(text('ALTER TABLE events ADD COLUMN context JSON'))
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
    yield

app = FastAPI(lifespan=lifespan, openapi_url=None if hosted else "/openapi.json")

if hosted:
    @app.exception_handler(RequestValidationError)
    async def invalid(request, exc):
        return JSONResponse({"detail":"Invalid request"}, status_code=422)

    @app.middleware("http")
    async def protect(request, call_next):
        if request.method == "POST" and request.headers.get("sec-fetch-site", "same-origin") != "same-origin":
            return Response(status_code=403)
        response = await call_next(request)
        response.headers["Cache-Control"] = "private, no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = "default-src 'self'; connect-src 'self' http://127.0.0.1:18761; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"
        return response

class Login(BaseModel):
    role: Literal["viewer", "analyst", "admin"]
    password: str = Field(max_length=256)

def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()

@app.get("/health")
def health(response: Response, require_worker: bool = False):
    stamp = now()
    db_ok = False
    dialect = None
    model_ok = False
    model_info = {}
    worker_ok = False
    worker_age = None
    try:
        with engine.connect() as c:
            c.execute(text("SELECT 1"))
            db_ok = True
            dialect = c.dialect.name
            try:
                model = active(c)
                load(model.id, model.digest, c)
                model_ok = True
                model_info = {"id": model.id, "state": model.state}
            except Exception as exc:
                model_info = {"error": type(exc).__name__}
            try:
                worker_ts = c.scalar(select(heartbeat.c.ts).order_by(heartbeat.c.ts.desc()).limit(1))
                if worker_ts is not None:
                    worker_age = round(max(0.0, stamp - worker_ts), 2)
                    worker_ok = (stamp - worker_ts) < WORKER_STALE_SECONDS
            except Exception:
                worker_ok = False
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
        "database": {"ok": db_ok, "dialect": dialect},
        "model": {"ok": model_ok, **model_info},
        "worker": {"ok": worker_ok, "age_seconds": worker_age, "stale_after_seconds": WORKER_STALE_SECONDS},
    }

@app.post("/api/login")
async def login(request: Request, response: Response, sid: str = Cookie("")):
    ip = client_ip(request)
    consume_limit("login_ip", ip, RATE_LOGIN_IP_LIMIT, RATE_LOGIN_IP_WINDOW, "/api/login", ip)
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
        log(c, data.role, "login", data.role, ip)
        observe(c, data.role, "login_success", "/login", token, ip)
    return {"role": data.role}

def user(sid: str = Cookie("")):
    if not sid:
        raise HTTPException(401, "Sign in required")
    with engine.connect() as c:
        who = c.scalar(select(tokens.c.who).where(tokens.c.id == digest(sid), tokens.c.expires > now()))
        if not who:
            raise HTTPException(401, "Sign in required")
        return who

def admin(who=Depends(user)):
    if who != "admin":
        raise HTTPException(403, "Administrator required")
    return who

def source_auth(x_source_key: str = Header("")):
    if not x_source_key or not secrets.compare_digest(x_source_key.encode(), source_key.encode()):
        raise HTTPException(403, "Unknown source")

@app.post("/api/logout")
def logout(request: Request, response: Response, sid: str = Cookie("")):
    if sid:
        token_hash = digest(sid)
        with engine.begin() as c:
            who = c.scalar(select(tokens.c.who).where(tokens.c.id == token_hash, tokens.c.expires > now()))
            c.execute(delete(tokens).where(tokens.c.id == token_hash))
            if who:
                ip = client_ip(request)
                log(c, who, "logout", who, ip)
                observe(c, who, "logout", "/logout", sid, ip)
    response.delete_cookie("sid", httponly=True, samesite="strict", secure=COOKIE_SECURE)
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
    flow_features: dict[str,float] = Field(default_factory=dict,max_length=15)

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

def enqueue(c, data, source, enforce_backpressure=False):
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
    values.update(source=source, ts=data.ts.timestamp(), ip=str(data.ip), actor=data.actor.lower(),
                  authorized=int(data.authorized), sensitive=int(data.sensitive))
    if enforce_backpressure:
        existing = c.execute(select(events).where(events.c.source == source,
                                                   events.c.external == data.external)).first()
        if existing:
            if any((Context.model_validate(existing.context or {}).model_dump() if k=="context"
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
        if any((Context.model_validate(existing.context or {}).model_dump() if k=="context"
                else getattr(existing,k)) != v for k,v in values.items()):
            raise HTTPException(409, "Event ID reused with different data")
        return {"id": existing.id, "duplicate": True}
    return {"id": key, "duplicate": False}

WindowsBatch = TypeAdapter(list[Event])

@app.post("/api/events", status_code=202)
async def ingest(request: Request, x_source_key: str = Header(""), _=Depends(source_auth)):
    ip = client_ip(request)
    src_ref = _anon_ref("source", x_source_key)
    consume_limit("events", f"{src_ref}:{ip}", RATE_EVENTS_LIMIT, RATE_EVENTS_WINDOW, "/api/events", f"{src_ref}:{ip}")
    payload = await read_json_limited(request, MAX_BODY_BYTES_EVENT, "/api/events", f"{src_ref}:{ip}")
    try:
        data = Event.model_validate(payload)
    except ValidationError as exc:
        raise RequestValidationError(exc.errors())
    try:
        with engine.begin() as c:
            return enqueue(c, data, "windows" if data.context.client=="sentinel-windows" else "gateway",
                           enforce_backpressure=True)
    except HTTPException as exc:
        if exc.status_code == 503 and exc.detail == "Queue temporarily full":
            _log_rejection("/api/events", "backpressure", f"{src_ref}:{ip}", "queue_full", 10)
        raise

@app.post("/api/windows", status_code=202)
async def windows(request: Request, who=Depends(admin)):
    ip = client_ip(request)
    key = f"{who}:{ip}"
    consume_limit("windows", key, RATE_WINDOWS_LIMIT, RATE_WINDOWS_WINDOW, "/api/windows", key)
    payload = await read_json_limited(request, MAX_BODY_BYTES_WINDOWS, "/api/windows", key)
    try:
        batch = WindowsBatch.validate_python(payload)
    except ValidationError as exc:
        raise RequestValidationError(exc.errors())
    layers = {"snapshot":"host","flow":"network","login_failed":"host",
              "privilege_change":"host","defender_alert":"host"}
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
def replay_demo(who=Depends(admin)):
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
def dashboard(request: Request, who=Depends(user), hours: int = 6):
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
        return dict(role=who, demo=demo, clock=stamp, hours=hours, counts=counts,
                    sensors=rows(c,select(events.c.ts,events.c.kind,events.c.context,events.c.features)
                        .where(events.c.source=="windows",events.c.kind.in_(["flow","snapshot"]))
                        .order_by(events.c.ts.desc()).limit(MAX_DASHBOARD_SENSORS)),
                    sessions=rows(c,select(events.c.session,func.min(events.c.ts).label("start"),
                        func.max(events.c.ts).label("end"),func.count().label("count"),
                        func.max(events.c.score).label("risk")).where(events.c.session.is_not(None))
                        .group_by(events.c.session).order_by(func.max(events.c.ts).desc()).limit(MAX_DASHBOARD_SESSIONS)),
                    worker=c.scalar(select(heartbeat.c.ts).order_by(heartbeat.c.ts.desc()).limit(1)), database=c.dialect.name,
                    stream=rows(c, select(events.c.id, events.c.actor, events.c.kind, events.c.ts,
                        events.c.score, events.c.source, events.c.target, events.c.ip, events.c.context,events.c.session)
                        .order_by(events.c.ts.desc()).limit(MAX_DASHBOARD_STREAM)),
                    events=c.scalar(select(func.count()).select_from(events)),
                    pending=c.scalar(select(func.count()).select_from(jobs).where(jobs.c.attempts < 5)),
                    failed=c.scalar(select(func.count()).select_from(jobs).where(jobs.c.attempts >= 5)),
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
        trace=uid()
        for layer,meta_fields in [
            ("api",dict(method=request.method,status=200,object_id=key)),
            ("network",dict(protocol="HTTP/"+request.scope["http_version"],
                            port=request.client.port if request.client else 0,
                            destination=request.url.hostname or "localhost")),
            ("host",dict(process_id=os.getpid(),threads=threading.active_count())),
        ]:
            enqueue(c,Event(external=uid(),actor=who,kind="access",ip=ip,
                ts=datetime.now(timezone.utc),target="/incidents/"+key,
                context=Context(layer=layer,client="sentinel",token_fingerprint=digest(sid),
                                request_id=trace,**meta_fields)),"console")
        timeline = select(events).where(events.c.id.in_(case.evidence["event_ids"])).order_by(events.c.ts, events.c.external)
        history = rows(c, select(audit).where(audit.c.target == key).order_by(audit.c.ts).limit(MAX_DASHBOARD_AUDIT)) if who != "viewer" else []
        return dict(events=rows(c, timeline), history=history)

@app.get("/api/session")
def session_detail(request: Request, key: str, who=Depends(user)):
    ip = client_ip(request)
    consume_limit("session", f"{who}:{ip}", RATE_SESSION_LIMIT, 60, "/api/session", f"{who}:{ip}")
    with engine.connect() as c:
        return rows(c,select(events).where(events.c.session==key)
                    .order_by(events.c.ts.desc(),events.c.external.desc()).limit(MAX_SESSION_EVENTS))[::-1]

@app.get("/api/benchmark")
def benchmark_report(request: Request, who=Depends(user)):
    ip = client_ip(request)
    consume_limit("benchmark", f"{who}:{ip}", RATE_BENCHMARK_LIMIT, 60, "/api/benchmark", f"{who}:{ip}")
    path=Path("benchmark.json")
    if hosted or not path.exists():
        return {}
    return dict(json.loads(path.read_text()),installed=Path("flow.joblib").is_file())

class Review(BaseModel):
    opinion: Literal["suspicious", "looks legitimate"] = "suspicious"
    action: Literal["flagged", "malicious", "benign", "inconclusive"]
    note: str = Field(min_length=3, max_length=500)

@app.post("/api/incidents/{key}")
async def review(key: str, request: Request, who=Depends(user)):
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
        if data.action in ("malicious", "benign"):
            try:
                with c.begin_nested():
                    c.execute(labels.insert().values(incident=key, verdict=data.action, features=case.features))
            except IntegrityError:
                raise HTTPException(409, "Already reviewed")
        log(c, who, data.action, key, (data.opinion+" • " if data.action=="flagged" else "")+data.note.strip())
    return {"ok": True}

@app.post("/api/train")
def candidate(who=Depends(admin)):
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
def promote(key: str, action: Literal["approve", "rollback"], who=Depends(admin)):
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

app.mount("/", StaticFiles(directory="dist", html=True, check_dir=False))

