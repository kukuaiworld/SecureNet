import hashlib
import ipaddress
import json
import logging
import os
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal
from datetime import datetime, timezone
from fastapi import FastAPI, Depends, HTTPException, Header, Response, Cookie
from fastapi.staticfiles import StaticFiles
from fastapi import Request
from pydantic import BaseModel, AwareDatetime, Field, IPvAnyAddress, ConfigDict, TypeAdapter, ValidationError
from pwdlib import PasswordHash
from sqlalchemy import select, func, update, delete, inspect, text
from sqlalchemy.exc import IntegrityError
from db import (meta, engine, events, jobs, cases, audit, labels, models, users,
                tokens, lock, now, uid, log, active)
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
def login(data: Login, request: Request, response: Response, sid: str = Cookie("")):
    ip = client_ip(request)
    with engine.begin() as c:
        account = c.execute(select(users).where(users.c.id == data.role)).one()
        if not passwords.verify(data.password, account.password):
            logging.warning("Authentication failed for role=%s client_ip=%s", data.role, ip)
            recent = c.scalar(select(func.count()).select_from(audit).where(
                audit.c.action == "login_failed", audit.c.target == ip, audit.c.ts > now() - 60))
            if recent < 20:
                log(c, data.role, "login_failed", ip, "Invalid credentials")
            response.status_code = 401
            return {"detail": "Invalid credentials"}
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

def enqueue(c, data, source):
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
async def ingest(request: Request, _=Depends(source_auth)):
    try:
        payload = await request.json()
    except ValueError:
        raise RequestValidationError([{"loc": ("body",), "msg": "Invalid JSON", "type": "json_invalid"}])
    try:
        data = Event.model_validate(payload)
    except ValidationError as exc:
        raise RequestValidationError(exc.errors())
    with engine.begin() as c:
        return enqueue(c, data, "windows" if data.context.client=="sentinel-windows" else "gateway")

@app.post("/api/windows", status_code=202)
async def windows(request: Request, who=Depends(admin)):
    try:
        payload = await request.json()
    except ValueError:
        raise RequestValidationError([{"loc": ("body",), "msg": "Invalid JSON", "type": "json_invalid"}])
    try:
        batch = WindowsBatch.validate_python(payload)
    except ValidationError as exc:
        raise RequestValidationError(exc.errors())
    layers = {"snapshot":"host","flow":"network","login_failed":"host",
              "privilege_change":"host","defender_alert":"host"}
    if not 1 <= len(batch) <= 20:
        raise HTTPException(422,"Invalid batch size")
    with engine.begin() as c:
        for item in batch:
            ctx = item.context
            if (ctx.client != "sentinel-windows" or not ctx.device or
                    item.actor != "host."+ctx.device or layers.get(item.kind) != ctx.layer
                    or ctx.flow_features):
                raise HTTPException(422,"Expected Windows telemetry")
            enqueue(c,item,"windows")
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
    with engine.begin() as c:
        replay(c)
        log(c, who, "replay", "demo")
    return {"ok": True}

def rows(c, query):
    return [dict(r) for r in c.execute(query).mappings()]

@app.get("/api/dashboard")
def dashboard(who=Depends(user), hours: int = 6):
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
            counts[min(23, int(i))] = n
        return dict(role=who, demo=demo, clock=stamp, hours=hours, counts=counts,
                    sensors=rows(c,select(events.c.ts,events.c.kind,events.c.context,events.c.features)
                        .where(events.c.source=="windows",events.c.kind.in_(["flow","snapshot"]))
                        .order_by(events.c.ts.desc()).limit(20)),
                    sessions=rows(c,select(events.c.session,func.min(events.c.ts).label("start"),
                        func.max(events.c.ts).label("end"),func.count().label("count"),
                        func.max(events.c.score).label("risk")).where(events.c.session.is_not(None))
                        .group_by(events.c.session).order_by(func.max(events.c.ts).desc()).limit(100)),
                    worker=c.scalar(select(heartbeat.c.ts)), database=c.dialect.name,
                    stream=rows(c, select(events.c.id, events.c.actor, events.c.kind, events.c.ts,
                        events.c.score, events.c.source, events.c.target, events.c.ip, events.c.context,events.c.session)
                        .order_by(events.c.ts.desc()).limit(100)),
                    events=c.scalar(select(func.count()).select_from(events)),
                    pending=c.scalar(select(func.count()).select_from(jobs).where(jobs.c.attempts < 5)),
                    failed=c.scalar(select(func.count()).select_from(jobs).where(jobs.c.attempts >= 5)),
                    incidents=rows(c, select(cases).order_by(cases.c.ts.desc()).limit(500)),
                    models=rows(c, select(models).order_by(models.c.ts.desc())),
                    labels=c.scalar(select(func.count()).select_from(labels)),
                    audit=rows(c, select(audit).order_by(audit.c.ts.desc()).limit(100)) if who != "viewer" else [])

def incident(c, key):
    case = c.execute(select(cases).where(cases.c.id == key).with_for_update()).first()
    if not case:
        raise HTTPException(404, "Incident unavailable")
    return case

@app.get("/api/incidents/{key}")
def details(key: str, request: Request, who=Depends(user), sid: str=Cookie("")):
    with engine.begin() as c:
        case = incident(c, key)
        import threading
        trace=uid()
        ip=client_ip(request)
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
        history = rows(c, select(audit).where(audit.c.target == key).order_by(audit.c.ts)) if who != "viewer" else []
        return dict(events=rows(c, timeline), history=history)

@app.get("/api/session")
def session_detail(key: str, who=Depends(user)):
    with engine.connect() as c:
        return rows(c,select(events).where(events.c.session==key)
                    .order_by(events.c.ts.desc(),events.c.external.desc()).limit(500))[::-1]

@app.get("/api/benchmark")
def benchmark_report(who=Depends(user)):
    import json
    from pathlib import Path
    path=Path("benchmark.json")
    if hosted or not path.exists():
        return {}
    return dict(json.loads(path.read_text()),installed=Path("flow.joblib").is_file())

class Review(BaseModel):
    opinion: Literal["suspicious", "looks legitimate"] = "suspicious"
    action: Literal["flagged", "malicious", "benign", "inconclusive"]
    note: str = Field(min_length=3, max_length=500)

@app.post("/api/incidents/{key}")
def review(key: str, data: Review, who=Depends(user)):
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
                    audit.c.action=="flagged",audit.c.ts>now()-60)) >= 10:
                raise HTTPException(429,"Please wait before submitting more reports")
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

@app.post("/api/models/{key}/{action}")
def promote(key: str, action: Literal["approve", "rollback"], who=Depends(admin)):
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

