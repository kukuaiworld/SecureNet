import logging
import os
import socket
import time
import uuid
from sqlalchemy import select, delete, update, and_, or_
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from db import engine, jobs, cases, events, active, lock, log, heartbeat
from detector import detect, load

WORKER_STALE_SECONDS = max(5, int(os.getenv("WORKER_STALE_SECONDS", "16")))
WORKER_PRUNE_SECONDS = max(WORKER_STALE_SECONDS + 30, int(os.getenv("WORKER_PRUNE_SECONDS", "300")))
WORKER_ID = (os.getenv("WORKER_ID") or f"{socket.gethostname()[:24]}-{os.getpid()}-{uuid.uuid4().hex[:8]}")[:64]

def identity(row):
    ctx=row.context or {}
    for field in ("session_id","token_fingerprint","request_id","device"):
        if field=="request_id" and ctx.get("device"):
            continue
        if ctx.get(field):
            return field+":"+ctx[field]
    return "client:"+ctx["client"] if ctx.get("client") else ""

def process(c, event_id):
    event = c.execute(select(events).where(events.c.id == event_id)).one()
    lock(c, f"stream:{event.source}:{event.actor}")
    registry = active(c)
    model = load(registry.id, registry.digest, c)
    rows = c.execute(select(events).where(
        events.c.actor == event.actor, events.c.source == event.source,
        events.c.ts.between(event.ts-3600, event.ts+3600),
        or_(events.c.id == event_id, events.c.score.is_not(None))
    ).order_by(events.c.ts, events.c.external)).all()
    for index, row in enumerate(rows):
        if row.ts < event.ts:
            continue
        related = [e for e in rows[:index+1] if identity(e)==identity(row) and e.ts>=row.ts-3600]
        boundary=next((e for e in reversed(related[:-1]) if e.kind=="logout"),None)
        if boundary:
            related=[e for e in related if (e.ts,e.external)>(boundary.ts,boundary.external)]
        window = [e for e in related if e.ts >= row.ts-900]
        features, score, evidence = detect(window, model, related)
        session = f"{row.source}:{row.actor}:{int(row.ts//900)}"
        if identity(row):
            import hashlib
            # Keep established identifiers stable for existing sessions.
            value=identity(row).split(":",1)[1]
            if identity(row).startswith(("client:","request_id:")) or row.source=="gateway":
                value=identity(row)
            tag=hashlib.sha256(value.encode()).hexdigest()[:16]
            session=f"{row.source}:{row.actor}:{tag}"
            if not ((row.context or {}).get("session_id") or (row.context or {}).get("token_fingerprint")):
                session+=f":{int(row.ts//900)}"
        if boundary:
            session+=":"+boundary.id
        values = dict(features=features, score=score, version=registry.id, session=session)
        c.execute(update(events).where(events.c.id == row.id).values(**values))
        if score < 65:
            continue
        signals = evidence["signals"]
        evidence["event_ids"] = [e.id for e in (related if "Gradual object enumeration" in signals else window)]
        evidence["link_basis"]=identity(row).partition(":")[0] or "actor and time"
        if any((e.context or {}).get("synthetic") for e in related if e.id in evidence["event_ids"]):
            evidence["synthetic"]=True
        values.update(actor=row.actor, source=row.source, evidence=evidence, ts=row.ts,
                      title=max(signals, key=signals.get) if signals else "Unusual session behavior")
        case = c.execute(select(cases).where(cases.c.session == session).with_for_update()).first()
        if not case:
            result=c.execute(cases.insert().values(**values, status="open"))
            log(c,"worker","alert",result.inserted_primary_key[0],f"{score} · {values['title']}")
        elif case.status in ("open", "flagged") and case.score <= score:
            if case.score<score or case.title!=values["title"]:
                log(c,"worker","escalation",case.id,f"{score} · {values['title']}")
            c.execute(update(cases).where(cases.c.id == case.id).values(**values))

last_ping = 0.0
_last_pings = {}

def _heartbeat_upsert(c, worker_id, stamp):
    ins = pg_insert(heartbeat) if c.dialect.name == "postgresql" else sqlite_insert(heartbeat)
    stmt = ins.values(id=worker_id, ts=stamp).on_conflict_do_update(
        index_elements=[heartbeat.c.id],
        set_={"ts": stamp},
    )
    c.execute(stmt)

def record_heartbeat(worker_id=None, stamp=None, force=False):
    global last_ping
    wid = worker_id or WORKER_ID
    now_mono = time.monotonic()
    prev_mono = last_ping if worker_id is None else _last_pings.get(wid, 0.0)
    if not force and prev_mono and now_mono - prev_mono < 5:
        return
    now_ts = time.time() if stamp is None else float(stamp)
    with engine.begin() as c:
        lock(c, "heartbeat")
        prev_ts = c.scalar(select(heartbeat.c.ts).where(heartbeat.c.id == wid))
        _heartbeat_upsert(c, wid, now_ts)
        if prev_ts is not None and (now_ts - prev_ts) >= WORKER_STALE_SECONDS:
            log(c, "worker", "worker_recovered", wid, f"gap={round(now_ts - prev_ts, 1)}s")
        stale_cutoff = now_ts - WORKER_STALE_SECONDS
        prune_cutoff = now_ts - WORKER_PRUNE_SECONDS
        stale_rows = c.execute(
            select(heartbeat.c.id, heartbeat.c.ts).where(
                heartbeat.c.id != wid, heartbeat.c.ts <= stale_cutoff
            )
        ).all()
        for row in stale_rows:
            # Check audit once per stale worker timestamp window to avoid log spam.
            from db import audit
            logged = c.scalar(
                select(audit.c.id).where(
                    audit.c.action == "worker_stale",
                    audit.c.target == row.id,
                    audit.c.ts >= row.ts,
                ).limit(1)
            )
            if not logged:
                log(c, "worker", "worker_stale", row.id, f"age={round(now_ts - row.ts, 1)}s")
            if row.ts <= prune_cutoff:
                c.execute(delete(heartbeat).where(heartbeat.c.id == row.id))
                log(c, "worker", "worker_pruned", row.id, f"age={round(now_ts - row.ts, 1)}s")
    if worker_id is None:
        last_ping = now_mono
    else:
        _last_pings[wid] = now_mono

def remove_heartbeat(worker_id=None):
    wid = worker_id or WORKER_ID
    try:
        with engine.begin() as c:
            lock(c, "heartbeat")
            c.execute(delete(heartbeat).where(heartbeat.c.id == wid))
    except Exception:
        pass

def step(worker_id=None):
    record_heartbeat(worker_id=worker_id)
    with engine.begin() as c:
        job = c.execute(select(jobs).where(jobs.c.attempts < 5).order_by(
            jobs.c.created).limit(1).with_for_update(skip_locked=True)).first()
        if not job:
            return False
        try:
            with c.begin_nested():
                process(c, job.event)
                c.execute(delete(jobs).where(jobs.c.id == job.id))
        except Exception as exc:
            logging.error("Job failed (%s)", type(exc).__name__)
            c.execute(update(jobs).where(jobs.c.id == job.id).values(
                attempts=job.attempts+1, error=type(exc).__name__))
            if job.attempts == 4:
                log(c, "worker", "failed", job.event, type(exc).__name__)
        return True

if __name__ == "__main__":
    import signal
    from threading import Event
    from sqlalchemy.exc import SQLAlchemyError
    from db import hosted
    stop = Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    try:
        while not stop.is_set():
            try:
                if hosted:
                    with engine.connect() as c:
                        model = active(c)
                        load(model.id, model.digest, c)
                while not stop.is_set():
                    if not step():
                        stop.wait(.5)
            except SQLAlchemyError as exc:
                logging.warning("Database not ready (%s)", type(exc).__name__)
                stop.wait(5)
    finally:
        if stop.is_set():
            remove_heartbeat()

