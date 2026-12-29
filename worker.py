import logging
import time
from sqlalchemy import select, delete, update, and_, or_
from db import engine, jobs, cases, events, active, lock, log, heartbeat
from detector import detect, load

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

last_ping = 0

def step():
    global last_ping
    if time.monotonic() - last_ping >= 5 or not last_ping:
        with engine.begin() as c:
            lock(c, "heartbeat")
            if not c.execute(update(heartbeat).values(ts=time.time())).rowcount:
                c.execute(heartbeat.insert().values(id="worker", ts=time.time()))
        last_ping = time.monotonic()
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

