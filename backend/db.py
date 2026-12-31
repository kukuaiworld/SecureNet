import os
import re
import time
import uuid
from sqlalchemy import (create_engine, MetaData, Table, Column as C, String, Float,
                        Integer, JSON, ForeignKey, UniqueConstraint, Index, text, select)

from sqlalchemy import LargeBinary
from sqlalchemy.engine import make_url

hosted = os.getenv("SECURENET_HOSTED") == "1" or os.getenv("VERCEL") == "1"

def database_url(raw):
    url = make_url(raw)
    if not hosted:
        return url
    # Upgrade Neon's pooled URL before passing it to psycopg.
    if url.query.get("sslmode") == "require" and re.fullmatch(
            r"ep-[a-z0-9-]+-pooler(?:\.[a-z0-9-]+)+\.neon\.tech", url.host or ""):
        url = url.update_query_dict({"sslmode": "verify-full"})
    if (url.drivername not in ("postgres", "postgresql", "postgresql+psycopg")
            or not url.host or url.query.get("sslmode") != "verify-full"
            or set(url.query) - {"sslmode", "channel_binding"}):
        raise RuntimeError("Use managed PostgreSQL with verify-full TLS")
    ca = "/etc/ssl/certs/ca-certificates.crt"
    return url.set(drivername="postgresql+psycopg").update_query_dict({
        "sslrootcert": ca if os.path.isfile(ca) else "system"})

if hosted and os.getenv("DEMO", "0") != "0":
    raise RuntimeError("Demo disabled on hosted deployments")

_db_url = database_url(os.environ["DATABASE_URL"])
_engine_opts = {"pool_pre_ping": True, "hide_parameters": True}
if hosted:
    _engine_opts.update(
        pool_size=2,
        max_overflow=2,
        pool_recycle=300,
        connect_args={"prepare_threshold": None, "connect_timeout": 10},
    )
elif _db_url.drivername.startswith("postgresql"):
    _engine_opts.update(
        pool_size=max(1, int(os.getenv("DB_POOL_SIZE", "5"))),
        max_overflow=max(0, int(os.getenv("DB_MAX_OVERFLOW", "10"))),
        pool_recycle=max(30, int(os.getenv("DB_POOL_RECYCLE", "300"))),
        connect_args={"connect_timeout": max(1, int(os.getenv("DB_CONNECT_TIMEOUT", "10")))},
    )
engine = create_engine(_db_url, **_engine_opts)
meta = MetaData()
now = time.time

def uid():
    return uuid.uuid4().hex

def table(name, *fields):
    return Table(name, meta, C("id", String, primary_key=True, default=uid), *fields)

events = table("events", C("source", String), C("external", String), C("actor", String, index=True),
               C("context", JSON),
               C("ts", Float, index=True), C("kind", String), C("ip", String), C("size", Integer),
               C("target", String), C("authorized", Integer), C("sensitive", Integer),
               C("session", String), C("features", JSON), C("score", Integer), C("version", String),
               UniqueConstraint("source", "external"))
jobs = table("jobs", C("event", ForeignKey("events.id"), unique=True), C("created", Float, default=now),
             C("attempts", Integer, default=0), C("error", String))
cases = table("incidents", C("session", String, unique=True), C("actor", String), C("source", String),
              C("ts", Float), C("score", Integer), C("title", String), C("status", String),
              C("evidence", JSON), C("features", JSON), C("version", String))
audit = table("audit", C("ts", Float, default=now), C("who", String), C("action", String),
              C("target", String), C("note", String))
labels = table("labels", C("incident", ForeignKey("incidents.id"), unique=True),
               C("features", JSON), C("verdict", String), C("ts", Float, default=now))
models = table("models", C("ts", Float, default=now), C("state", String), C("metrics", JSON),
               C("digest", String))
tokens = table("tokens", C("who", String), C("expires", Float))
artifacts = Table("model_bytes", meta, C("id", ForeignKey("models.id"), primary_key=True),
                  C("payload", LargeBinary, nullable=False))
users = table("users", C("password", String))
heartbeat = table("worker_health", C("ts", Float))
rate_limits = Table("rate_limits", meta,
                    C("id", String, primary_key=True),
                    C("category", String, index=True, nullable=False),
                    C("window_start", Float, nullable=False),
                    C("hits", Integer, nullable=False),
                    C("blocked_until", Float, nullable=False),
                    C("expires", Float, index=True, nullable=False))
rate_events = Table("rate_events", meta,
                    C("id", String, primary_key=True),
                    C("ts", Float, index=True, nullable=False),
                    C("endpoint", String, nullable=False),
                    C("category", String, nullable=False),
                    C("client_ref", String, nullable=False),
                    C("reason", String, nullable=False),
                    C("retry_after", Integer, nullable=False),
                    C("count", Integer, nullable=False),
                    C("expires", Float, index=True, nullable=False))
device_pairings = Table("device_pairings", meta,
                        C("id", String, primary_key=True, default=uid),
                        C("code_hash", String, unique=True, nullable=False),
                        C("created_by", String, nullable=False),
                        C("created_ts", Float, nullable=False),
                        C("expires_ts", Float, index=True, nullable=False),
                        C("used_ts", Float, nullable=True),
                        C("device_id", String, nullable=True))
devices = Table("devices", meta,
                C("id", String, primary_key=True),
                C("label", String, nullable=False),
                C("status", String, nullable=False),
                C("key_version", Integer, nullable=False, default=1),
                C("paired_by", String, nullable=False),
                C("paired_origin", String, nullable=False),
                C("paired_ts", Float, nullable=False),
                C("last_seen_ts", Float, nullable=True),
                C("last_sync_ts", Float, nullable=True),
                C("pending_count", Integer, nullable=False, default=0),
                C("retry_count", Integer, nullable=False, default=0),
                C("failed_count", Integer, nullable=False, default=0),
                C("queue_capacity", Integer, nullable=False, default=0),
                C("security_log", Integer, nullable=False, default=0),
                C("defender_log", Integer, nullable=False, default=0),
                C("token_hash", String, nullable=True),
                C("session_expires_ts", Float, nullable=True))
delivery_receipts = Table("delivery_receipts", meta,
                          C("id", String, primary_key=True, default=uid),
                          C("device_id", ForeignKey("devices.id"), index=True, nullable=False),
                          C("ts", Float, index=True, nullable=False),
                          C("accepted_count", Integer, nullable=False),
                          C("duplicate_count", Integer, nullable=False),
                          C("failed_count", Integer, nullable=False),
                          C("status", String, nullable=False))
device_baselines = Table("device_baselines", meta,
                         C("device_id", String, primary_key=True),
                         C("version", String, nullable=False),
                         C("state", String, nullable=False),
                         C("sample_count", Integer, nullable=False, default=0),
                         C("confidence", Float, nullable=False, default=0.0),
                         C("last_obs_ts", Float, nullable=True),
                         C("updated_ts", Float, index=True, nullable=False),
                         C("risk_score", Integer, nullable=False, default=0),
                         C("classification", String, nullable=False, default="Normal"),
                         C("baseline_json", JSON, nullable=False),
                         C("assessment_json", JSON, nullable=True),
                         C("cooldown_json", JSON, nullable=True))

# Query-plan-verified indexes matching Alembic revision 0002_indexes.
Index("ix_jobs_pending_created", jobs.c.created,
      postgresql_where=text("attempts < 5"), sqlite_where=text("attempts < 5"))
Index("ix_incidents_ts", cases.c.ts)
Index("ix_audit_ts", audit.c.ts)
Index("ix_audit_target_ts", audit.c.target, audit.c.ts)
Index("ix_audit_action_ts", audit.c.action, audit.c.ts)
Index("ix_tokens_expires", tokens.c.expires)
Index("ix_events_source_actor_ts", events.c.source, events.c.actor, events.c.ts, events.c.external)
Index("ix_events_windows_sensors_ts", events.c.ts,
      postgresql_where=text("source = 'windows' AND kind IN ('flow', 'snapshot')"),
      sqlite_where=text("source = 'windows' AND kind IN ('flow', 'snapshot')"))
Index("ix_events_session_ts_ext", events.c.session, events.c.ts, events.c.external)

def log(c, who, action, target, note=""):
    c.execute(audit.insert().values(who=who, action=action, target=target, note=note))

def lock(c, resource):
    if c.dialect.name == "postgresql":
        c.execute(text("SELECT pg_advisory_xact_lock(hashtext(:key))"), {"key": resource})

def active(c):
    return c.execute(select(models).where(models.c.state == "active")).one()

