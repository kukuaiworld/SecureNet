import os
import time
import uuid
from sqlalchemy import (create_engine, MetaData, Table, Column as C, String, Float,
                        Integer, JSON, ForeignKey, UniqueConstraint, text, select)

engine = create_engine(os.environ["DATABASE_URL"], pool_pre_ping=True)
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
               C("session", String, index=True), C("features", JSON), C("score", Integer), C("version", String),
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
users = table("users", C("password", String))
heartbeat = table("worker_health", C("ts", Float))

def log(c, who, action, target, note=""):
    c.execute(audit.insert().values(who=who, action=action, target=target, note=note))

def lock(c, resource):
    if c.dialect.name == "postgresql":
        c.execute(text("SELECT pg_advisory_xact_lock(hashtext(:key))"), {"key": resource})

def active(c):
    return c.execute(select(models).where(models.c.state == "active")).one()

