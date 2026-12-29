"""Dependency-aware, dry-run-by-default data retention manager for Sentinel IDS (Task 04C).

Classifies all 15 application tables plus backup history. Preserves open, flagged, and
inconclusive incidents, investigation holds, associated evidence, pending and failed jobs,
confirmed training labels, active and rollback ML models, active devices, and user accounts.

Usage:
  python retention.py preview [--source URL] [--backup-dir DIR] [--json]
  python retention.py apply --source URL --backup-dir DIR --confirm-non-production [--json]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, inspect, text

from backup_common import (
    BackupError,
    ConfigError,
    RETENTION_LOCK_FILENAME,
    file_lock,
    is_agent_db_path,
    is_postgresql_url,
    is_sqlite_url,
    load_backup_config,
    parse_bool_env,
    parse_int_env,
    redact_text,
    sqlite_path_from_url,
    utc_now_iso,
    validate_backup_directory,
)


@dataclass(frozen=True)
class RetentionPolicy:
    raw_events_days: int = 30
    closed_incidents_days: int = 90
    audit_days: int = 180
    delivery_receipts_days: int = 30
    cleanup_expired_tokens: bool = True
    expired_token_grace_hours: int = 0
    expired_pairing_days: int = 7
    stale_heartbeat_hours: int = 24
    keep_rollback_models: int = 3
    batch_size: int = 500
    max_backup_age_hours: int = 24
    apply_enabled: bool = False

    def public_dict(self) -> dict[str, Any]:
        return asdict(self)


def load_retention_policy(env: dict[str, str] | None = None) -> RetentionPolicy:
    src = os.environ if env is None else env
    return RetentionPolicy(
        raw_events_days=parse_int_env("RETENTION_RAW_EVENTS_DAYS", 30, 1, 3650, src),
        closed_incidents_days=parse_int_env("RETENTION_CLOSED_INCIDENTS_DAYS", 90, 1, 3650, src),
        audit_days=parse_int_env("RETENTION_AUDIT_DAYS", 180, 7, 3650, src),
        delivery_receipts_days=parse_int_env("RETENTION_DELIVERY_RECEIPTS_DAYS", 30, 1, 3650, src),
        cleanup_expired_tokens=parse_bool_env("RETENTION_CLEANUP_EXPIRED_TOKENS", True, src),
        expired_token_grace_hours=parse_int_env("RETENTION_EXPIRED_TOKEN_GRACE_HOURS", 0, 0, 720, src),
        expired_pairing_days=parse_int_env("RETENTION_EXPIRED_PAIRING_DAYS", 7, 1, 365, src),
        stale_heartbeat_hours=parse_int_env("RETENTION_STALE_HEARTBEAT_HOURS", 24, 1, 720, src),
        keep_rollback_models=parse_int_env("RETENTION_KEEP_ROLLBACK_MODELS", 3, 1, 100, src),
        batch_size=parse_int_env("RETENTION_BATCH_SIZE", 500, 10, 10000, src),
        max_backup_age_hours=parse_int_env("RETENTION_MAX_BACKUP_AGE_HOURS", 24, 1, 168, src),
        apply_enabled=parse_bool_env("RETENTION_APPLY_ENABLED", False, src),
    )


def _load_holds(
    hold_incidents: list[str] | None = None,
    hold_actors: list[str] | None = None,
    hold_sessions: list[str] | None = None,
    hold_file: str | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, set[str]]:
    src = os.environ if env is None else env
    holds: dict[str, set[str]] = {
        "incidents": set(hold_incidents or ()),
        "actors": {a.lower() for a in (hold_actors or ())},
        "sessions": set(hold_sessions or ()),
    }
    for env_key, hkey in (
        ("RETENTION_HOLD_INCIDENTS", "incidents"),
        ("RETENTION_HOLD_ACTORS", "actors"),
        ("RETENTION_HOLD_SESSIONS", "sessions"),
    ):
        raw = (src.get(env_key) or "").strip()
        if raw:
            for item in raw.split(","):
                clean = item.strip()
                if clean:
                    holds[hkey].add(clean.lower() if hkey == "actors" else clean)
    if hold_file:
        data = json.loads(Path(hold_file).read_text(encoding="utf-8"))
        if isinstance(data, dict):
            for k in ("incidents", "actors", "sessions"):
                for item in data.get(k, ()):
                    clean = str(item).strip()
                    if clean:
                        holds[k].add(clean.lower() if k == "actors" else clean)
    return holds


def _parse_json_obj(val: Any) -> dict[str, Any]:
    if isinstance(val, dict):
        return val
    if isinstance(val, str):
        try:
            parsed = json.loads(val)
            return parsed if isinstance(parsed, dict) else {}
        except ValueError:
            return {}
    return {}


def _table_names(conn) -> set[str]:
    return set(inspect(conn).get_table_names())


def _compute_plan(conn, policy: RetentionPolicy, now_ts: float, holds: dict[str, set[str]]) -> dict[str, Any]:
    tables = _table_names(conn)
    events_cutoff = now_ts - policy.raw_events_days * 86400.0
    inc_cutoff = now_ts - policy.closed_incidents_days * 86400.0
    audit_cutoff = now_ts - policy.audit_days * 86400.0
    receipts_cutoff = now_ts - policy.delivery_receipts_days * 86400.0
    token_cutoff = now_ts - policy.expired_token_grace_hours * 3600.0
    pairing_cutoff = now_ts - policy.expired_pairing_days * 86400.0
    hb_cutoff = now_ts - policy.stale_heartbeat_hours * 3600.0

    # Protected incidents: open, flagged, inconclusive, linked to labels, held, or newer than closed cutoff
    labeled_incident_ids: set[str] = set()
    if "labels" in tables:
        labeled_incident_ids = {
            str(r[0]) for r in conn.execute(text("SELECT incident FROM labels WHERE incident IS NOT NULL")).all()
        }

    protected_incident_ids: set[str] = set()
    protected_sessions: set[str] = set(holds["sessions"])
    protected_event_ids: set[str] = set()
    eligible_incident_ids: list[str] = []

    inc_counts = {"open_flagged_inconclusive": 0, "labeled": 0, "held": 0, "recent_closed": 0}
    if "incidents" in tables:
        rows = conn.execute(text("SELECT id, session, actor, ts, status, evidence FROM incidents")).all()
        for inc_id, sess, actor, ts_val, status, evidence in rows:
            sid = str(inc_id)
            actor_low = (actor or "").lower()
            is_openish = status not in ("malicious", "benign")
            is_labeled = sid in labeled_incident_ids
            is_held = (
                sid in holds["incidents"]
                or actor_low in holds["actors"]
                or (sess and str(sess) in holds["sessions"])
            )
            is_recent = ts_val is not None and float(ts_val) >= inc_cutoff

            if is_openish or is_labeled or is_held or is_recent:
                protected_incident_ids.add(sid)
                if is_openish:
                    inc_counts["open_flagged_inconclusive"] += 1
                if is_labeled:
                    inc_counts["labeled"] += 1
                if is_held:
                    inc_counts["held"] += 1
                if not is_openish and is_recent:
                    inc_counts["recent_closed"] += 1
                if sess:
                    protected_sessions.add(str(sess))
                ev_obj = _parse_json_obj(evidence)
                for ev_id in ev_obj.get("event_ids") or ():
                    protected_event_ids.add(str(ev_id))
            else:
                eligible_incident_ids.append(sid)

    # All events referenced by pending or failed jobs are strictly protected
    job_event_ids: set[str] = set()
    pending_jobs = 0
    failed_jobs = 0
    if "jobs" in tables:
        for ev_id, attempts in conn.execute(text("SELECT event, attempts FROM jobs")).all():
            if ev_id is not None:
                job_event_ids.add(str(ev_id))
            if (attempts or 0) < 5:
                pending_jobs += 1
            else:
                failed_jobs += 1
        protected_event_ids |= job_event_ids

    # Eligible raw/processed events older than cutoff and NOT protected
    eligible_event_ids: list[str] = []
    protected_events_count = 0
    if "events" in tables:
        ev_rows = conn.execute(
            text("SELECT id, actor, session, ts FROM events WHERE ts < :cutoff ORDER BY ts, id"),
            {"cutoff": events_cutoff},
        ).all()
        for ev_id, actor, sess, _ts in ev_rows:
            eid = str(ev_id)
            actor_low = (actor or "").lower()
            if (
                eid in protected_event_ids
                or (sess and str(sess) in protected_sessions)
                or actor_low in holds["actors"]
            ):
                protected_events_count += 1
            else:
                eligible_event_ids.append(eid)

    # Audit logs older than cutoff, excluding preserved incident targets and held actors
    eligible_audit_ids: list[str] = []
    protected_audit_count = 0
    if "audit" in tables:
        aud_rows = conn.execute(
            text("SELECT id, who, target, action FROM audit WHERE ts < :cutoff ORDER BY ts, id"),
            {"cutoff": audit_cutoff},
        ).all()
        for aid, who_val, target, _action in aud_rows:
            who_low = (who_val or "").lower()
            target_str = "" if target is None else str(target)
            if target_str in protected_incident_ids or target_str.lower() in holds["actors"] or who_low in holds["actors"]:
                protected_audit_count += 1
            else:
                eligible_audit_ids.append(str(aid))

    # Expired authentication tokens
    eligible_token_ids: list[str] = []
    if policy.cleanup_expired_tokens and "tokens" in tables:
        eligible_token_ids = [
            str(r[0])
            for r in conn.execute(
                text("SELECT id FROM tokens WHERE expires <= :cutoff ORDER BY expires, id"),
                {"cutoff": token_cutoff},
            ).all()
        ]

    # Expired rate_limits and rate_events (aligned with existing API cleanup)
    eligible_rate_limit_ids: list[str] = []
    if "rate_limits" in tables:
        eligible_rate_limit_ids = [
            str(r[0])
            for r in conn.execute(
                text("SELECT id FROM rate_limits WHERE expires <= :now_ts ORDER BY expires, id"),
                {"now_ts": now_ts},
            ).all()
        ]
    eligible_rate_event_ids: list[str] = []
    if "rate_events" in tables:
        eligible_rate_event_ids = [
            str(r[0])
            for r in conn.execute(
                text("SELECT id FROM rate_events WHERE expires <= :now_ts ORDER BY expires, id"),
                {"now_ts": now_ts},
            ).all()
        ]

    # Expired unused device pairing codes
    eligible_pairing_ids: list[str] = []
    if "device_pairings" in tables:
        eligible_pairing_ids = [
            str(r[0])
            for r in conn.execute(
                text(
                    "SELECT id FROM device_pairings "
                    "WHERE used_ts IS NULL AND expires_ts <= :cutoff ORDER BY expires_ts, id"
                ),
                {"cutoff": pairing_cutoff},
            ).all()
        ]

    # Delivery receipt history older than cutoff
    eligible_receipt_ids: list[str] = []
    if "delivery_receipts" in tables:
        eligible_receipt_ids = [
            str(r[0])
            for r in conn.execute(
                text("SELECT id FROM delivery_receipts WHERE ts < :cutoff ORDER BY ts, id"),
                {"cutoff": receipts_cutoff},
            ).all()
        ]

    # Stale worker heartbeat rows (online heartbeats always preserved)
    eligible_hb_ids: list[str] = []
    if "worker_health" in tables:
        eligible_hb_ids = [
            str(r[0])
            for r in conn.execute(
                text("SELECT id FROM worker_health WHERE ts <= :cutoff ORDER BY ts, id"),
                {"cutoff": hb_cutoff},
            ).all()
        ]

    # Models & model_bytes always preserved by default (active + candidate + rollback models)
    active_models = 0
    retired_models = 0
    if "models" in tables:
        active_models = int(conn.execute(text("SELECT COUNT(*) FROM models WHERE state='active'")).scalar_one())
        retired_models = int(conn.execute(text("SELECT COUNT(*) FROM models WHERE state='retired'")).scalar_one())
    device_count = int(conn.execute(text("SELECT COUNT(*) FROM devices")).scalar_one()) if "devices" in tables else 0
    user_count = int(conn.execute(text("SELECT COUNT(*) FROM users")).scalar_one()) if "users" in tables else 0

    eligible_ids = {
        "events": eligible_event_ids,
        "incidents": eligible_incident_ids,
        "audit": eligible_audit_ids,
        "tokens": eligible_token_ids,
        "rate_limits": eligible_rate_limit_ids,
        "rate_events": eligible_rate_event_ids,
        "device_pairings": eligible_pairing_ids,
        "delivery_receipts": eligible_receipt_ids,
        "worker_health": eligible_hb_ids,
    }
    eligible_counts = {k: len(v) for k, v in eligible_ids.items()}

    return {
        "eligible_ids": eligible_ids,
        "eligible_counts": eligible_counts,
        "total_eligible": sum(eligible_counts.values()),
        "protected_counts": {
            "preserved_incidents": len(protected_incident_ids),
            "incident_breakdown": inc_counts,
            "protected_old_events": protected_events_count,
            "protected_old_audit": protected_audit_count,
            "pending_jobs": pending_jobs,
            "failed_jobs": failed_jobs,
            "training_labels": len(labeled_incident_ids),
            "active_models": active_models,
            "retired_models": retired_models,
            "devices": device_count,
            "users": user_count,
        },
        "holds_active": {k: len(v) for k, v in holds.items()},
    }


def _db_storage_estimate(conn) -> dict[str, Any]:
    if conn.dialect.name == "sqlite":
        page_size = int(conn.execute(text("PRAGMA page_size")).scalar_one())
        page_count = int(conn.execute(text("PRAGMA page_count")).scalar_one())
        freelist = int(conn.execute(text("PRAGMA freelist_count")).scalar_one())
        return {
            "dialect": "sqlite",
            "database_size_bytes": page_size * page_count,
            "reclaimable_free_pages_bytes": page_size * freelist,
            "vacuum_performed": False,
        }
    size = int(conn.execute(text("SELECT pg_database_size(current_database())")).scalar_one())
    return {
        "dialect": conn.dialect.name,
        "database_size_bytes": size,
        "reclaimable_free_pages_bytes": None,
        "vacuum_performed": False,
    }


def preview_retention_summary(conn, policy: RetentionPolicy | None = None, now_ts: float | None = None) -> dict[str, Any]:
    """Read-only summary helper suitable for the admin Storage & Backups dashboard."""
    pol = policy or load_retention_policy()
    stamp = time.time() if now_ts is None else float(now_ts)
    holds = _load_holds()
    plan = _compute_plan(conn, pol, stamp, holds)
    return {
        "dry_run_only": not pol.apply_enabled,
        "apply_enabled": pol.apply_enabled,
        "policy": pol.public_dict(),
        "eligible_counts": plan["eligible_counts"],
        "total_eligible": plan["total_eligible"],
        "protected_counts": plan["protected_counts"],
        "holds_active": plan["holds_active"],
        "computed_at": utc_now_iso(stamp),
    }


def _delete_in_batches(engine, table_name: str, ids: list[str], batch_size: int) -> int:
    if not ids:
        return 0
    deleted = 0
    for i in range(0, len(ids), batch_size):
        batch = ids[i : i + batch_size]
        placeholders = ", ".join(f":id_{j}" for j in range(len(batch)))
        params = {f"id_{j}": val for j, val in enumerate(batch)}
        with engine.begin() as c:
            res = c.execute(text(f'DELETE FROM "{table_name}" WHERE id IN ({placeholders})'), params)
            deleted += int(res.rowcount or 0)
    return deleted


def _log_retention_audit(engine, action: str, note: str) -> None:
    try:
        with engine.begin() as c:
            if "audit" not in _table_names(c):
                return
            c.execute(
                text(
                    "INSERT INTO audit (id, ts, who, action, target, note) "
                    "VALUES (:id, :ts, 'retention', :action, 'database', :note)"
                ),
                {"id": uuid.uuid4().hex, "ts": time.time(), "action": action, "note": note[:500]},
            )
    except Exception:
        pass


def run_retention(
    source_url: str,
    policy: RetentionPolicy | None = None,
    apply: bool = False,
    backup_dir: str | Path | None = None,
    confirm_non_production: bool = False,
    hold_incidents: list[str] | None = None,
    hold_actors: list[str] | None = None,
    hold_sessions: list[str] | None = None,
    hold_file: str | None = None,
    now_ts: float | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Preview (default) or safely apply bounded dependency-aware retention cleanup."""
    src_env = os.environ if env is None else env
    pol = policy or load_retention_policy(src_env)
    stamp = time.time() if now_ts is None else float(now_ts)
    holds = _load_holds(hold_incidents, hold_actors, hold_sessions, hold_file, env=src_env)

    # Normalize source URL and guard against agent.db
    if is_sqlite_url(source_url):
        sp = sqlite_path_from_url(source_url)
        if is_agent_db_path(sp):
            raise ConfigError("Refusing to run retention against Windows agent.db")
        engine_name = "sqlite"
        normalized_url = source_url
        lock_base = sp.parent
    elif is_postgresql_url(source_url):
        engine_name = "postgresql"
        normalized_url = source_url
        lock_base = Path(backup_dir) if backup_dir else Path(os.getenv("TMPDIR") or os.getenv("TEMP") or ".")
    else:
        sp = Path(source_url)
        if is_agent_db_path(sp):
            raise ConfigError("Refusing to run retention against Windows agent.db")
        engine_name = "sqlite"
        normalized_url = f"sqlite:///{sp.resolve().as_posix()}"
        lock_base = sp.parent

    # Safety gates before ANY destructive deletion
    backup_gate_info: dict[str, Any] = {"required": apply, "ok": not apply, "backup_id": None}
    if apply:
        if not (confirm_non_production or pol.apply_enabled):
            raise ConfigError(
                "Destructive retention requires --confirm-non-production or RETENTION_APPLY_ENABLED=1"
            )
        if not backup_dir:
            raise ConfigError("Destructive retention requires a verified recent backup (--backup-dir)")
        bdir = validate_backup_directory(backup_dir, create=False)
        from backup import latest_verified_backup

        recent = latest_verified_backup(
            bdir, engine=engine_name, max_age_hours=pol.max_backup_age_hours, now_ts=stamp
        )
        if not recent:
            raise BackupError(
                f"No verified {engine_name} backup within the last {pol.max_backup_age_hours}h; aborting retention apply"
            )
        backup_gate_info = {"required": True, "ok": True, "backup_id": recent["backup_id"]}

    lock_path = (validate_backup_directory(backup_dir, create=False) if backup_dir else lock_base) / RETENTION_LOCK_FILENAME
    with file_lock(lock_path, timeout=0.0, label="retention"):
        eng = create_engine(normalized_url, hide_parameters=True, pool_pre_ping=True)
        try:
            if engine_name == "postgresql":
                with eng.begin() as c:
                    acquired = c.execute(text("SELECT pg_try_advisory_xact_lock(hashtext('sentinel-retention'))")).scalar_one()
                    if not acquired:
                        raise BackupError("Another retention run holds the PostgreSQL advisory lock")
            with eng.connect() as c:
                before_storage = _db_storage_estimate(c)
                plan = _compute_plan(c, pol, stamp, holds)

            deleted_counts: dict[str, int] = {}
            if apply:
                # Delete in safe child-before-parent order (never touches labels, jobs, models, devices, users)
                delete_order = (
                    "delivery_receipts",
                    "device_pairings",
                    "rate_events",
                    "rate_limits",
                    "tokens",
                    "worker_health",
                    "audit",
                    "incidents",
                    "events",
                )
                for tbl in delete_order:
                    ids = plan["eligible_ids"].get(tbl, [])
                    deleted_counts[tbl] = _delete_in_batches(eng, tbl, ids, pol.batch_size)
                _log_retention_audit(
                    eng,
                    "retention_applied",
                    f"backup={backup_gate_info['backup_id']} deleted={json.dumps(deleted_counts, sort_keys=True)}",
                )
            else:
                _log_retention_audit(
                    eng,
                    "retention_dry_run",
                    f"eligible={json.dumps(plan['eligible_counts'], sort_keys=True)}",
                )

            with eng.connect() as c:
                after_storage = _db_storage_estimate(c)

            return {
                "ok": True,
                "mode": "apply" if apply else "dry_run",
                "engine": engine_name,
                "executed_at": utc_now_iso(stamp),
                "policy": pol.public_dict(),
                "backup_gate": backup_gate_info,
                "eligible_counts": plan["eligible_counts"],
                "total_eligible": plan["total_eligible"],
                "deleted_counts": deleted_counts,
                "total_deleted": sum(deleted_counts.values()),
                "protected_counts": plan["protected_counts"],
                "holds_active": plan["holds_active"],
                "storage_before": before_storage,
                "storage_after": after_storage,
                "note": "No automatic VACUUM performed. Reclaimable space is reused by subsequent writes.",
            }
        finally:
            eng.dispose()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sentinel IDS Data Retention Manager (Task 04C)")
    sub = parser.add_subparsers(dest="command", required=True)

    for cmd in ("preview", "apply"):
        p = sub.add_parser(cmd, help="Dry-run preview" if cmd == "preview" else "Apply bounded retention cleanup")
        p.add_argument("--source", default=None, help="Database URL or SQLite path (defaults to DATABASE_URL)")
        p.add_argument("--backup-dir", default=None, help="Backup directory (required for apply)")
        p.add_argument("--hold-incident", action="append", default=[])
        p.add_argument("--hold-actor", action="append", default=[])
        p.add_argument("--hold-session", action="append", default=[])
        p.add_argument("--hold-file", default=None)
        p.add_argument("--json", action="store_true")
        if cmd == "apply":
            p.add_argument("--confirm-non-production", action="store_true", help="Explicit confirmation flag for destructive retention")

    args = parser.parse_args(argv)
    try:
        cfg = load_backup_config(validate_for_scheduler=False)
        src = (args.source or os.getenv("DATABASE_URL") or "").strip()
        if not src:
            raise ConfigError("Provide --source or set DATABASE_URL")
        res = run_retention(
            src,
            apply=(args.command == "apply"),
            backup_dir=args.backup_dir or cfg.directory or None,
            confirm_non_production=bool(getattr(args, "confirm_non_production", False)),
            hold_incidents=args.hold_incident,
            hold_actors=args.hold_actor,
            hold_sessions=args.hold_session,
            hold_file=args.hold_file,
        )
    except BackupError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": redact_text(exc)}, indent=2))
        else:
            print(f"FAIL: {redact_text(exc)}", file=sys.stderr)
        return 1

    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
