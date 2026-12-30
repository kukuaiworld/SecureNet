"""Dedicated single-executor backup scheduler for Sentinel IDS (Task 04C).

Runs as its own process/container (never inside every API replica or detection worker).
Disabled by default (BACKUP_ENABLED=0). Validates destination and mandatory encryption
configuration at startup before scheduling backups.

Usage:
  python backup_scheduler.py [--once] [--json]
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Any

from backup import apply_backup_retention, create_backup
from backup_common import (
    BackupError,
    ConfigError,
    LockBusyError,
    SCHEDULER_LOCK_FILENAME,
    check_free_space_mb,
    file_lock,
    is_postgresql_url,
    load_backup_config,
    read_status,
    redact_text,
    update_status,
    utc_now_iso,
    validate_backup_directory,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")


def _try_pg_scheduler_lock(env: dict[str, str]):
    raw = (env.get("BACKUP_PG_URL") or env.get("DATABASE_URL") or "").strip()
    if not is_postgresql_url(raw):
        return None
    from sqlalchemy import create_engine, text

    eng = create_engine(raw, hide_parameters=True, pool_pre_ping=True, connect_args={"connect_timeout": 10})
    conn = eng.connect()
    acquired = conn.execute(text("SELECT pg_try_advisory_lock(hashtext('sentinel-backup-scheduler'))")).scalar_one()
    if not acquired:
        conn.close()
        eng.dispose()
        raise LockBusyError("Another backup scheduler holds the PostgreSQL advisory lock")
    return (eng, conn)


def _release_pg_scheduler_lock(handle) -> None:
    if handle is None:
        return
    eng, conn = handle
    try:
        from sqlalchemy import text

        conn.execute(text("SELECT pg_advisory_unlock(hashtext('sentinel-backup-scheduler'))"))
    except Exception:
        pass
    try:
        conn.close()
    except Exception:
        pass
    try:
        eng.dispose()
    except Exception:
        pass


def compute_next_run_ts(backup_root: Path, interval_hours: float, now_ts: float | None = None, env: dict[str, str] | None = None) -> float:
    stamp = time.time() if now_ts is None else float(now_ts)
    st = read_status(backup_root, env=env)
    last_ok = st.get("last_success_ts")
    if isinstance(last_ok, (int, float)) and last_ok > 0:
        candidate = float(last_ok) + interval_hours * 3600.0
        return max(stamp, candidate)
    return stamp


def run_cycle(
    env: dict[str, str] | None = None,
    stop_event: threading.Event | None = None,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Execute one backup + verify + backup retention cycle with bounded retries."""
    src_env = os.environ if env is None else env
    cfg = load_backup_config(env=src_env, validate_for_scheduler=True)
    backup_root = validate_backup_directory(cfg.directory, create=True)
    stamp = time.time() if now_ts is None else float(now_ts)

    free_mb = round(check_free_space_mb(backup_root), 1)
    if free_mb < cfg.min_free_space_mb:
        logging.warning("Low backup storage: %.1f MiB free (threshold %d MiB)", free_mb, cfg.min_free_space_mb)

    last_exc: Exception | None = None
    manifest: dict[str, Any] | None = None
    for attempt in range(cfg.max_retries + 1):
        if stop_event and stop_event.is_set():
            raise BackupError("Backup scheduler stopped before completion")
        try:
            manifest = create_backup(
                source=src_env.get("BACKUP_PG_URL") or src_env.get("DATABASE_URL"),
                backup_dir=backup_root,
                model_dir=src_env.get("MODEL_DIR") or None,
                verify=cfg.verify_enabled,
                timeout_seconds=cfg.timeout_seconds,
                min_free_space_mb=cfg.min_free_space_mb,
                env=src_env,
            )
            break
        except Exception as exc:
            last_exc = exc
            logging.error("Backup attempt %d/%d failed: %s", attempt + 1, cfg.max_retries + 1, redact_text(exc))
            if attempt < cfg.max_retries:
                backoff = min(30.0, 2.0 * (2 ** attempt))
                if stop_event:
                    stop_event.wait(backoff)
                else:
                    time.sleep(backoff)

    if manifest is None:
        st = read_status(backup_root, env=src_env)
        failures = int(st.get("consecutive_failures", 0)) + 1
        retry_next = time.time() + min(cfg.interval_hours * 3600.0, max(300.0, 60.0 * (2 ** min(failures, 5))))
        update_status(
            backup_root,
            {
                "consecutive_failures": failures,
                "next_scheduled_ts": retry_next,
                "next_scheduled_at": utc_now_iso(retry_next),
                "scheduler_heartbeat_ts": time.time(),
            },
            env=src_env,
        )
        raise BackupError(f"Backup cycle failed after {cfg.max_retries + 1} attempts: {redact_text(last_exc)}")

    ret_res = apply_backup_retention(
        backup_root,
        retention_days=cfg.retention_days,
        max_count=cfg.max_count,
        apply=True,
        now_ts=stamp,
        env=src_env,
    )
    next_ts = float(manifest["created_ts"]) + cfg.interval_hours * 3600.0
    update_status(
        backup_root,
        {
            "next_scheduled_ts": next_ts,
            "next_scheduled_at": utc_now_iso(next_ts),
            "scheduler_heartbeat_ts": time.time(),
            "consecutive_failures": 0,
        },
        env=src_env,
    )
    return {"ok": True, "backup_id": manifest["backup_id"], "retention": ret_res, "next_scheduled_at": utc_now_iso(next_ts)}


def run_scheduler(once: bool = False, env: dict[str, str] | None = None) -> int:
    src_env = os.environ if env is None else env
    cfg = load_backup_config(env=src_env, validate_for_scheduler=True)
    if not cfg.enabled:
        logging.info("Backup scheduler disabled (BACKUP_ENABLED=0). Exiting cleanly.")
        return 0

    backup_root = validate_backup_directory(cfg.directory, create=True)
    lock_path = backup_root / SCHEDULER_LOCK_FILENAME
    stop_event = threading.Event()

    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, lambda *_: stop_event.set())
        signal.signal(signal.SIGINT, lambda *_: stop_event.set())

    pg_lock = None
    with file_lock(lock_path, timeout=0.0, label="backup-scheduler"):
        try:
            pg_lock = _try_pg_scheduler_lock(src_env)
            update_status(
                backup_root,
                {
                    "scheduler_pid": os.getpid(),
                    "scheduler_heartbeat_ts": time.time(),
                    "scheduler_started_at": utc_now_iso(),
                },
                env=src_env,
            )

            if once:
                res = run_cycle(env=src_env, stop_event=stop_event)
                logging.info("Completed scheduled backup %s (next=%s)", res["backup_id"], res["next_scheduled_at"])
                return 0

            while not stop_event.is_set():
                next_ts = compute_next_run_ts(backup_root, cfg.interval_hours, env=src_env)
                update_status(
                    backup_root,
                    {
                        "next_scheduled_ts": next_ts,
                        "next_scheduled_at": utc_now_iso(next_ts),
                        "scheduler_heartbeat_ts": time.time(),
                    },
                    env=src_env,
                )
                wait_s = next_ts - time.time()
                if wait_s > 0:
                    stop_event.wait(min(wait_s, 60.0))
                    continue
                try:
                    res = run_cycle(env=src_env, stop_event=stop_event)
                    logging.info("Scheduled backup succeeded: %s (next=%s)", res["backup_id"], res["next_scheduled_at"])
                except BackupError as exc:
                    logging.error("Scheduled backup cycle failed: %s", redact_text(exc))
                    stop_event.wait(60.0)
            return 0
        finally:
            _release_pg_scheduler_lock(pg_lock)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sentinel IDS single-executor backup scheduler (Task 04C)")
    parser.add_argument("--once", action="store_true", help="Run a single scheduled backup cycle and exit")
    parser.add_argument("--json", action="store_true", help="Emit JSON output (with --once)")
    args = parser.parse_args(argv)

    try:
        if args.once and args.json:
            cfg = load_backup_config(validate_for_scheduler=True)
            if not cfg.enabled:
                print(json.dumps({"ok": True, "enabled": False, "message": "Scheduler disabled"}))
                return 0
            backup_root = validate_backup_directory(cfg.directory, create=True)
            with file_lock(backup_root / SCHEDULER_LOCK_FILENAME, timeout=0.0, label="backup-scheduler"):
                pg_lock = _try_pg_scheduler_lock(dict(os.environ))
                try:
                    res = run_cycle()
                    print(json.dumps(res, indent=2))
                    return 0
                finally:
                    _release_pg_scheduler_lock(pg_lock)
        return run_scheduler(once=args.once)
    except (ConfigError, LockBusyError, BackupError) as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": redact_text(exc)}, indent=2))
        else:
            print(f"FAIL: {redact_text(exc)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
