"""Automated backup scheduler, validation, duplicate prevention, retry, and recovery tests (Task 04C)."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from unittest.mock import patch

import pytest

import backup_scheduler
from backup_common import (
    BackupError,
    ConfigError,
    EncryptionError,
    LockBusyError,
    SCHEDULER_LOCK_FILENAME,
    file_lock,
    load_backup_config,
    read_status,
)
from test_backup import _seed_representative_sqlite


def test_scheduler_disabled_by_default_and_validates_startup_config(tmp_path: Path):
    cfg = load_backup_config(env={})
    assert cfg.enabled is False
    assert cfg.interval_hours == 24.0
    assert cfg.retention_days == 7
    assert cfg.max_count == 14

    # Scheduler exits cleanly when disabled
    assert backup_scheduler.run_scheduler(once=True, env={"BACKUP_ENABLED": "0"}) == 0

    # Rejects enabled without BACKUP_DIRECTORY
    with pytest.raises(ConfigError, match="BACKUP_DIRECTORY"):
        load_backup_config(env={"BACKUP_ENABLED": "1"}, validate_for_scheduler=True)

    # Rejects invalid numeric bounds
    with pytest.raises(ConfigError, match="BACKUP_INTERVAL_HOURS"):
        load_backup_config(env={"BACKUP_INTERVAL_HOURS": "0"})
    with pytest.raises(ConfigError, match="BACKUP_RETENTION_DAYS"):
        load_backup_config(env={"BACKUP_RETENTION_DAYS": "0"})
    with pytest.raises(ConfigError, match="BACKUP_MAX_COUNT"):
        load_backup_config(env={"BACKUP_MAX_COUNT": "0"})

    # Rejects enabled when encryption required but key missing
    with pytest.raises(EncryptionError):
        load_backup_config(
            env={
                "BACKUP_ENABLED": "1",
                "BACKUP_DIRECTORY": str(tmp_path / "b"),
                "BACKUP_ENCRYPTION_REQUIRED": "1",
            },
            validate_for_scheduler=True,
        )


def test_scheduler_cycle_tracks_status_and_recovers_after_restart(tmp_path: Path):
    src = tmp_path / "src.db"
    bdir = tmp_path / "backups"
    _seed_representative_sqlite(src, n_events=10)
    key = os.urandom(32).hex()
    env = {
        "BACKUP_ENABLED": "1",
        "BACKUP_DIRECTORY": str(bdir),
        "DATABASE_URL": f"sqlite:///{src.as_posix()}",
        "BACKUP_ENCRYPTION_REQUIRED": "1",
        "BACKUP_ENCRYPTION_KEY": key,
        "BACKUP_INTERVAL_HOURS": "24",
        "BACKUP_RETENTION_DAYS": "7",
        "BACKUP_MAX_COUNT": "14",
        "BACKUP_VERIFY_ENABLED": "1",
    }

    res = backup_scheduler.run_cycle(env=env)
    assert res["ok"] is True
    st = read_status(bdir, env=env)
    assert st["last_success_id"] == res["backup_id"]
    assert st["last_success_verified"] is True
    assert st["verified_backup_count"] == 1
    assert st["consecutive_failures"] == 0
    assert st["next_scheduled_ts"] > st["last_success_ts"]

    # After restart, next run stays scheduled ~24h ahead rather than firing immediately
    next_after_restart = backup_scheduler.compute_next_run_ts(bdir, 24.0, now_ts=st["last_success_ts"] + 60, env=env)
    assert abs(next_after_restart - (st["last_success_ts"] + 24 * 3600)) < 2.0


def test_duplicate_scheduler_prevention_and_bounded_retries(tmp_path: Path):
    src = tmp_path / "src.db"
    bdir = tmp_path / "backups"
    bdir.mkdir()
    _seed_representative_sqlite(src, n_events=5)
    env = {
        "BACKUP_ENABLED": "1",
        "BACKUP_DIRECTORY": str(bdir),
        "DATABASE_URL": f"sqlite:///{src.as_posix()}",
        "BACKUP_MAX_RETRIES": "1",
    }

    # Duplicate scheduler rejected immediately via exclusive lock
    with file_lock(bdir / SCHEDULER_LOCK_FILENAME, timeout=0.0, label="backup-scheduler"):
        with pytest.raises(LockBusyError):
            backup_scheduler.run_scheduler(once=True, env=env)

    # Bounded retries record failure state cleanly
    calls = {"n": 0}

    def always_fail(**_kw):
        calls["n"] += 1
        raise BackupError("simulated transient failure")

    with patch("backup_scheduler.create_backup", side_effect=always_fail):
        with pytest.raises(BackupError, match="after 2 attempts"):
            backup_scheduler.run_cycle(env=env)
    assert calls["n"] == 2
    st = read_status(bdir, env=env)
    assert st["consecutive_failures"] == 1
    assert st["next_scheduled_ts"] > time.time()
