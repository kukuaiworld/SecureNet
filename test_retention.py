"""Data retention dry-run, dependency preservation, backup gate, and batch deletion tests (Task 04C)."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path

import pytest

import backup
import retention
from backup_common import BackupError, ConfigError, LockBusyError, RETENTION_LOCK_FILENAME, file_lock
from test_backup import _init_head_sqlite


def _seed_retention_db(db_path: Path, now_ts: float) -> None:
    _init_head_sqlite(db_path)
    day = 86400.0
    old_ev_ts = now_ts - 45 * day
    old_closed_ts = now_ts - 120 * day
    old_audit_ts = now_ts - 220 * day
    old_receipt_ts = now_ts - 45 * day
    fresh_ts = now_ts - 2 * day
    blob = b"model-blob-active"
    blob_sha = hashlib.sha256(blob).hexdigest()

    with closing(sqlite3.connect(str(db_path))) as conn:
        conn.execute("PRAGMA foreign_keys=ON")
        conn.executemany(
            "INSERT INTO users (id, password) VALUES (?, ?)",
            [("viewer", "h"), ("analyst", "h"), ("admin", "h")],
        )
        conn.executemany(
            "INSERT INTO models (id, ts, state, metrics, digest) VALUES (?, ?, ?, '{}', ?)",
            [("m-active", old_audit_ts, "active", blob_sha), ("m-retired", old_audit_ts, "retired", blob_sha)],
        )
        conn.execute("INSERT INTO model_bytes (id, payload) VALUES ('m-active', ?)", (blob,))
        conn.execute(
            "INSERT INTO devices (id, label, status, key_version, paired_by, paired_origin, paired_ts, last_seen_ts, last_sync_ts, pending_count, retry_count, failed_count, queue_capacity, security_log, defender_log, token_hash, session_expires_ts) "
            "VALUES ('001122334455', 'PC', 'paired', 1, 'admin', 'http://127.0.0.1:8000', ?, ?, ?, 0, 0, 0, 5000, 0, 1, NULL, NULL)",
            (old_audit_ts, fresh_ts, fresh_ts),
        )
        # Events:
        events_data = [
            ("ev-old-orphan", "e1", "plain.user", old_ev_ts, "s-old-orphan"),
            ("ev-old-open", "e2", "user.open", old_ev_ts, "s-open"),
            ("ev-old-flagged", "e3", "user.flag", old_ev_ts, "s-flagged"),
            ("ev-old-inconc", "e4", "user.inc", old_ev_ts, "s-inconc"),
            ("ev-old-labeled", "e5", "user.lbl", old_closed_ts, "s-labeled"),
            ("ev-old-pending-job", "e6", "user.pj", old_ev_ts, "s-pj"),
            ("ev-old-failed-job", "e7", "user.fj", old_ev_ts, "s-fj"),
            ("ev-old-held", "e8", "held.actor", old_ev_ts, "s-held"),
            ("ev-old-recent-closed", "e9", "user.rc", old_ev_ts, "s-rc"),
            ("ev-fresh", "e10", "plain.user", fresh_ts, "s-fresh"),
        ]
        for eid, ext, actor, ts_v, sess in events_data:
            conn.execute(
                "INSERT INTO events (id, source, external, actor, context, ts, kind, ip, size, target, authorized, sensitive, session, features, score, version) "
                "VALUES (?, 'gateway', ?, ?, '{}', ?, 'access', '192.0.2.1', 0, 'r', 1, 0, ?, '{}', 20, 'm-active')",
                (eid, ext, actor, ts_v, sess),
            )
        # Jobs: pending + failed must both be preserved
        conn.execute("INSERT INTO jobs (id, event, created, attempts, error) VALUES ('j-pend', 'ev-old-pending-job', ?, 1, NULL)", (old_ev_ts,))
        conn.execute("INSERT INTO jobs (id, event, created, attempts, error) VALUES ('j-fail', 'ev-old-failed-job', ?, 5, 'ValueError')", (old_ev_ts,))
        # Incidents:
        inc_data = [
            ("inc-open", "s-open", "user.open", old_closed_ts, "open", ["ev-old-open"]),
            ("inc-flagged", "s-flagged", "user.flag", old_closed_ts, "flagged", ["ev-old-flagged"]),
            ("inc-inconc", "s-inconc", "user.inc", old_closed_ts, "inconclusive", ["ev-old-inconc"]),
            ("inc-labeled", "s-labeled", "user.lbl", old_closed_ts, "malicious", ["ev-old-labeled"]),
            ("inc-old-closed", "s-old-closed", "plain.user", old_closed_ts, "benign", []),
            ("inc-recent-closed", "s-rc", "user.rc", now_ts - 40 * day, "benign", ["ev-old-recent-closed"]),
            ("inc-held", "s-held", "held.actor", old_closed_ts, "malicious", ["ev-old-held"]),
        ]
        for iid, sess, actor, ts_v, status, ev_ids in inc_data:
            conn.execute(
                "INSERT INTO incidents (id, session, actor, source, ts, score, title, status, evidence, features, version) "
                "VALUES (?, ?, ?, 'gateway', ?, 85, 'Alert', ?, ?, '{}', 'm-active')",
                (iid, sess, actor, ts_v, status, json.dumps({"event_ids": ev_ids})),
            )
        conn.execute("INSERT INTO labels (id, incident, features, verdict, ts) VALUES ('lbl-1', 'inc-labeled', '{}', 'malicious', ?)", (old_closed_ts,))
        # Audit:
        conn.executemany(
            "INSERT INTO audit (id, ts, who, action, target, note) VALUES (?, ?, ?, 'note', ?, 'x')",
            [
                ("aud-old-plain", old_audit_ts, "system", "misc"),
                ("aud-old-open", old_audit_ts, "analyst", "inc-open"),
                ("aud-old-labeled", old_audit_ts, "analyst", "inc-labeled"),
                ("aud-fresh", fresh_ts, "system", "misc"),
            ],
        )
        # Tokens:
        conn.executemany(
            "INSERT INTO tokens (id, who, expires) VALUES (?, 'admin', ?)",
            [("tok-expired", now_ts - 3600), ("tok-active", now_ts + 3600)],
        )
        # Rate limits & events:
        conn.executemany(
            "INSERT INTO rate_limits (id, category, window_start, hits, blocked_until, expires) VALUES (?, 'login', ?, 1, 0, ?)",
            [("rl-exp", old_ev_ts, now_ts - 60), ("rl-act", fresh_ts, now_ts + 300)],
        )
        conn.executemany(
            "INSERT INTO rate_events (id, ts, endpoint, category, client_ref, reason, retry_after, count, expires) VALUES (?, ?, '/api/login', 'login', 'abc', 'rate', 5, 1, ?)",
            [("re-exp", old_ev_ts, now_ts - 60), ("re-act", fresh_ts, now_ts + 300)],
        )
        # Pairings:
        conn.executemany(
            "INSERT INTO device_pairings (id, code_hash, created_by, created_ts, expires_ts, used_ts, device_id) VALUES (?, ?, 'admin', ?, ?, ?, NULL)",
            [
                ("p-exp-unused", "h1", old_ev_ts, now_ts - 10 * day, None),
                ("p-used", "h2", old_ev_ts, now_ts - 10 * day, old_ev_ts + 10),
                ("p-active", "h3", fresh_ts, now_ts + 300, None),
            ],
        )
        # Receipts:
        conn.executemany(
            "INSERT INTO delivery_receipts (id, device_id, ts, accepted_count, duplicate_count, failed_count, status) VALUES (?, '001122334455', ?, 1, 0, 0, 'accepted')",
            [("rc-old", old_receipt_ts), ("rc-fresh", fresh_ts)],
        )
        # Heartbeats:
        conn.executemany(
            "INSERT INTO worker_health (id, ts) VALUES (?, ?)",
            [("w-stale", now_ts - 48 * 3600), ("w-online", now_ts - 2)],
        )
        conn.commit()


def test_retention_dry_run_safety_gates_and_dependency_preservation(tmp_path: Path):
    db_path = tmp_path / "ret.db"
    bdir = tmp_path / "backups"
    now_ts = time.time()
    _seed_retention_db(db_path, now_ts)

    # 1. Dry-run by default deletes zero rows and reports exact eligibility
    dry = retention.run_retention(
        f"sqlite:///{db_path.as_posix()}",
        hold_actors=["held.actor"],
        now_ts=now_ts,
    )
    assert dry["mode"] == "dry_run"
    assert dry["deleted_counts"] == {}
    assert dry["eligible_counts"] == {
        "events": 1,  # ONLY ev-old-orphan!
        "incidents": 1,  # ONLY inc-old-closed!
        "audit": 1,  # ONLY aud-old-plain!
        "tokens": 1,
        "rate_limits": 1,
        "rate_events": 1,
        "device_pairings": 1,  # ONLY p-exp-unused!
        "delivery_receipts": 1,
        "worker_health": 1,
    }
    assert dry["protected_counts"]["training_labels"] == 1
    assert dry["protected_counts"]["pending_jobs"] == 1
    assert dry["protected_counts"]["failed_jobs"] == 1
    assert dry["protected_counts"]["active_models"] == 1
    assert dry["protected_counts"]["retired_models"] == 1
    assert dry["storage_before"]["vacuum_performed"] is False

    # 2. Apply refuses without --confirm-non-production
    with pytest.raises(ConfigError, match="confirm-non-production"):
        retention.run_retention(str(db_path), apply=True, backup_dir=bdir, now_ts=now_ts)

    # 3. Apply refuses without a recent verified backup
    bdir.mkdir()
    with pytest.raises(BackupError, match="No verified sqlite backup"):
        retention.run_retention(
            str(db_path),
            apply=True,
            backup_dir=bdir,
            confirm_non_production=True,
            now_ts=now_ts,
        )

    # Create verified backup first
    bk = backup.create_backup(source=str(db_path), backup_dir=bdir, verify=True, env={})
    assert bk["verification"]["status"] == "verified"

    # 4. Concurrent retention lock prevents overlap
    with file_lock(bdir / RETENTION_LOCK_FILENAME, timeout=0.0, label="retention"):
        with pytest.raises(LockBusyError):
            retention.run_retention(
                str(db_path),
                apply=True,
                backup_dir=bdir,
                confirm_non_production=True,
                now_ts=now_ts,
            )

    # 5. Apply on disposable synthetic DB deletes ONLY eligible records in bounded batches
    pol = retention.RetentionPolicy(batch_size=10)
    applied = retention.run_retention(
        str(db_path),
        policy=pol,
        apply=True,
        backup_dir=bdir,
        confirm_non_production=True,
        hold_actors=["held.actor"],
        now_ts=now_ts,
    )
    assert applied["mode"] == "apply"
    assert applied["backup_gate"]["backup_id"] == bk["backup_id"]
    assert applied["total_deleted"] == 9
    assert applied["storage_after"]["vacuum_performed"] is False

    with closing(sqlite3.connect(str(db_path))) as conn:
        ev_ids = {r[0] for r in conn.execute("SELECT id FROM events")}
        assert "ev-old-orphan" not in ev_ids
        assert {
            "ev-old-open", "ev-old-flagged", "ev-old-inconc", "ev-old-labeled",
            "ev-old-pending-job", "ev-old-failed-job", "ev-old-held",
            "ev-old-recent-closed", "ev-fresh",
        }.issubset(ev_ids)

        inc_ids = {r[0] for r in conn.execute("SELECT id FROM incidents")}
        assert "inc-old-closed" not in inc_ids
        assert {"inc-open", "inc-flagged", "inc-inconc", "inc-labeled", "inc-recent-closed", "inc-held"} == inc_ids

        assert {r[0] for r in conn.execute("SELECT id FROM jobs")} == {"j-pend", "j-fail"}
        assert {r[0] for r in conn.execute("SELECT id FROM labels")} == {"lbl-1"}
        assert {r[0] for r in conn.execute("SELECT id FROM models")} == {"m-active", "m-retired"}
        assert {r[0] for r in conn.execute("SELECT id FROM model_bytes")} == {"m-active"}
        assert {r[0] for r in conn.execute("SELECT id FROM devices")} == {"001122334455"}
        assert {r[0] for r in conn.execute("SELECT id FROM users")} == {"viewer", "analyst", "admin"}
        assert {r[0] for r in conn.execute("SELECT id FROM tokens")} == {"tok-active"}
        assert {r[0] for r in conn.execute("SELECT id FROM device_pairings")} == {"p-used", "p-active"}
        assert {r[0] for r in conn.execute("SELECT id FROM delivery_receipts")} == {"rc-fresh"}
        assert {r[0] for r in conn.execute("SELECT id FROM worker_health")} == {"w-online"}
        aud_ids = {r[0] for r in conn.execute("SELECT id FROM audit")}
        assert "aud-old-plain" not in aud_ids
        assert {"aud-old-open", "aud-old-labeled", "aud-fresh"}.issubset(aud_ids)
        assert conn.execute("SELECT COUNT(*) FROM audit WHERE action='retention_applied'").fetchone()[0] == 1

    # 6. Idempotent re-run deletes 0 rows
    second = retention.run_retention(
        str(db_path),
        policy=pol,
        apply=True,
        backup_dir=bdir,
        confirm_non_production=True,
        hold_actors=["held.actor"],
        now_ts=now_ts,
    )
    assert second["total_deleted"] == 0
