# Sentinel IDS — Data Retention Policy & Management (Task 04C)

**Date:** 2026-12-29
**Tool:** [`retention.py`](../retention.py) (dry-run by default; no destructive execution against existing user data)

> **Important:** The default retention windows below are **demonstration defaults**, not legal, regulatory, or compliance guarantees. Confirm retention obligations with your organization before enabling destructive cleanup.

---

## 1. Complete Table Classification & Default Policies

| Data Category | Table(s) | Default Policy | Env Variable | Preservation / Safety Rule |
| --- | --- | --- | --- | --- |
| Raw & processed telemetry | `events` | 30 days | `RETENTION_RAW_EVENTS_DAYS` | **Preserves** events referenced by pending/failed `jobs`, preserved `incidents.evidence.event_ids`, preserved `incidents.session`, or investigation holds |
| Pending jobs | `jobs` (`attempts < 5`) | **Preserve indefinitely** | — | Never auto-deleted |
| Failed jobs | `jobs` (`attempts >= 5`) | **Preserve indefinitely** | — | Retained for investigation |
| Open / flagged / inconclusive incidents | `incidents` | **Preserve indefinitely** | — | Never auto-deleted |
| Closed incidents (`malicious` / `benign`) | `incidents` | 90 days | `RETENTION_CLOSED_INCIDENTS_DAYS` | **Preserves** any incident linked to `labels` or under an investigation hold |
| Audit logs | `audit` | 180 days | `RETENTION_AUDIT_DAYS` | **Preserves** entries whose `target` matches a preserved incident or held actor, or `who` matches a held actor |
| Confirmed training labels | `labels` | **Preserve indefinitely** | — | Training data dependencies never auto-deleted |
| Model versions & binary artifacts | `models`, `model_bytes` | **Preserve indefinitely** | `RETENTION_KEEP_ROLLBACK_MODELS` (`3`, informational policy floor) | Active, candidate, and rollback models always preserved |
| Authentication sessions | `tokens` | Cleanup expired | `RETENTION_CLEANUP_EXPIRED_TOKENS` (`1`), `RETENTION_EXPIRED_TOKEN_GRACE_HOURS` (`0`) | Active sessions (`expires > now - grace`) always preserved |
| Rate-limit records | `rate_limits`, `rate_events` | Cleanup expired (`expires <= now`) | *(aligned with API `RATE_LOG_RETENTION_SECONDS`)* | Active counters/backoffs preserved |
| Windows devices | `devices` | **Preserve indefinitely** | — | Active device relationships always preserved |
| Pairing records | `device_pairings` | Expired unused > 7 days | `RETENTION_EXPIRED_PAIRING_DAYS` | Used and non-expired pairings preserved |
| Delivery receipt history | `delivery_receipts` | 30 days | `RETENTION_DELIVERY_RECEIPTS_DAYS` | Parent `devices` rows preserved |
| Worker heartbeat records | `worker_health` | Stale > 24 h | `RETENTION_STALE_HEARTBEAT_HOURS` | Online heartbeats preserved |
| User accounts | `users` | **Preserve indefinitely** | — | Never auto-deleted |
| Backup history | `<BACKUP_DIRECTORY>` | 7 days / max 14 | `BACKUP_RETENTION_DAYS`, `BACKUP_MAX_COUNT` | **Never deletes the last known good verified backup** |

---

## 2. Safety Controls

1. **Dry-run by default:** `python backend/retention.py preview` and the Storage & Backups admin dashboard **never delete rows**.
2. **Double gate for destructive runs:** `python backend/retention.py apply` requires **both**:
   - `--confirm-non-production` (or explicit `RETENTION_APPLY_ENABLED=1`), **and**
   - `--backup-dir` containing a **verified** backup for the matching database engine newer than `RETENTION_MAX_BACKUP_AGE_HOURS` (default `24h`).
3. **Investigation holds:** Protect specific records via `--hold-incident`, `--hold-actor`, `--hold-session`, `--hold-file` (JSON), or `RETENTION_HOLD_INCIDENTS` / `RETENTION_HOLD_ACTORS` / `RETENTION_HOLD_SESSIONS`.
4. **Concurrency protection:** Uses exclusive file locking (`.retention.lock`) plus PostgreSQL `pg_try_advisory_xact_lock(hashtext('sentinel-retention'))`.
5. **Bounded batched transactions:** Deletes in child-before-parent order using batches of `RETENTION_BATCH_SIZE` (default `500`, range `10..10000`). Safe and idempotent to re-run after interruption.
6. **Audit trail:** Writes `retention_dry_run` or `retention_applied` entries into `audit` summarizing counts and the verifying `backup_id`.
7. **No destructive `VACUUM`:** Automatic `VACUUM` / `VACUUM FULL` is intentionally never run against live databases. Storage estimates report SQLite freelist pages and PostgreSQL database size only.
8. **Windows `agent.db` isolation:** Refuses to run against `agent.db`.

---

## 3. PowerShell CLI Examples

```powershell
# Preview eligible and preserved counts (safe read-only dry-run)
.\.venv\Scripts\python.exe backend/retention.py preview --source sqlite:///sentinel.db --json

# Preview with an investigation hold
.\.venv\Scripts\python.exe backend/retention.py preview --source sqlite:///sentinel.db --hold-actor suspect.user --hold-incident inc-123

# Apply ONLY on an isolated/disposable DB with a fresh verified backup
.\.venv\Scripts\python.exe backend/retention.py apply --source sqlite:///C:/Temp/disposable.db --backup-dir C:/Temp/backups --confirm-non-production
```
