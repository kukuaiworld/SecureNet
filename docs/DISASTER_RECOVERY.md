# Sentinel IDS — Disaster Recovery Runbook (Task 04C)

**Date:** 2026-12-29
**Tool:** [`restore.py`](../restore.py)

---

## 1. Recovery Safety Principles

- **Never overwrite live databases directly.** `restore.py` requires an explicit `--dest` pointing to a **new** isolated SQLite file or an **empty** PostgreSQL database.
- Refuses restoration over:
  - Active `DATABASE_URL` target
  - Repository `sentinel.db` or live `models/`
  - Windows `agent.db` (or any directory containing `agent.lock` / `agent-bridge.lock`)
  - Existing non-empty files or non-empty PostgreSQL databases
  - Project source/asset directories (`web/`, `dist/`, `migrations/`, `.git/`, etc.)
- Verifies manifest metadata, checksums, and AES-256-GCM authentication **before** writing to the destination.
- Restored test/staging environments must remain isolated from production telemetry, DNS, webhooks, and browser notifications.

---

## 2. Eleven-Step Automated Recovery Workflow

1. Validate manifest metadata and forbidden-secret absence.
2. Validate engine compatibility, Alembic revision, and destination safety.
3. Verify file sizes, SHA-256 checksums, and encryption authentication.
4. Restore database (and optional `--model-dest` filesystem `.joblib` archive) into the isolated target.
5. Validate schema structure (15 expected tables or flagged legacy 9-table schema).
6. Validate constraints and foreign-key relationships (`PRAGMA foreign_key_check` + orphan checks; PostgreSQL `--single-transaction --exit-on-error`).
7. Validate Alembic migration revision (`alembic_version`).
8. Validate model artifact integrity (`model_bytes` and restored `.joblib` SHA-256 digests).
9. Optional isolated startup validation (`--verify-startup`: runs `migrate.py validate` and safe `TestClient` `/health` check with outbound/demo/backup disabled).
10. Optional isolated event processing validation (`--verify-processing`: runs on a temporary clone so the restored copy stays untouched).
11. Emit a structured JSON recovery report (no credentials, keys, or raw DSNs).

---

## 3. Isolated Recovery Commands (PowerShell)

### SQLite Recovery Test
```powershell
$env:BACKUP_DIRECTORY = 'E:\SentinelBackups'
$env:BACKUP_ENCRYPTION_KEY = '<64-hex-key>'

.\.venv\Scripts\python.exe backend/restore.py <backup_id> `
  --dest E:\SentinelRecovery\recovered.sqlite `
  --model-dest E:\SentinelRecovery\models `
  --sanitize-sessions `
  --verify-startup `
  --record-status `
  --json
```

### PostgreSQL Recovery Test (Isolated Empty Database)
```powershell
# 1. Create a fresh EMPTY database and re-apply cluster roles (sentinel_migrate, sentinel_app, sentinel_backup)
# 2. Run isolated restore (credentials passed via temporary 0600 PGPASSFILE, never argv)
.\.venv\Scripts\python.exe backend/restore.py <backup_id> `
  --dest "postgresql+psycopg://sentinel_migrate:<pw>@127.0.0.1:15432/ids_recovery" `
  --sanitize-sessions `
  --record-status `
  --json
```

After restoring a PostgreSQL logical dump into a fresh cluster:
- Re-create `sentinel_migrate`, `sentinel_app`, and `sentinel_backup` roles and grants (see [`backend/db-init/01-least-privilege.sh`](../backend/db-init/01-least-privilege.sh)).
- Re-run `python backend/migrate.py validate` using `MIGRATE_DB_USER` (and `python backend/migrate.py upgrade` if recovering a legacy backup behind head).
- Re-apply `REVOKE ALL ON TABLE alembic_version FROM sentinel_app; GRANT SELECT ON TABLE alembic_version TO sentinel_app;` (automatically enforced by `migrate.py upgrade`).

---

## 4. Controlled Production Cutover Procedure

1. Freeze ingestion and stop `api`, `worker`, and `backup` (or place edge proxy in maintenance mode).
2. Preserve forensic evidence: back up the **current** failed/suspect DB state (do not delete it) and record its SHA-256.
3. Restore the selected verified backup into a **brand-new** isolated database and model directory.
4. Run `verify_backup.py`, `restore.py` steps 1–10, and manually inspect key incident/label/audit counts.
5. **Handle stale credentials and sessions:**
   - Pass `--sanitize-sessions` to clear copied dashboard `tokens`, unused `device_pairings`, and active `devices.token_hash` bridge sessions.
   - If recovering from a suspected compromise, rotate `SOURCE_KEY`, `DB_PASSWORD`, role passwords (`ADMIN_PASSWORD`/`ANALYST_PASSWORD`/`VIEWER_PASSWORD` hashes + revoke sessions), `MODEL_SIGNING_KEY` (planned migration), `DEVICE_RECEIPT_KEY`, and `BACKUP_ENCRYPTION_KEY`.
   - Operators must re-pair Windows bridge devices after session revocation (existing queued `agent.db` events stay safe locally).
6. Update `DATABASE_URL` / `MODEL_DIR` (or swap named volumes atomically after keeping the previous volume tagged for rollback).
7. Start `api` and `worker`, verify `GET /health?require_worker=true`, confirm dashboard reads cleanly, then re-enable ingestion and `backup`.
8. Document incident timeline, chosen `backup_id`, measured recovery duration, and post-recovery verification results.

---

## 5. Troubleshooting

| Symptom | Resolution |
| --- | --- |
| `EncryptionError: Backup is encrypted; provide BACKUP_ENCRYPTION_KEY` | Supply matching key via `BACKUP_ENCRYPTION_KEY` or `BACKUP_ENCRYPTION_KEY_FILE` |
| `EncryptionError: key ID mismatch` | Wrong encryption key supplied; check `encryption_key_id` in `manifest.json` |
| `ConfigError: Refusing to overwrite active DATABASE_URL` | Choose a new isolated path or empty DB URL |
| `IntegrityError: Backup missing expected files` / `checksum mismatch` | Archive is corrupted or incomplete; select an older verified backup |
| `Backup contains a legacy pre-Alembic schema` | Restore succeeded; run `python backend/migrate.py upgrade` against the **isolated copy** before starting `api`/`worker` |
