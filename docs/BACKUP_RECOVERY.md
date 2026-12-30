# Sentinel IDS — Backup & Recovery Architecture (Task 04C)

**Date:** 2026-12-29
**Scope:** Automated, verified, encrypted backups and safe isolated recovery for SQLite, Docker PostgreSQL, and documented external workflows for hosted PostgreSQL.

---

## 1. Architecture Overview

Backup management is strictly separated from ordinary API request handling and detection workers:

- [`backup_common.py`](../backup_common.py): Shared configuration validation, path traversal and `agent.db` guards, secret redaction, cross-process file locking (`fcntl.flock` / `msvcrt.locking`), chunked **AES-256-GCM** encryption/decryption (`cryptography.hazmat.primitives.ciphers.aead.AESGCM`), manifest schema validation, atomic writes, and redacted `public_backup_overview()`.
- [`backup.py`](../backup.py): Consistent snapshot creation (`sqlite3.Connection.backup()` for SQLite; `pg_dump --format=custom` via temporary `0600` `PGPASSFILE` for PostgreSQL), optional gzip compression, optional/mandatory AES-256-GCM encryption, DB-backed `model_bytes` + filesystem `MODEL_DIR/*.joblib` artifact inventory, storage reporting, status tracking, and backup-archive retention (never deleting the last known good verified backup).
- [`verify_backup.py`](../verify_backup.py): Manifest schema checks, forbidden-secret checks, exact file set/size/SHA-256 validation, AEAD authentication checks, SQLite `PRAGMA integrity_check` + `foreign_key_check` + table/revision/relationship/snapshot checks, and PostgreSQL `pg_restore --list` TOC validation.
- [`restore.py`](../restore.py): 11-step isolated restoration engine requiring explicit new `--dest`, refusing overwrites of active/non-empty databases or `agent.db`, verifying checksums and encryption before writing, validating restored schema/models, and supporting `--sanitize-sessions`.
- [`retention.py`](../retention.py): Dependency-aware, dry-run-by-default retention manager covering all 15 database tables (see [DATA_RETENTION.md](DATA_RETENTION.md)).
- [`backup_scheduler.py`](../backup_scheduler.py): Dedicated single-executor daemon (disabled by default via `BACKUP_ENABLED=0`) using file + PostgreSQL advisory locking (`sentinel-backup-scheduler`), bounded retries, restart-safe scheduling, low-storage warnings, and `.backup-status.json` tracking.

None of these modules import `detector`, `sklearn`, or `api`, so backup and recovery operate independently of ML runtime dependencies.

---

## 2. Backup Storage & Manifest Format

Each completed backup resides in `<BACKUP_DIRECTORY>/<backup_id>/` (published atomically from `.tmp-<backup_id>/`):

- `database.sqlite[.gz][.senc]` (SQLite standalone single-file snapshot — WAL header switched to `DELETE` inside the snapshot copy so no `-wal`/`-shm` sidecars are required) **or** `database.dump[.senc]` (PostgreSQL custom format).
- `artifacts.tar.gz[.senc]` (optional; included when filesystem `MODEL_DIR/*.joblib` artifacts exist).
- `manifest.json` (version `1`):
  - `backup_id`, `created_at` (UTC ISO-8601), `created_ts`, `engine`, `app_version`
  - `schema_revision`, `schema_head`, `backup_format`, `compressed`, `encrypted`, `encryption_key_id`
  - `files` (relative name, role, size_bytes, sha256, uncompressed_sha256)
  - `total_size_bytes`, `duration_seconds`, `verification`, `restore_test`
  - `artifacts` (inventory of DB `model_bytes` and filesystem `.joblib` IDs/sizes/SHA-256)
  - `row_counts`, `snapshot_digest`, `metadata` (source/client/server versions)

Manifest validation strictly rejects forbidden secret field names (`password`, `dsn`, `database_url`, `encryption_key`, `source_key`, `token_hash`, etc.) and credentialed connection strings.

---

## 3. Authenticated Encryption & Key Management

- Uses standard **AES-256-GCM** (`cryptography.hazmat.primitives.ciphers.aead.AESGCM`) in 4 MiB authenticated chunks (`.senc`).
- Format binds `magic`, `header` (`v`, `alg`, `chunk_size`, HMAC-derived `key_id`, CSPRNG `nonce_prefix`, `payload_name`), chunk index, and `is_final` flag into AAD — detecting bit-flips, chunk reordering, truncation, and trailing bytes.
- Keys are supplied solely via `BACKUP_ENCRYPTION_KEY` (64 hex chars or base64-encoded 32 bytes) or `BACKUP_ENCRYPTION_KEY_FILE` (must have `0600` permissions on POSIX). Keys are **never** accepted as CLI flags, stored in manifests, logged, or returned over HTTP.
- Set `BACKUP_ENCRYPTION_REQUIRED=1` (or `BACKUP_HARDENED=1`) to fail closed when key material is absent. In hosted mode (`SECURENET_HOSTED=1` / `VERCEL=1`), mandatory encryption cannot be disabled.
- Generate a key in PowerShell (store outside backups and Git, e.g. password manager / secret vault):

```powershell
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

> **Note:** SHA-256 checksums detect accidental corruption or tampering only when manifests are trusted separately; authenticated encryption protects confidentiality and integrity against untrusted backup storage.

---

## 4. Configuration Variables

| Variable | Default | Description |
| --- | --- | --- |
| `BACKUP_ENABLED` | `0` | Master switch for `backup_scheduler.py` (stays disabled until destination & key policy are valid) |
| `BACKUP_DIRECTORY` | *(empty)* | Absolute backup root outside repo source dirs and `agent.db` |
| `BACKUP_INTERVAL_HOURS` | `24` | Scheduled interval (`1..720`) |
| `BACKUP_RETENTION_DAYS` | `7` | Backup archive age cutoff (`1..3650`) |
| `BACKUP_MAX_COUNT` | `14` | Maximum retained scheduled backups (`1..1000`) |
| `BACKUP_TIMEOUT_SECONDS` | `300` | Per-backup / restore subprocess timeout (`5..7200`) |
| `BACKUP_VERIFY_ENABLED` | `1` | Deep verification immediately after backup creation |
| `BACKUP_ENCRYPTION_REQUIRED` | `0` (`1` hardened/hosted) | Fail closed instead of creating unencrypted backups |
| `BACKUP_ENCRYPTION_KEY` | *(empty)* | 32-byte key (64 hex or base64); mutually exclusive with key file |
| `BACKUP_ENCRYPTION_KEY_FILE` | *(empty)* | Path to restricted key file (`0600` on POSIX) |
| `BACKUP_MIN_FREE_SPACE_MB` | `256` | Pre-flight free space threshold and low-storage warning level |
| `BACKUP_MAX_RETRIES` | `2` | Bounded retries per scheduler cycle (`0..5`) |
| `BACKUP_COMPRESS` | `1` | Gzip compression for SQLite backups (`pg_dump -Fc` is natively compressed) |
| `BACKUP_HARDENED` | `0` | Enforces mandatory encryption |
| `BACKUP_PG_URL` | *(empty)* | Dedicated read-only PostgreSQL URL for `backup` service / CLI |
| `BACKUP_DB_USER` / `BACKUP_DB_PASSWORD` | `sentinel_backup` / *(unset)* | Optional read-only PostgreSQL role created by `backend/db-init/01-least-privilege.sh` |

---

## 5. Manual CLI Commands (Windows PowerShell)

```powershell
# Create a verified encrypted SQLite backup (outside repo root)
$env:BACKUP_DIRECTORY = 'E:\SentinelBackups'
$env:BACKUP_ENCRYPTION_KEY = '<64-hex-key>'
$env:BACKUP_ENCRYPTION_REQUIRED = '1'
.\.venv\Scripts\python.exe backend/backup.py create --source sqlite:///sentinel.db --model-dir models

# List, inspect, and deeply verify
.\.venv\Scripts\python.exe backend/backup.py list
.\.venv\Scripts\python.exe backend/backup.py inspect <backup_id>
.\.venv\Scripts\python.exe backend/verify_backup.py <backup_id> --deep --record-status

# Check storage usage and scheduler/last-success status
.\.venv\Scripts\python.exe backend/backup.py storage --source sqlite:///sentinel.db --model-dir models
.\.venv\Scripts\python.exe backend/backup.py status

# Preview backup archive retention (dry-run by default) and apply when desired
.\.venv\Scripts\python.exe backend/backup.py retention
.\.venv\Scripts\python.exe backend/backup.py retention --apply
```

The Windows collector queue (`agent.db`) is strictly excluded from application backups and is never copied, modified, or reset.

---

## 6. Docker Compose & PostgreSQL Backups

`compose.yaml` defines an optional dedicated `backup` profile (`build.target: backup`) that:

- Runs `python backup_scheduler.py` as `uid=1000(sentinel)` inside the `internal: true` network with **no host ports** and **no** `ADMIN_PASSWORD`, `SOURCE_KEY`, or `MIGRATE_DB_PASSWORD`.
- Connects using read-only `BACKUP_DB_USER` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT`, `CONNECT`, `USAGE` on `public`, `SELECT` only, `CREATE` revoked).
- Mounts `backups:/app/backups` (read-write) and `artifacts:/app/models:ro` (read-only). Ordinary `api` receives `backups:/app/backups:ro` with **no encryption key** solely to display redacted status metadata in `/api/admin/storage`.

```powershell
# Enable the dedicated single-executor backup service
docker compose --profile backup up -d backup

# Run a single manual backup inside the dedicated backup container
docker compose --profile backup run --rm backup python backup.py create --verify
```

**PostgreSQL client/server compatibility & cluster dependencies:**
- `backup.py` checks `pg_dump --version` major >= server major before dumping and fails clearly if incompatible. Note: Debian's default `postgresql-client` package may lag PostgreSQL 17 depending on base image release; install `postgresql-client-17` from PGDG if `pg_dump` reports a major version mismatch against `postgres:17-alpine`.
- Logical `pg_dump --format=custom --no-owner --no-privileges` dumps database objects, rows, indexes, constraints, and `alembic_version`, **not** cluster-level roles, passwords, `ALTER DEFAULT PRIVILEGES`, TLS certificates, `.env` secrets, or `BACKUP_ENCRYPTION_KEY`. Re-create `sentinel_migrate`, `sentinel_app`, and `sentinel_backup` roles and grants via `backend/db-init/01-least-privilege.sh` or operator SQL before switching traffic to a restored cluster.

---

## 7. Optional Windows Scheduling (Non-Privileged)

No Windows startup entries or privileged scheduled tasks are installed automatically. Operators who want scheduled local runs may manually register a **non-privileged** Task Scheduler entry for their user account invoking:

```powershell
.\.venv\Scripts\python.exe backend/backup_scheduler.py --once
```

Store `BACKUP_ENCRYPTION_KEY` in a user-restricted `BACKUP_ENCRYPTION_KEY_FILE` outside the backup directory and repository.

---

## 8. Hosted / Serverless PostgreSQL Workflow

Vercel serverless containers do not provide durable local filesystem storage. Do **not** configure `BACKUP_DIRECTORY` on serverless deployments:

1. Enable automated backups and Point-in-Time Recovery (PITR) on the managed PostgreSQL provider (e.g., Neon).
2. Run periodic external encrypted logical backups from a trusted off-platform runner or CI job using `BACKUP_PG_URL` (direct non-pooled TLS `sslmode=verify-full` read-only role) and `BACKUP_ENCRYPTION_REQUIRED=1`, uploading `.senc` archives + `manifest.json` to encrypted object storage with separate key custody.
3. Because hosted deployments store model binaries in PostgreSQL `model_bytes`, a single logical dump captures both metadata and artifacts; back up `MODEL_SIGNING_KEY` separately.

---

## 9. Limitations

- **Verified live on Docker PostgreSQL `17.12`:** `sentinel-task04c` Compose stack (`db`, `migrate`, `api`, `worker`, `frontend`, `backup`) verified `pg_dump`/`pg_restore` `17.12` encrypted custom-format backup, filesystem model artifact archival/restore, isolated recovery into `ids_recovery` (exact row counts across 16 tables, non-empty DB refusal), read-only `sentinel_backup` role (`INSERT`/`CREATE`/`UPDATE`/`DELETE` denied), duplicate scheduler lock rejection, live PG retention dry-run & apply, and admin-only `GET /api/admin/storage` (`401`/`403`/`200`, `warnings=[]`, `last_success_encrypted=true`).
- **Windows host `.venv` notes:** Windows Application Control blocked `sklearn`'s `_argkmin_classmode` `.pyd` DLL on host Python `3.14.6` (Docker Linux Python `3.12.16` images ran all backend/ML/PG tests cleanly). Windows POSIX `chmod 0600`/`0700` is a no-op on NTFS; apply NTFS ACL restrictions manually on Windows backup and key directories.
- **Cloud / hosted:** Logical backups do not replace provider-managed PITR for sub-minute RPOs; real managed cloud PostgreSQL PITR and off-platform runner scheduling remain documented rather than executed against a live cloud provider.
