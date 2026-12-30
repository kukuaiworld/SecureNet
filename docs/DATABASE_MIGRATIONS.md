# Sentinel IDS — Database Migrations & Role Hardening (Task 04B)

**Date:** 2026-12-29
**Tooling:** Alembic `1.20.1` (`Mako 1.4.3`, `MarkupSafe 3.0.4`), SQLAlchemy `2.0.43`, PostgreSQL `17.12` / SQLite `3.x`.

---

## 1. Architecture Overview

Schema evolution is managed exclusively through version-controlled Alembic migrations rather than implicit `meta.create_all()` calls in application replicas:

- [`alembic.ini`](../alembic.ini): configures `script_location = migrations`, `prepend_sys_path = .`, `path_separator = os`, `version_path_separator = os`. Contains **no** database URL or credentials.
- [`migrations/env.py`](../migrations/env.py): resolves `DATABASE_URL` dynamically through `db.database_url()` (preserving `sslmode=verify-full` and `prepare_threshold=None` on hosted PostgreSQL), uses `NullPool` and `hide_parameters=True`, and enables `render_as_batch=True` on SQLite.
- [`migrations/versions/0001_baseline.py`](../migrations/versions/0001_baseline.py): creates the 15-table Task 04A.1 baseline schema. Its `downgrade()` intentionally raises `RuntimeError` to prevent accidental destructive rollbacks.
- [`migrations/versions/0002_indexes.py`](../migrations/versions/0002_indexes.py): adds 9 query-plan-verified indexes (including two partial indexes) and replaces the redundant single-column `ix_events_session` with composite `ix_events_session_ts_ext`. Uses existence checks so adopting pre-Alembic databases is idempotent.
- [`migrate.py`](../migrate.py): safe CLI and programmatic runner enforcing concurrency locks (`pg_advisory_lock(hashtext('sentinel-alembic-migrate'))` on PostgreSQL, `threading.RLock` on SQLite), schema compatibility validation, legacy adoption, post-upgrade runtime grants on `alembic_version`, and revision/head verification.

---

## 2. Supported Schema Scenarios

| Scenario | Behavior of `python backend/migrate.py upgrade` |
| --- | --- |
| **A. Fresh empty database** | Runs `command.upgrade(cfg, "head")` creating `0001_baseline` → `0002_indexes` (15 app tables + `alembic_version`). |
| **B. Existing unversioned 15-table database** | Validates required tables, columns, and PKs; preserves all existing rows, event IDs, timestamps, labels, audit history, devices, and `model_bytes`; stamps `0001_baseline`; upgrades to `0002_indexes`. |
| **C. Supported legacy 9-table database** | Validates the 9 core tables (`events`, `jobs`, `incidents`, `audit`, `labels`, `models`, `tokens`, `users`, `worker_health`) and required columns (allowing missing `events.context`); adds `events.context JSON` and creates the 6 newer tables (`model_bytes`, `rate_limits`, `rate_events`, `devices`, `device_pairings`, `delivery_receipts`); stamps `0001_baseline`; upgrades to `0002_indexes`. |
| **Unsupported / unknown schema** | Missing core tables, missing required columns, or unknown revisions in `alembic_version` fail fast with `SchemaValidationError` and actionable diagnostics — never blindly stamped or modified. |

---

## 3. CLI Commands

Always set `DATABASE_URL` in the environment (credentials are never printed in output or errors):

```powershell
# Inspect current revision, head revision, pending count, and up-to-date status
.\.venv\Scripts\python.exe backend/migrate.py status

# Print current revision (or <none>)
.\.venv\Scripts\python.exe backend/migrate.py current

# Exit 0 if up to date, exit 2 if pending migrations exist
.\.venv\Scripts\python.exe backend/migrate.py pending

# Print migration revision graph
.\.venv\Scripts\python.exe backend/migrate.py history

# Safely adopt (if supported pre-Alembic) and upgrade to head
.\.venv\Scripts\python.exe backend/migrate.py upgrade

# Verify tables, columns, PKs, critical UQs, and revision == head
.\.venv\Scripts\python.exe backend/migrate.py validate
```

---

## 4. Three-Role PostgreSQL Permission Separation

`backend/db-init/01-least-privilege.sh` and `compose.yaml` separate database duties into three roles (when `MIGRATE_DB_USER`/`MIGRATE_DB_PASSWORD` and `APP_DB_USER`/`APP_DB_PASSWORD` are configured):

| Role | Superuser / CreateDB / CreateRole | `public` Schema `CREATE` | Application Tables | `alembic_version` | Used By |
| --- | --- | --- | --- | --- | --- |
| `ids` (init) | Yes (bootstrap only) | Yes | Init only | Init only | `db` container bootstrap (`01-least-privilege.sh`) |
| `sentinel_migrate` (DDL) | `False / False / False` | `USAGE, CREATE` | Owner (DDL + DML) | Owner (DDL + DML) | One-shot `migrate` service (`restart: "no"`) |
| `sentinel_app` (runtime) | `False / False / False` | **Revoked** (`False`) | `SELECT, INSERT, UPDATE, DELETE` | **`SELECT` only** | `api` and `worker` services (`AUTO_MIGRATE=0`) |

- `REVOKE CREATE ON SCHEMA public FROM PUBLIC` is executed at initialization.
- `migrate.py` enforces `REVOKE ALL ON TABLE alembic_version FROM "<APP_DB_USER>"; GRANT SELECT ON TABLE alembic_version TO "<APP_DB_USER>";` after every PostgreSQL upgrade.
- Container inspection confirms `api` and `worker` receive **neither** `MIGRATE_DB_PASSWORD` nor `DB_PASSWORD`. `worker` receives no application secrets (`ADMIN_PASSWORD`, `SOURCE_KEY`, etc.) at all.
- **No silent privileged fallback in hardened mode:** set `MIGRATE_DB_USER`/`MIGRATE_DB_PASSWORD` and `APP_DB_USER`/`APP_DB_PASSWORD` explicitly (see [`.env.example`](../.env.example)).

---

## 5. Deployment Workflows

### Local SQLite (`local.py`)
- `AUTO_MIGRATE` defaults to `"1"` on SQLite so `start-local.ps1` and isolated unit tests run `migrate.upgrade_database(engine)` safely on startup.
- **Mandatory backup rule:** before upgrading an existing `sentinel.db`, copy it to a separate backup location and verify row counts on an isolated copy first (done in Task 04B before upgrading live `sentinel.db`).

### Docker Compose (`compose.yaml`)
- A dedicated one-shot `migrate` service runs `python migrate.py upgrade` using `MIGRATE_DB_USER`.
- `api` declares `depends_on: migrate: condition: service_completed_successfully` and `AUTO_MIGRATE: "0"`.
- `worker` declares `depends_on: api: condition: service_healthy` and `AUTO_MIGRATE: "0"`.
- Both `api` and `worker` fail fast at startup via `migrate.validate_schema(conn, require_head=True)` if the schema is missing or behind head.

### Hosted PostgreSQL (Vercel / Neon)
- Run `python backend/migrate.py upgrade` once as a pre-deploy step using the dedicated **migration role** (`DATABASE_URL` with `sslmode=verify-full`).
- Set `AUTO_MIGRATE=0` and the **runtime role** `DATABASE_URL` (DML-only + `SELECT` on `alembic_version`) on both the web container and worker daemon.
- `Dockerfile.vercel`, `Dockerfile.worker`, and their `.dockerignore` files include `migrate.py`, `alembic.ini`, and `migrations/**`.

---

## 6. Safe Backup, Rollback & Recovery Procedure

1. **Pre-upgrade backup:**
   - SQLite: stop writer (`.\start-local.ps1 -Stop` or stop process) and copy `sentinel.db` (or use `sqlite3.Connection.backup()`), record SHA-256 and per-table `COUNT(*)`.
   - PostgreSQL: `pg_dump --format=custom --no-owner` stored outside the repository.
2. **Test on isolated copy first:** run `migrate.py upgrade` and `migrate.py validate` against the restored copy and confirm identical row counts and `model_bytes` SHA-256.
3. **Failure handling:** Alembic DDL runs in a transaction on PostgreSQL (and batch mode on SQLite); a failed upgrade leaves `alembic_version` at the prior revision (`0001_baseline`). Resolve the root cause and re-run `python backend/migrate.py upgrade`.
4. **Rollback:** `0002_indexes` supports explicit manual rollback via Alembic (`alembic downgrade 0001_baseline`) which drops the 9 new indexes and restores `ix_events_session`. `0001_baseline` blocks automatic destructive downgrade; restore from your verified backup if reverting below baseline.

---

## 7. Health Diagnostics

- **`GET /health` (public):** returns minimal `database: {"ok": bool, "dialect": str}` (hosted mode returns only `{"ok": bool}`). Schema revision verification is cached in-process for `15s` (`SCHEMA_CACHE_TTL`) so ordinary probes avoid repeated catalog queries. If the database revision does not match `head`, `/health` returns `503`.
- **`GET /api/admin/db-health` (admin-only; `401` unauthenticated, `403` viewer/analyst):** uses a **single** DB connection and returns `dialect`, `schema_ok`, `revision`, `head`, `pending_migrations`, `jobs` (`pending`/`failed`), per-worker `workers` status, and core `table_counts`. Never exposes `DATABASE_URL`, passwords, raw exceptions, or SQL parameters.

---

## 8. Troubleshooting & Known Limitations

- **`SchemaValidationError: Database schema revision '...' does not match expected head '0002_indexes'`**: run `python backend/migrate.py upgrade` using the migration role before starting `api`/`worker` (`AUTO_MIGRATE=0`).
- **`SchemaValidationError: Missing core tables [...]`**: database is partially initialized or belongs to another application; verify `DATABASE_URL` points to the Sentinel IDS database.
- **Pre-existing `sentinel_db` volumes created without `MIGRATE_DB_USER`/`APP_DB_USER`**: Docker's `/docker-entrypoint-initdb.d/` runs only on an empty data volume. Existing volumes require creating the roles and transferring table ownership once as a superuser before switching Compose env vars.
- **Remote hosted PostgreSQL migrations**: not tested live in Task 04B; all PostgreSQL migration and permission checks ran against local Docker `postgres:17-alpine` (`17.12`).
