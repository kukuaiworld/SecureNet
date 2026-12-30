# Sentinel IDS — Database & Docker Architecture (Task 04A)

**Date:** 2026-12-29
**Verified Environment:** PostgreSQL `17.12` (`postgres:17-alpine`), Docker Engine `29.6.2`, Docker Compose `v5.3.1`, Python `3.12.16` (containers) / `3.11.15` (local `.venv`), SQLite `sentinel.db` (local native demo).

---

## 1. Docker & Network Architecture

```mermaid
flowchart LR
  User["Operator Browser"] -->|"127.0.0.1:${FRONTEND_PORT}:80"| Nginx["frontend (nginx:alpine)<br/>Static React UI + /api/ + /health proxy"]
  subgraph NetFront["frontend bridge network"]
    Nginx -->|"http://api:8000"| API["api (python:3.12-slim, uid=1000 sentinel)<br/>FastAPI + uvicorn --no-server-header"]
  end
  subgraph NetInternal["internal bridge network (internal: true)"]
    API --> DB[("db (postgres:17-alpine)<br/>5432/tcp internal only")]
    Worker["worker (1..N replicas)<br/>SKIP LOCKED + advisory locks"] --> DB
  end
  API --- Models[("artifacts volume<br/>/app/models")]
  Worker --- Models
  DB --- Data[("data volume<br/>/var/lib/postgresql/data")]
```

### Container Hardening
- **Minimal runtime images (`Dockerfile`):** Copies only `api.py`, `db.py`, `detector.py`, `worker.py`, `benchmark.py`, `benchmark.json`, optional `flow.joblib`, and `dist/` with `--chown=sentinel:sentinel` (eliminates 15 test/dev/local/agent scripts and root ownership from the API/worker images).
- **Non-root execution:** `api` and `worker` run as `uid=1000(sentinel)`; `security_opt: ["no-new-privileges:true"]` is set on all four services.
- **No server banner:** `uvicorn` runs with `--no-server-header`; `nginx` sets `server_tokens off` and `proxy_hide_header Server`.
- **Network isolation:** `db` and `worker` attach exclusively to `internal` (`internal: true`, no host ports, no external route). `frontend` attaches only to `frontend` and cannot contact `db` directly.
- **Single-header proxy (`nginx.conf`):** Proxies `/api/` and `= /health` to `http://api:8000` without duplicating FastAPI security headers. Static `/` emits matching headers using `${BRIDGE_PORT}` substituted via `NGINX_ENVSUBST_FILTER=^BRIDGE_PORT$`. `/openapi.json` is not proxied through nginx.

---

## 2. Database Schema Inventory (15 Tables)

Verified live against PostgreSQL `17.12` (and matching SQLite `sentinel.db`):

| Table | Primary Key | Foreign Keys / Unique Constraints | Key Indexes | Purpose |
| --- | --- | --- | --- | --- |
| `events` | `id` | `UNIQUE (source, external)` | `actor`, `session`, `ts` | Raw + scored structured security telemetry (`context`/`features` as `json`) |
| `jobs` | `id` | `FK (event -> events.id)`, `UNIQUE (event)` | `jobs_event_key` | Transactional processing queue (`attempts < 5` pending; `>= 5` failed) |
| `incidents` | `id` | `UNIQUE (session)` | `incidents_session_key` | Aggregated alerts/escalations per correlated session (`evidence`/`features` as `json`) |
| `audit` | `id` | — | `audit_pkey` | Append-only review, alert, escalation, auth, and device audit log |
| `labels` | `id` | `FK (incident -> incidents.id)`, `UNIQUE (incident)` | `labels_incident_key` | Frozen `malicious`/`benign` training labels (one per incident) |
| `models` | `id` | — | `models_pkey` | Versioned Isolation Forest metadata, state, metrics (`json`), and digest |
| `model_bytes` | `id` | `FK (id -> models.id)` | `model_bytes_pkey` | Binary `bytea` artifacts for hosted PostgreSQL storage |
| `tokens` | `id` | — | `tokens_pkey` | SHA-256 hashed dashboard sessions (`who`, `expires`) |
| `users` | `id` | — | `users_pkey` | Shared role accounts (`viewer`, `analyst`, `admin`) with Argon2 hashes |
| `worker_health` | `id` | — | `worker_health_pkey` | Single aggregate heartbeat row (`id='worker'`, epoch `ts`) |
| `rate_limits` | `id` | — | `category`, `expires` | Atomic DB-backed fixed-window/backoff counters |
| `rate_events` | `id` | — | `ts`, `expires` | Aggregated anonymized rate-limit/backpressure rejection log |
| `devices` | `id` | — | `devices_pkey` | Paired Windows collector devices, telemetry snapshot, hashed bridge session |
| `device_pairings` | `id` | `UNIQUE (code_hash)` | `expires_ts` | Single-use expiring pairing codes (SHA-256 hashed) |
| `delivery_receipts` | `id` | `FK (device_id -> devices.id)` | `device_id`, `ts` | Delivery receipt summaries (accepted/duplicate/failed counts) |

*Note on timestamp & JSON types:* timestamps use IEEE 754 `double precision` Unix epochs; structured payloads (`context`, `features`, `evidence`, `metrics`) use PostgreSQL `json` (not `jsonb`).

### Schema Revision & Index Status (Updated Task 04B)
- Schema is version-controlled via Alembic (`0001_baseline` → `0002_indexes`, 15 application tables + `alembic_version`).
- 9 justified indexes (`ix_jobs_pending_created`, `ix_incidents_ts`, `ix_audit_ts`, `ix_audit_target_ts`, `ix_audit_action_ts`, `ix_tokens_expires`, `ix_events_source_actor_ts`, `ix_events_windows_sensors_ts`, `ix_events_session_ts_ext`) are applied and redundant `ix_events_session` was dropped. See [docs/DATABASE_OPTIMIZATION.md](DATABASE_OPTIMIZATION.md).

---

## 3. Connection Configuration (`db.py`)

- **Hosted (`SECURENET_HOSTED=1` / `VERCEL=1`):** requires managed PostgreSQL with `sslmode=verify-full` (auto-upgrades Neon pooled hosts), `pool_size=2`, `max_overflow=2`, `pool_recycle=300`, `prepare_threshold=None`, `connect_timeout=10`, `pool_pre_ping=True`, `hide_parameters=True`.
- **Self-hosted PostgreSQL (`compose.yaml`):** `pool_pre_ping=True`, `hide_parameters=True`, configurable via `DB_POOL_SIZE` (default `5`), `DB_MAX_OVERFLOW` (`10`), `DB_POOL_RECYCLE` (`300`), and `DB_CONNECT_TIMEOUT` (`10`).
- **Least-privilege 3-role separation (`backend/db-init/01-least-privilege.sh`, `compose.yaml`):**
  - `ids` initializes the database and runs `REVOKE CREATE ON SCHEMA public FROM PUBLIC`.
  - `MIGRATE_DB_USER` (`sentinel_migrate`, `NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT`) owns the schema and executes the one-shot `migrate` service (`python migrate.py upgrade`, `restart: "no"`).
  - `APP_DB_USER` (`sentinel_app`, `NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT`) has `CREATE` on `public` revoked, DML-only privileges on the 15 application tables, and **`SELECT`-only** access on `alembic_version`. Verified live in Task 04B: `CREATE TABLE`, `ALTER TABLE`, `DROP TABLE`, and `UPDATE`/`DELETE`/`INSERT` on `alembic_version` all fail with `InsufficientPrivilege`. `api` and `worker` receive no `MIGRATE_DB_PASSWORD` or `DB_PASSWORD`, and start with `AUTO_MIGRATE=0`.
  - **Task 04C Backup & Maintenance Separation:** `compose.yaml` adds an optional dedicated single-executor `backup` profile (`build.target: backup`, `command: python backup_scheduler.py`, `backups:/app/backups`, `artifacts:/app/models:ro`, `internal: true` network, zero host ports) connecting via read-only `BACKUP_DB_USER` (`sentinel_backup`, `NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT`, `SELECT` only, `CREATE` revoked). `Dockerfile` splits `runtime` (`api`/`worker`/`migrate`) from `backup` (`postgresql-client`). `api` mounts `backups:/app/backups:ro` with no encryption key solely for admin-only `GET /api/admin/storage`. See [docs/BACKUP_RECOVERY.md](BACKUP_RECOVERY.md), [docs/DATA_RETENTION.md](DATA_RETENTION.md), [docs/DISASTER_RECOVERY.md](DISASTER_RECOVERY.md), and [docs/BACKUP_BENCHMARKS.md](BACKUP_BENCHMARKS.md).

---

## 4. Worker Processing, Locking & Transaction Boundaries

1. **Atomic Enqueue:** `POST /api/events` and `POST /api/windows` insert `events` and `jobs` inside one transaction (per-item nested savepoints for `WindowsEnvelope`). `UNIQUE (source, external)` guarantees idempotent retries (`duplicate=true`) and `409` on conflicting payloads.
2. **Safe Job Claiming:** `worker.py` claims one job per transaction using `SELECT ... FROM jobs WHERE attempts < 5 ORDER BY created LIMIT 1 FOR UPDATE SKIP LOCKED`, allowing multiple workers to process independent events concurrently without double-claiming.
3. **Stream Serialization:** `process()` acquires `pg_advisory_xact_lock(hashtext('stream:{source}:{actor}'))` before reading the ±3600s event window and scoring, ensuring deterministic ordering, late-arrival recomputation, and single incident creation (`UNIQUE (session)` + `FOR UPDATE`) even when shuffled events for the same actor run across multiple workers.
4. **Failure Isolation & Rollback:** Each job runs in `c.begin_nested()`. On exception, the nested savepoint rolls back, `attempts` increments, `error` records only the exception class name, and at `attempts == 5` the job stays retained as failed with an `audit` entry (`action='failed'`).
5. **Defensive Context Handling:** Task 04A guarded `(row.context or {}).get(...)` in `worker.py` to prevent `AttributeError` on rows with `NULL` `context`.
6. **Individual Worker Heartbeats (Updated Task 04A.1):** `worker_health` maintains one row per replica (`id = WORKER_ID`) updated via atomic upsert, tracking stale/recovered/pruned states (`WORKER_STALE_SECONDS=16`, `WORKER_PRUNE_SECONDS=3600`). See [docs/WORKER_RELIABILITY.md](WORKER_RELIABILITY.md).
