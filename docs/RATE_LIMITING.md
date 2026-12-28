# Sentinel IDS — Rate Limiting, Resource Protection & API Stability (Task 03B)

**Date:** 2026-12-28
**Baseline:** `4a44616` (`security: enforce authentication and role-based access controls`)
**Scope:** Application-level DB-backed rate limiting, progressive login backoff, streaming payload caps, bounded concurrency, queue backpressure, privacy-conscious rejection logging, client backoff retries, and configuration validation. No ML algorithms, Windows permissions, or Windows bridge architecture changes were made.

---

## 1. Architecture

Sentinel IDS uses a **database-backed atomic rate limiter** (`rate_limits` and `rate_events` tables in `db.py`) with zero external paid services or Redis dependency:

- **PostgreSQL (Docker Compose / Vercel):** Uses single-statement `INSERT ... ON CONFLICT DO UPDATE ... RETURNING` with `CASE WHEN` window resets and clamped hit counters (preventing 32-bit `INTEGER` overflow). Multiple API containers and serverless replicas share one atomic state table.
- **SQLite (local `local.py`):** Uses SQLite `ON CONFLICT ... DO UPDATE ... RETURNING` guarded by a module-level `threading.RLock()` and Task 02's `PRAGMA busy_timeout=30000` + `WAL` mode.
- **Fail-closed on limiter storage failure:** If `rate_limits` cannot be read/updated due to `SQLAlchemyError`, endpoints return `503 Service temporarily unavailable` with `Retry-After: 5` (no raw DB errors or secrets exposed).
- **Concurrency & resource guards:**
  - `threading.BoundedSemaphore` caps concurrent Argon2 password verifications (`MAX_CONCURRENT_LOGIN`, default `4`, returning `503` + `Retry-After: 2`) and concurrent Isolation Forest training fits (`MAX_CONCURRENT_TRAIN`, default `1`, returning `503` + `Retry-After: 5`).
  - DB connections are released **before** Argon2 password verification runs so small hosted pools (`pool_size=2, max_overflow=2`) are never starved during CPU hashing.
  - Streaming body reader `read_json_limited()` checks `Content-Length` as a fast reject and enforces exact byte count chunk-by-chunk across `request.stream()` (protecting against chunked transfers and spoofed small headers) under `REQUEST_BODY_TIMEOUT_SECONDS` (`5.0s`, returning `408`). Exceeding max bytes returns `413 Payload too large` immediately without buffering the rest.
  - Queue backpressure in `enqueue()` rejects **new** events when pending jobs (`attempts < 5`) reach `MAX_PENDING_JOBS` (`5000`), returning `503` + `Retry-After: 10`. Idempotent retries of already-accepted `(source, external)` events still return `202` (`duplicate: true`) even during backpressure.
- **Auth-before-validation preserved:**
  - `POST /api/events` runs `source_auth` (`403`) **before** rate-limit consumption, body reading (`413`), or schema validation (`422`), so unauthorized traffic never consumes the valid source quota.
  - `POST /api/windows` runs `admin` (`401`/`403`) **before** rate-limit consumption, body reading (`413`), or schema validation (`422`).
- **Privacy-conscious rejection logging (`rate_events`):**
  - Stores timestamp, endpoint, limiter category, **anonymized** HMAC-SHA256 client/source reference (12 hex chars keyed from `source_key`), reason (`rate_exceeded`, `backoff_active`, `body_too_large`, `queue_full`, `busy`), `retry_after`, and aggregated `count` per `(endpoint, category, client_ref, reason, minute)`.
  - Never stores raw IPs, passwords, cookies, API keys, or session tokens.
  - Stored strictly separately from `events`, `jobs`, `incidents`, and `labels` (never enters ML training).

---

## 2. Endpoint Limit Matrix

| Endpoint | Limiter Key / Identity | Default Limit | Window | Justification |
| --- | --- | --- | --- | --- |
| `POST /api/login` (pre-Argon2) | Client IP (`login_ip`) | `20` req | `60s` | Protects Argon2 CPU before hashing |
| `POST /api/login` (failure backoff) | Client IP + role (`login_fail`) | `5` failures | `300s` | Progressive backoff `15s → 30s → 60s → 120s → 300s` cap; cleared on successful login; avoids locking out other IPs on shared role accounts |
| `POST /api/login` (distributed guard) | Role (`login_role_fail`) | `40` failures | `300s` | Temporary cooldown capped at `60s` against multi-IP attacks; never permanent lockout |
| `POST /api/events` | Source hash + client IP (`events`) | `300` req | `60s` | Absorbs `200`-event collector reconnect backlog (normal rate is `8` events/min) |
| `POST /api/windows` | Role + client IP (`windows`) | `60` req | `60s` | Up to `20` events/batch = `1,200` events/min (normal bridge sends `12` req/min) |
| `POST /api/replay` | Role (`replay`) | `5` req | `60s` | Prevents accidental demo DB flooding |
| `POST /api/train` | Role (`train`) | `3` req | `300s` | Expensive sklearn fit; also semaphore-limited to `1` concurrent fit |
| `POST /api/models/{key}/{action}` | Role (`models`) | `10` req | `60s` | Safe admin promotion/rollback cadence |
| `POST /api/incidents/{key}` | Role (`review`) | `60` req | `60s` | Preserves existing `10/min/role` cap specifically for `flagged` (`Retry-After: 60`) |
| `GET /api/dashboard` | Role + client IP (`dashboard`) | `120` req | `60s` | 5× headroom over `2.5s` auto-refresh (`24` req/min/tab) |
| `GET /api/incidents/{key}` | Role + client IP (`incident_detail`) | `60` req | `60s` | Limits write-on-GET console telemetry amplification |
| `GET /api/session` | Role + client IP (`session`) | `60` req | `60s` | Protects up to `500`-row session detail queries |
| `GET /api/benchmark` | Role + client IP (`benchmark`) | `30` req | `60s` | Bounded JSON report reads |
| `GET /health`, `POST /api/logout` | *(unthrottled)* | — | — | Ensures orchestrator health probes and sign-out always succeed |

---

## 3. Configuration Variables

All variables are optional and validated at startup (invalid types or out-of-range values raise `RuntimeError`).

| Variable | Default | Valid Range | Purpose |
| --- | --- | --- | --- |
| `TRUSTED_PROXIES` | `""` | Comma-separated CIDRs/IPs | Enables right-to-left `X-Forwarded-For` trust (from Task 03A) |
| `RATE_LOGIN_IP_LIMIT` / `RATE_LOGIN_IP_WINDOW` | `20` / `60` | `1..10000` / `1..3600` | Pre-Argon2 login requests per IP |
| `RATE_LOGIN_FAIL_LIMIT` / `RATE_LOGIN_FAIL_WINDOW` | `5` / `300` | `1..1000` / `1..86400` | Per-`(IP, role)` failure threshold before backoff |
| `RATE_LOGIN_BACKOFF_BASE` / `RATE_LOGIN_BACKOFF_MAX` | `15` / `300` | `1..600` / `1..3600` | Exponential backoff base/cap seconds (`max >= base`) |
| `RATE_LOGIN_ROLE_FAIL_LIMIT` / `RATE_LOGIN_ROLE_BACKOFF_MAX` | `40` / `60` | `1..10000` / `1..600` | Soft distributed role-wide failure cap & max cooldown |
| `RATE_EVENTS_LIMIT` / `RATE_EVENTS_WINDOW` | `300` / `60` | `1..100000` / `1..3600` | Authenticated `POST /api/events` limit per source+IP |
| `RATE_WINDOWS_LIMIT` / `RATE_WINDOWS_WINDOW` | `60` / `60` | `1..10000` / `1..3600` | Admin `POST /api/windows` limit per role+IP |
| `RATE_REPLAY_LIMIT` | `5` | `1..1000` | Per-minute limit for `POST /api/replay` |
| `RATE_TRAIN_LIMIT` / `RATE_TRAIN_WINDOW` | `3` / `300` | `1..100` / `1..86400` | Limit for `POST /api/train` |
| `RATE_MODELS_LIMIT` | `10` | `1..1000` | Per-minute limit for `POST /api/models/{key}/{action}` |
| `RATE_REVIEW_LIMIT` / `RATE_FLAG_LIMIT` | `60` / `10` | `1..10000` / `1..1000` | Per-minute review & flagging limits |
| `RATE_DASHBOARD_LIMIT` | `120` | `1..10000` | Per-minute dashboard reads per role+IP |
| `RATE_INCIDENT_DETAIL_LIMIT` | `60` | `1..10000` | Per-minute incident detail reads per role+IP |
| `RATE_SESSION_LIMIT` | `60` | `1..10000` | Per-minute session reads per role+IP |
| `RATE_BENCHMARK_LIMIT` | `30` | `1..10000` | Per-minute benchmark reads per role+IP |
| `RATE_CLEANUP_INTERVAL_SECONDS` | `30` | `1..3600` | Minimum interval between cleanup sweeps |
| `RATE_MAX_BUCKETS` | `10000` | `10..500000` | Hard row cap on `rate_limits` |
| `RATE_MAX_REJECTION_ROWS` | `1000` | `10..100000` | Hard row cap on `rate_events` |
| `RATE_LOG_RETENTION_SECONDS` | `3600` | `60..86400` | Retention TTL for `rate_events` |
| `MAX_BODY_BYTES_DEFAULT` | `16384` | `256..1048576` | Max bytes for `/api/login` and `/api/incidents/{key}` |
| `MAX_BODY_BYTES_EVENT` | `32768` | `256..1048576` | Max bytes for `POST /api/events` |
| `MAX_BODY_BYTES_WINDOWS` | `262144` | `512..4194304` | Max bytes for `POST /api/windows` |
| `REQUEST_BODY_TIMEOUT_SECONDS` | `5.0` | `0.1..60.0` | Streaming request body read timeout |
| `MAX_WINDOWS_BATCH` | `20` | `1..50` | Max events per `POST /api/windows` batch |
| `MAX_PENDING_JOBS` | `5000` | `10..1000000` | Queue backpressure threshold (`attempts < 5`) |
| `MAX_CONCURRENT_LOGIN` / `MAX_CONCURRENT_TRAIN` | `4` / `1` | `1..64` / `1..8` | Per-process concurrency semaphores |
| `MAX_DASHBOARD_INCIDENTS` / `MAX_DASHBOARD_STREAM` / `MAX_DASHBOARD_SESSIONS` / `MAX_DASHBOARD_AUDIT` / `MAX_DASHBOARD_SENSORS` / `MAX_SESSION_EVENTS` | `500` / `100` / `100` / `100` / `20` / `500` | Bounded positive ints | Query result limits |

Example safe `.env` snippet (no secrets):

```env
TRUSTED_PROXIES=
RATE_LOGIN_IP_LIMIT=20
RATE_LOGIN_FAIL_LIMIT=5
RATE_EVENTS_LIMIT=300
RATE_DASHBOARD_LIMIT=120
MAX_PENDING_JOBS=5000
```

---

## 4. Storage Strategy & Recovery Behaviour

- **Automatic cleanup:** Every `RATE_CLEANUP_INTERVAL_SECONDS`, expired rows (`expires <= now()`) are deleted from both `rate_limits` and `rate_events`. If active rows still exceed `RATE_MAX_BUCKETS` or `RATE_MAX_REJECTION_ROWS`, the oldest expiring rows are evicted.
- **Recovery:** Fixed windows reset naturally when `expires <= now()` (rejected hits do not extend `expires`). Login failure backoff (`login_fail`) clears immediately upon a valid login from that `(IP, role)` or automatically after the cooldown/window expires.
- **Client handling:**
  - `web/app.jsx`: Stops polling `GET /api/dashboard` while signed out (`data === null`). Uses adaptive `setTimeout` backoff with jitter (honoring `Retry-After`, capped at `60s`) on `429`/`503` for both dashboard refresh and `WindowsLink` uploads (retaining `ack=''` so unaccepted samples stay queued with their `external` IDs). Shows friendly messages for `429` (including retry seconds) and `413`.
  - `agent.py` (non-bridge): Retains events in `agent.db` on `429`/`503` (preserving `external` IDs for deduplication), applies bounded exponential backoff with jitter (`<= 60s`), and resumes automatically when the server returns `202`.

---

## 5. Performance Measurements (Local SQLite Runtime)

Measured gently on `http://127.0.0.1:8000` (10 sequential authenticated `GET /api/dashboard` calls with `local.py` SQLite + `rate_limits` enabled, zero flood traffic):

- **Median:** `53.47 ms`
- **Mean:** `70.91 ms`
- **Min / Max:** `46.48 ms` / `176.02 ms`
- At the dashboard's `2500 ms` polling cadence, median latency represents ~2.1% of one refresh interval.

---

## 6. Testing Results

- `test_system.py` (4), `test_database_url.py` (3), `test_runtime.py` (2), `test_security.py` (4), `test_rate_limits.py` (4) → **17 passed, 1 warning** (`anyio.abc.BlockingPortal` deprecation in `starlette/testclient.py`).
- `check_hosted.py` → **`Hosted checks passed`**.
- `npm.cmd run build` → `dist/app.js` (`251.9 KB`), `dist/app.css` (`8.6 KB`), `dist/index.html`, `dist/version.json`.
- `verify_runtime.py --wait 45` → **ALL PASS** (`db=sqlite`, `model=active`, `worker_age=0.47s`, `version_match=true`, `source_sha256` matches disk `fcfd7b4d8933`).
- `SENTINEL_URL=http://127.0.0.1:8000 node smoke_ui.mjs` → **PASS**.
- `docker compose config --quiet` & `uv pip check` (38 packages) → **PASS**.

---

## 7. Remaining Limitations

- **PostgreSQL & multi-worker deployment not tested live:** Docker Desktop (`com.docker.service`) is stopped in this environment. The PostgreSQL `ON CONFLICT DO UPDATE` path is code-verified and SQLAlchemy-valid, but live multi-worker contention against PostgreSQL 17 remains unverified until Docker/PostgreSQL is available.
- **Process-local semaphores:** `MAX_CONCURRENT_LOGIN` and `MAX_CONCURRENT_TRAIN` bound concurrency per API process, not globally across multiple replicas.
- **Distributed botnet defense:** Edge/WAF rate limiting is still recommended in front of the app to absorb high-volume floods before they reach Python/DB workers.
- **Single-source `rate_limits` DB load:** Under extreme volumetric floods, DB-backed limiting still incurs one upsert per request before returning `429`. Edge/proxy limiting (`nginx` `limit_req` or Vercel Firewall) remains strongly recommended for internet-facing deployments.
- **SQLite `sentinel.db` cleanup:** `rate_limits` uses an in-process `RLock` in SQLite mode; run only one `local.py` instance.
- **Shared role accounts:** `login_role_fail` (`40/300s`) protects against distributed credential stuffing with a brief cooldown (`<= 60s`), which could briefly delay legitimate users during a widespread multi-IP attack against one shared role.
