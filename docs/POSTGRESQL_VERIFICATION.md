# PostgreSQL Verification & Recovery Report (Task 04A)

**Date:** 2026-12-29
**Isolated Stack:** Compose project `sentinel-task04a` (`FRONTEND_PORT=18080`, `API_PORT=18000`, `BRIDGE_PORT=18762`, `DEMO=1`, fresh volumes, temporary credentials outside Git). Unrelated host containers (`yoyo-postgres`, `yoyo-redis`) and the local SQLite runtime on port `8000` were left untouched.

---

## 1. Environment & Deployment Verification

- **Docker Engine:** `29.6.2`, Compose `v5.3.1`, WSL2 `docker-desktop` Running.
- **Containers Healthy:** `db` (`postgres:17-alpine`, PostgreSQL `17.12`), `api` (`python:3.12-slim`), `worker` (`1`, `2`, and `4` replicas tested), `frontend` (`nginx:alpine`).
- **Nginx & Headers:**
  - `GET http://127.0.0.1:18000/health` → `200`, `Server: None` (`--no-server-header`).
  - `GET http://127.0.0.1:18080/health` → `200 application/json`, `CSP_COUNT=1` (fixed missing `location = /health` proxy in `nginx.conf`).
  - `GET http://127.0.0.1:18080/` → `200`, `CSP_COUNT=1`, `connect-src 'self' http://127.0.0.1:18762` (envsubst from `BRIDGE_PORT`).
  - `GET http://127.0.0.1:18080/api/dashboard` → `401`, `CSP_COUNT=1` (no duplicate headers).
- **Network & Container Security:**
  - `sentinel-task04a_internal`: `internal=true` (`api`, `worker`, `db` only; no host port published for `db`).
  - `sentinel-task04a_frontend`: `internal=false` (`frontend`, `api` only).
  - `api`/`worker` run as `uid=1000(sentinel)` with only 5 `.py` files (`api.py`, `benchmark.py`, `db.py`, `detector.py`, `worker.py`), all owned by `sentinel:sentinel`.
  - Least-privilege DB check (`verify_database.py`): `ROLE: user=sentinel_app super=False createdb=False createrole=False | active_conns=3`.

---

## 2. Live Integration Scripts (via Nginx `:18080` & Direct `:18000`)

| Script | Result | Observed Output |
| --- | --- | --- |
| `verify_runtime.py --url http://127.0.0.1:18080 --wait 30` | **PASS** | `db=postgresql \| model=active \| worker_age=0.52s`, version `1.0.0`, backend source hash `915bd14976f8`, served assets match `dist/` |
| `verify_runtime.py --url http://127.0.0.1:18000 --wait 15` | **PASS** | Same + `POST /api/windows registered in /openapi.json` |
| `smoke_live.py` (`SENTINEL_EXPECT_DB=postgresql`) | **PASS** | `test.aa21d95e detected in 0.76 seconds Failed attempts followed by access`; `Review, permissions, audit and label isolation passed` |
| `verify_sequence.py` | **PASS** | `fixture.0c86fbeef8 Login → context change → object burst → privileged access → transfer 100 0.41 seconds` |
| `smoke_ui.mjs` | **PASS** | `Passed login, activity, risk, evidence, monitoring, sessions, benchmark, simulated notification and logout` |
| `verify_database.py` (as `sentinel_app`) | **PASS** | `PostgreSQL 17.12 \| tables=15 \| active_models=1 \| hb_rows=1 \| pending=0 \| failed=0` |

---

## 3. Data Integrity, Rate Limiting & Recovery Verification

| Test Case | Result | Evidence |
| --- | --- | --- |
| Concurrent identical submission | **PASS** | `test_postgresql.py`: 6 concurrent posts → `6×202`, `5` duplicates |
| Conflicting external ID | **PASS** | `409 Conflict` |
| Out-of-order session reconstruction | **PASS** | 4 shuffled events → 1 incident |
| Duplicate job prevention | **PASS** | `jobs_event_key` raises `IntegrityError` |
| Concurrent analyst reviews & duplicate labels | **PASS** | 4 concurrent `malicious` reviews → `[200, 409, 409, 409]`, `1` label row |
| Model approval transaction consistency | **PASS** | Invalid approve on active model → `409`, active model unchanged |
| Device pairing & delivery receipt persistence | **PASS** | Ed25519 `receipt_public_key` returned (no `receipt_key`), `delivery_receipts` row stored |
| Distributed rate limiting (2 separate API containers) | **PASS** | 20 concurrent requests across `:18011` and `:18012` (`RATE_EVENTS_LIMIT=10`) → `accepted_202=10`, `rejected_429=10`, `retry_after_ok=True`, `RATE_EVENTS_RECORDED=10` |
| 4-worker `SKIP LOCKED` + advisory locks + dead-letter | **PASS** | `test_multiworker.py`: 40 shuffled events → 4 incidents, all score `90`; injected failure retried 5× with `audit.action='failed'` while sibling event scored |
| Temporary DB outage (`docker compose pause db`) | **PASS** | `/health` timed out (`ReadTimeout`) cleanly; unpaused → recovered `200` (`worker_age=7.59s`) |
| Container restarts (`worker`, `api`, `db`) | **PASS** | All three recovered to `/health?require_worker=true` `200`; `events 65->65`, `incidents 12->12` |

---

## 4. Reproducing the PostgreSQL Tests

Use an isolated disposable PostgreSQL instance (never the user's SQLite or unrelated Docker containers):

```powershell
# Start isolated Compose stack with a temporary env file (not .env)
docker compose -p sentinel-task04a --env-file <scratch-env> -f compose.yaml up --build -d --wait

# Inspect schema, roles, constraints, and SQL latency
Get-Content -Raw verify_database.py | docker compose -p sentinel-task04a exec -T api python -

# Run automated PG tests inside the internal network against disposable DBs
# (sets SENTINEL_PG_URL and SENTINEL_PG_MW_URL to two empty DBs owned by APP_DB_USER)
pytest -v -p no:cacheprovider backend/test_postgresql.py backend/test_multiworker.py
```

When `SENTINEL_PG_URL` is unset, `test_postgresql.py` and `test_multiworker.py` skip cleanly so host SQLite runs remain green.

---

## 5. Remaining Limitations

- **Aggregate worker heartbeat:** `worker_health` tracks only one row (`id='worker'`); per-replica failure is masked as long as one worker remains alive.
- **Process-local semaphores:** `MAX_CONCURRENT_LOGIN` and `MAX_CONCURRENT_TRAIN` remain per-API-process (not globally distributed).
- **Schema migrations & missing indexes:** No Alembic yet (out of scope for Task 04A); `jobs.created`, `incidents.ts`, `audit.ts`, `models.state`, and `tokens.expires` remain unindexed.
- **Local vs. remote TLS:** Compose uses internal plaintext TCP inside the `internal: true` Docker bridge; hosted remote PostgreSQL TLS (`sslmode=verify-full`) is tested via `test_database_url.py` and `check_hosted.py`, not against a live managed cloud PostgreSQL endpoint.
- **Shared role accounts & `flow.joblib`:** Unchanged deferred items (`viewer`/`analyst`/`admin` shared identities; UNSW-NB15 `flow.joblib` absent; Windows `Security` Event Log requires elevation).
