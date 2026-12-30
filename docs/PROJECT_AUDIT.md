# Sentinel IDS (SecureNet 2K26) — Project Audit & Baseline Verification

**Audit date:** 2026-12-28
**Audited commit (`HEAD`):** `9c4ea4b04ce20cbdd94a3b139ae4dfc3b20e5de9` (`9c4ea4b`) on branch `master`
**Remote (`origin`):** `https://github.com/kukuaiworld/SecureNet.git` (in sync with `origin/master`)
**Scope:** Baseline inspection, verification of existing tests/build/runtime, 18-requirement evaluation, security review, and prioritized remediation plan. No detection features or application code were modified in this task.

---

## 1. Executive Summary

Sentinel IDS is a functional, well-structured defensive detection and review prototype spanning a React 19 UI, FastAPI backend, SQLAlchemy data layer (PostgreSQL in Compose/Vercel, SQLite in local demo), Python background worker, rule + sequence + Isolation Forest detection engine, offline UNSW-NB15 benchmark script, and Windows metadata collector agent.

### Headline Verification Results

| Check | Status | Actual Observed Evidence |
| --- | --- | --- |
| `pytest -v -p no:cacheprovider backend/test_system.py backend/test_database_url.py` | **PASS** | `7 passed, 1 warning in 25.79s` (Python 3.11.15 in `.venv`) |
| `python -B backend/check_hosted.py` | **PASS** | `Hosted checks passed` (simulated hosted policy on in-memory SQLite) |
| `npm.cmd run build` | **PASS** | `dist/app.js` (251.1 KB), `dist/app.css` (8.6 KB), `dist/index.html` built in `1773ms` |
| UI smoke test (`smoke_ui.mjs` logic vs `127.0.0.1:8000`) | **PASS** | `Passed login, activity, risk, evidence, monitoring, sessions, benchmark, simulated notification and logout` |
| `docker compose config --quiet` | **PASS** | Exit code `0` (YAML syntax/interpolation valid) |
| `uv pip check --python .venv\Scripts\python.exe` | **PASS** | `Checked 37 packages in 65ms — All installed packages are compatible` |
| `npm.cmd audit --omit=dev` | **PASS** | `found 0 vulnerabilities` (production dependencies) |
| `npm.cmd audit` (including devDependencies) | **WARN** | `2 high severity vulnerabilities` (`jsdom@26.1.0` → `parse5` 7.0.0–8.1.0 DoS, `GHSA-wp8c-jm64-5g84`) |
| Live local API & SQLite worker (`127.0.0.1:8000`) | **PASS (STALE)** | Healthy (`200 {"ok":true}`), worker heartbeat `0.82s`, SQLite `sentinel.db` intact; **running pre-`9c4ea4b` code** (`POST /api/windows` returns `405` and is absent from `/openapi.json`) |
| `verify_flow.py` (UNSW-NB15 Random Forest + flow IF) | **BLOCKED** | `flow.joblib` and `UNSW_NB15_*-set.csv` are absent from workspace |
| `smoke_live.py` (Compose PostgreSQL + nginx `:8080`) | **BLOCKED** | Docker service `com.docker.service` stopped; port `8080` closed; no local PostgreSQL server |
| `verify_sequence.py` (live multi-layer fixture `:8080`) | **BLOCKED** | Port `8080` closed (hardcodes `http://127.0.0.1:8080/api/`) |
| Windows Event Log collection (`Security` / `Defender`) | **PARTIAL** | `Defender` Operational log readable; `Security` log inaccessible (`UnauthorizedAccessException`) |
| Git history & secret exposure | **PASS** | Clean working tree, no secrets or `.env`/DB/model files found in all 7 commits |

---

## 2. Component-by-Component Audit

### 2.1 React Frontend (`web/app.jsx`, `web/style.css`, `web/index.html`, `package.json`)

- **Stack:** React 19.3.1, `lucide-react` 1.96.0, bundled via `esbuild` 0.28.2 (`npm run build` emits `dist/app.js`, `dist/app.css`, `dist/index.html`).
- **Views implemented:** Login, Security Overview / Incidents (stats, 1h/6h/24h activity bar chart, risk donut, search/filter/sort), Incident Evidence Drawer (signals, deviations, event timeline, review history, flag/verify form), Events (latest 100), Monitoring (Windows collector metrics, baseline/IF progress, top processes, network history table), Sessions (latest 100 groups, up to 500 events per detail), Review queue (flagged only), Models (UNSW benchmark report, candidate training, approve/rollback), Audit (non-viewer only).
- **Bugs & limitations found:**
  1. **Unauthenticated polling loop:** `App`'s `useEffect` polls `GET /api/dashboard?hours=...` every 2.5 seconds even on the login screen, generating continuous `401` responses while signed out.
  2. **Broken Events context search:** `Events` filters using `Object.values(e).join(' ')`, which serializes nested `e.context` as `"[object Object]"` so searching context fields (layer, device, method, status, protocol, destination) fails.
  3. **Hardcoded hosted bridge origin:** `WindowsLink` only renders when `location.origin === 'https://secure-net-blond.vercel.app'`, preventing custom domains or preview/staging HTTPS origins from using the collector bridge without code edits.
  4. **Unstable React key in Monitoring table:** Network history rows use `key={e.ts}` instead of a unique event ID, risking reconciliation collisions on identical timestamps.
  5. **Mismatched sensor snapshot/features:** `Monitoring` picks the latest `flow` event with `e.features` independently from the latest `flow` event for `net`, so pending new samples display stale model scores next to fresh counters.
  6. **No pagination / server-side filtering:** UI is capped at the latest 500 incidents, 100 stream events, 100 sessions, 100 audit records, and 20 sensor snapshots.
  7. **Browser-only alerting:** `Alerts` relies on the Web Notification API while the tab remains open; no email/webhook/SIEM/SSE/WebSocket push alerts exist.
  8. **Review queue omission:** `Review queue` lists `status === 'flagged'` only; `inconclusive` cases are accessible only via the Incidents filter.
  9. **Inline styles:** Bar heights and conic-gradient ring require `'unsafe-inline'` in CSP `style-src`.

### 2.2 FastAPI Backend (`api.py`, `local.py`)

- **Endpoints:** `GET /health`, `POST /api/login`, `POST /api/logout`, `POST /api/events`, `POST /api/windows` (added in `9c4ea4b`), `POST /api/replay`, `GET /api/dashboard`, `GET /api/incidents/{key}`, `GET /api/session`, `GET /api/benchmark`, `POST /api/incidents/{key}`, `POST /api/train`, `POST /api/models/{key}/{action}`, plus static UI mount at `/`.
- **Strengths:** Strict Pydantic models (`extra="forbid"`, `AwareDatetime`, `IPvAnyAddress`, bounded lengths/numeric ranges), constant-time `SOURCE_KEY` check via `secrets.compare_digest`, Argon2id password verification (`pwdlib.PasswordHash.recommended()`), hosted secret validation (`detector.secret`), disabled OpenAPI schema when `hosted=True`, and hosted `Sec-Fetch-Site` + CSP + `no-store` + `nosniff` middleware.
- **Bugs & limitations found:**
  1. **Stale running server on `:8000`:** Active `local.py` process (PIDs `15956`/`18092`) was started before commit `9c4ea4b`. `/openapi.json` lacks `/api/windows` and `POST /api/windows` returns `405` (`StaticFiles` mount handles GET/HEAD only), while `dist/app.js` on disk was rebuilt from `9c4ea4b`.
  2. **Auth check runs after payload validation in `/api/events`:** Verified live — unauthenticated `POST /api/events` with `{}` returns `422` instead of `403`, exposing schema validation behavior before verifying `X-Source-Key`.
  3. **No rate limiting / lockout on `/api/login` or `/api/events`:** Unlimited Argon2 attempts and event ingestion are possible at the app layer. (Flagging alone is rate-limited to 10/min/role.)
  4. **Unauthenticated failed-login event flooding:** `login()` calls `observe(c, data.role, "login_failed", "/login")` on every wrong password, inserting rows into `events` and `jobs` and triggering `console` alerts — enabling DB bloat and alert spam by unauthenticated callers. Client IP is also hardcoded to `"127.0.0.1"`.
  5. **Missing security headers in non-hosted mode:** Live `GET /` on `127.0.0.1:8000` returned `None` for `Content-Security-Policy`, `X-Content-Type-Options`, `Cache-Control`, and `X-Frame-Options`. Even in hosted mode, `X-Frame-Options` and `Referrer-Policy` are not set (CSP `frame-ancestors 'none'` handles framing on modern browsers).
  6. **Viewer audit history inconsistency:** `GET /api/dashboard` masks `audit` to `[]` for `viewer`, yet `GET /api/incidents/{key}` returns `history` (audit rows targeting that incident, verified live: `1` row returned to `viewer`).
  7. **Viewer can overwrite `inconclusive` verdict:** `review()` only rejects `status in ("malicious", "benign")` or `status == data.action`, allowing a `viewer` to re-flag an `inconclusive` incident back to `flagged`.
  8. **GET endpoint causes DB writes and exposes runtime metadata:** Every `GET /api/incidents/{key}` inserts 3 telemetry rows (`api`, `network`, `host`) including `os.getpid()`, `threading.active_count()`, and client IP/port — visible to `viewer` via `stream`/`sessions`.
  9. **Logout not logged or emitted:** `POST /api/logout` deletes the session cookie/token without calling `log()` or `observe(..., "logout", ...)`, so console logout never records an audit entry or correlation boundary event.
  10. **Hosted `/api/windows` all-or-nothing batching:** One invalid/conflicting event inside a batch of up to 20 events rolls back the entire transaction with no per-item status report.
  11. **Synthetic demo and live data share one database:** Enabling `DEMO=1` seeds synthetic actors alongside real ingested telemetry in the same tables (no separate tenant/flag in DB schema or UI metrics beyond `source == "demo"`).
  12. **Float bucket edge case in `dashboard()`:** `bucket = func.floor((events.c.ts - start) / width)` guards upper bound with `min(23, int(i))` but does not clamp a hypothetical negative result from floating-point drift.

### 2.3 PostgreSQL & Data Layer (`db.py`)

- **Schema:** 10 tables defined in `db.py` (`events`, `jobs`, `incidents`, `audit`, `labels`, `models`, `model_bytes`, `tokens`, `users`, `worker_health`). Existing local `sentinel.db` (created before commit `9ad708c`) currently contains 9 tables and lacks `model_bytes` until restarted on `HEAD`.
- **Hosted TLS hardening:** `database_url()` upgrades Neon pooled hostnames (`ep-*-pooler.*.neon.tech`) from `sslmode=require` to `verify-full`, rejects unsafe modes/extra query parameters, forces `postgresql+psycopg`, sets `prepare_threshold=None` for transaction pooling, and uses `/etc/ssl/certs/ca-certificates.crt` when present. Verified by `test_database_url.py` (`3/3 passed`).
- **Local DB verified read-only (`sentinel.db`):** `events: 30` (31 after live login probe), `incidents: 10`, `audit: 17`, `jobs: 0`, `labels: 0`, `models: 1`, `tokens: 1`, `users: 3`, `worker_health: 1`.
- **Gaps & limitations:**
  1. **No live PostgreSQL test executed in this audit:** No local PostgreSQL service exists and Docker Desktop (`com.docker.service`) is stopped; PostgreSQL locking (`pg_advisory_xact_lock`, `SKIP LOCKED`), concurrency, and TLS were **not** exercised live.
  2. **No schema migration tooling:** Only one ad-hoc `ALTER TABLE events ADD COLUMN context JSON` check runs at startup. No Alembic or versioned migration history exists.
  3. **Missing indexes:** `jobs.created`, `incidents.ts`, `audit.ts`, `models.state`, and `tokens.expires` are unindexed, causing sequential scans as tables grow.
  4. **No retention / cleanup jobs:** `events`, `audit`, and `incidents` grow unboundedly. Expired `tokens` are purged only during a successful `POST /api/login`.
  5. **`model_bytes` created even locally** via `meta.create_all()` (unused in SQLite/Compose modes).

### 2.4 Python Worker (`worker.py`)

- **Strengths:** Atomic enqueue in `api.py` (same transaction as event insert), `SELECT ... FOR UPDATE SKIP LOCKED` on PostgreSQL, per-stream advisory locks (`stream:{source}:{actor}`), late-arrival recomputation (±3600s window), 5-attempt retry limit with `failed` audit record and safe exception class name logging, `SIGTERM` graceful stop handling, hosted startup reconnect loop, and periodic heartbeat (`worker_health`, stale threshold 16s in UI).
- **Bugs & limitations found:**
  1. **Unchecked `row.context.get(...)`:** `identity()` safely uses `row.context or {}`, whereas session-key construction directly calls `row.context.get(...)`, which would throw `AttributeError` on legacy/raw rows with `NULL` `context`.
  2. **Single-row heartbeat assumption:** `dashboard()` calls `select(heartbeat.c.ts)` without `.limit(1)` or `id == 'worker'` filter; `worker.py` updates all rows in `heartbeat`.
  3. **Unbounded recomputation cost on hot actors:** Every new event for a busy actor/source recomputes all previously scored events in `[event.ts, event.ts + 3600]`, which can degrade throughput under burst traffic.
  4. **No dead-letter inspection/replay endpoint:** Failed jobs (`attempts >= 5`) remain in `jobs` and must be inspected/reset manually in SQL.
  5. **No multi-worker live test:** Only single-thread `local.py` worker execution was tested live.

### 2.5 Windows Monitoring Agent (`agent.py`, `start-monitor.cmd`, `start-cloud-monitor.cmd`, `requirements-agent.txt`)

- **Design:** Privacy-preserving local metadata collector (no packet payloads, command lines, or passwords). Collects TCP established counts, distinct remote IPs/ports, process count/starts, byte deltas, socket lifecycle (`new_connections`, `short_lived`), top 5 process names by connection count, and polls Windows Event Log IDs `4625`, `4728`, `4732` (`Security`) and `1116` (`Defender/Operational`).
- **Environment readiness verified:**
  - `.venv` does **not** have `psutil` installed (`psutil: False`), so `agent.py` cannot run with `.venv`.
  - Global Python 3.14.5 has both `psutil: True` and `httpx: True` (used if `python` resolves to it).
  - Windows `Defender/Operational` log is **readable**; Windows `Security` log is **inaccessible (`UnauthorizedAccessException`)** under the current user account.
  - No `.python/`, `agent.db`, `agent.lock`, or `agent-bridge.lock` exist; no `agent.py` process is currently running.
- **Bugs & security issues found:**
  1. **Hardcoded Vercel origin in bridge mode:** `serve()` hardcodes `origin = "https://secure-net-blond.vercel.app"`, matching `web/app.jsx`.
  2. **Hardcoded port `8080` in non-bridge mode:** `client` targets `http://127.0.0.1:8080`, so non-bridge mode cannot talk to native `local.py` on port `8000` without editing code or running Compose.
  3. **Bridge queue is in-memory only:** `--bridge` opens SQLite `:memory:` capped at 500 newest rows, silently dropping older telemetry when the admin tab is closed and resetting Event Log checkpoints to `$end` on every restart (missing events occurring while stopped).
  4. **Weak bridge authentication & GET side effects:** `127.0.0.1:18761/samples` checks only `Host`, `Origin`, and static `X-Sentinel: 1` (no pairing token/secret; spoofable by non-browser local processes). `GET /samples` deletes rows via `X-Ack`, violating HTTP GET idempotency. Single-threaded `HTTPServer` blocks while polling.
  5. **Poison-pill queue stall:** Non-bridge `flush()` stops at the first `4xx`/`5xx` (`raise_for_status()`), blocking all subsequent queued events if one row triggers `409`/`422`.
  6. **Naive `.env` parser:** Does not ignore `#` comment lines or strip quotes/whitespace.
  7. **No automated tests:** Neither `agent.py` sampling, retry/ACK semantics, nor bridge CORS/security rules have unit tests.

### 2.6 Docker Compose & Vercel Deployment (`compose.yaml`, `Dockerfile`, `nginx.conf`, `vercel.json`, `Dockerfile.vercel`, `Dockerfile.worker`, `VERCEL.md`)

- **`docker compose config --quiet`:** Valid (exit code `0`).
- **Docker runtime status:** `com.docker.service` is stopped; this shell also receives `Access is denied` on `C:\Users\Yash rathore\.docker\config.json`, so container builds and live Compose tests could not be run here.
- **Findings:**
  1. **`Dockerfile` copies unnecessary files & runs `COPY` as root:** `COPY *.py .` copies test/dev scripts (`test_system.py`, `smoke_live.py`, `agent.py`, `local.py`, `check_hosted.py`, etc.) into the Compose API/worker image, and `USER sentinel` precedes `COPY` (files are root-owned rather than `--chown=sentinel:sentinel`). Compare with `Dockerfile.vercel` and `Dockerfile.worker`, which properly copy only runtime files.
  2. **`nginx.conf` lacks proxy/security headers:** Sets only `Host` and `X-Forwarded-Proto`; does not add CSP, `X-Content-Type-Options`, `X-Frame-Options`, `client_max_body_size`, or rate limiting.
  3. **Vercel deployment untested from this environment:** `VERCEL.md` correctly flags Deployment Protection (`All Deployments`), fresh managed PostgreSQL, 5 independent secrets, and edge rate limiting as release gates. Note `vercel.json` pins `iad1` and 1 daemon worker instance; `Dockerfile.vercel` passes `--no-access-log`.

### 2.7 Authentication & Authorization

- **Implemented:** Argon2 password hashing (`pwdlib[argon2]`), 32-byte random URL-safe session tokens stored as SHA-256 digests in `tokens`, 8-hour TTL, `HttpOnly`, `SameSite=Strict`, `Secure` in hosted mode or `HTTPS=1`, constant-time `X-Source-Key` check, role checks on `/api/replay`, `/api/train`, `/api/models/*`, `/api/windows`, and non-flag verdicts.
- **Gaps & risks:**
  1. Shared role identities (`viewer`, `analyst`, `admin`) — no individual user accounts, no MFA, no password-reset flow.
  2. No login rate limiting/lockout and unauthenticated failed-login event flooding (Section 2.2).
  3. `viewer` can read per-incident audit history via `GET /api/incidents/{key}` despite `dashboard().audit` being hidden (Section 2.2).
  4. `viewer` can re-flag an `inconclusive` incident back to `flagged` (Section 2.2).
  5. Hosted `Sec-Fetch-Site` check defaults missing header to `"same-origin"` (safe for API clients without cookies, weaker than pairing with `Origin` check for cookie-bearing requests).
  6. Local mode sets `Secure=False` unless `HTTPS=1` (acceptable for `127.0.0.1` HTTP dev only).

### 2.8 Isolation Forest (`detector.py`)

Two separate Isolation Forest paths are implemented and active/runnable:
1. **Session Isolation Forest (`train` / `anomaly`):**
   - 5 features: `events`, `failures`, `addresses`, `megabytes`, `privileges`.
   - `IsolationForest(n_estimators=96, random_state=42)` trained on **300 synthetic baseline rows** (`random.Random(17)`) plus confirmed `benign` rows from the earliest 75% of `labels` (newest 25% held out for TP/TN/FP/FN evaluation).
   - Heuristic scaling: `max(0, min(100, round((raw - 0.42) * 300)))`, alert threshold `>= 70`.
   - Current live artifact (`models/29504d87d05744818f24ab1c109e040e.joblib`, 528,243 bytes, SHA-256 verified against DB): `confirmed_training: 0`, `synthetic_training: 300`, `holdout: 0`, `tp=tn=fp=fn=0`.
   - **Limitation:** Purely synthetic baseline until real benign labels are confirmed; no feature normalization/scaling; arbitrary linear score offset (`0.42`, `*300`); malicious confirmed labels are never used for supervised training (holdout only).
2. **Device rolling Isolation Forest (`device_model` / `device_fit`):**
   - Up to 8 features: `connections`, `ports`, `destinations`, `sent`, `received`, `new_connections`, `owners`, `short_lived`.
   - Activates after 40 prior `windows` `flow` samples within rolling 1 hour; fits earliest 70% of up to 160 observations (`n_estimators=48, random_state=17`), sets cutoff at `max(0.5, quantile(0.98))` of the remaining 30%.
   - Verified via `test_system.py::test_device_isolation_forest` (`PASSED`).
   - **Limitation:** Unsupervised — sustained anomalies can poison the rolling baseline. No guard if `fields` evaluates to empty `()`. Real Windows accuracy is unestablished.

A third **flow Isolation Forest** (`make_pipeline(FunctionTransformer(np.log1p), IsolationForest(n_estimators=120, random_state=42))`) exists in `benchmark.py` for UNSW-NB15 flows, currently **not installed** (Section 2.9).

### 2.9 Random Forest & UNSW-NB15 Benchmark (`benchmark.py`, `benchmark.json`, `verify_flow.py`)

- **Runtime status:** **MISSING / DISABLED.** Neither `flow.joblib` nor `UNSW_NB15_training-set.csv` / `UNSW_NB15_testing-set.csv` exist in `d:\SecureNet`. `GET /api/benchmark` returns `installed: false`. Requests with `context.flow_features` return HTTP `503 Flow model unavailable` (and are unconditionally disabled when `hosted=True`). `verify_flow.py` cannot execute.
- **Historical checked-in report (`benchmark.json`, checksums recorded; not re-run in this audit):**
  - Splits: `33,716` train, `8,429` validation, `82,670` test (deduplicated 15-field vectors; `Reconnaissance` excluded from train/val).
  - Feature selection: 12 of 15 fields via permutation importance on 3,000 train rows (`selection_before`: `0.3837` → `selection_after`: `0.3972` macro F1 on the selection fold only).
  - Binary metrics (RF threshold `0.5` OR flow IF threshold `0.7061`): precision `93.7%`, recall `67.1%`, F1 `78.2%`, average precision `88.0%`, FPR `4.29%`, Brier score `0.116`, `independent_anomalies: 156`.
  - **Key weaknesses documented in `benchmark.json`:**
    - Excluded unseen family (`Reconnaissance`, 5,112 flows): **`40.5%` recall** (misses `59.5%`).
    - Multi-class `known` macro F1: **`0.395`** (weighted F1 `0.753`, accuracy `78.6%`).
    - Rare attack classes (<1% of train) are rarely named correctly: `Analysis` (`31` alerts / `384`, **`0` correctly named**), `Backdoor` (`260`/`303`, **`6` named**), `Shellcode` (`420`/`773`, **`7` named**), `Worms` (`98`/`110`, **`5` named**).
    - `flows_per_second: 66,976` reflects offline in-memory scoring only (excludes ingestion/DB/worker).
    - Same benchmark informed development; no independent external evaluation exists.

### 2.10 Detection Rules (`detector.py`)

Rules combine via `min(100, max(signals.values(), default=ml) + 5 * max(0, len(signals) - 1))`; incidents open at `score >= 65`.

- **Host/Windows:** Defender alert (`98`), Windows group membership change (`80`), repeated host auth failures >=5 (`85`), MAD rolling device baselines (`75`) for `connections`, `destinations`, `ports`, `started`, `sent` after 20 prior samples (**note:** `received` is omitted from MAD rules).
- **Access/API/Auth:** Out-of-scope object access (`95`), sensitive action (`70` — **noisy:** fires even when authorized), repeated login failures >=5 in 5m (`75`), repeated authorization denials >=5 (`80`), rapid address changes >=4 (`65`), large data transfer >=100 MB (`70`), rapid object enumeration >=10 (`83`), gradual object enumeration >=20 in 1h (`76`), regular automated request burst >=30 in <60s with `gap_std < 0.25` (`78`), unusual port diversity >=20 (`75`), adaptive automation pattern (`86` — requires >=12 api/app actions, >=3 denials/429s, >=6 route transitions, >=6 objects, >3× pace change).
- **Sequences (reset on `logout`):**
  - Failed attempts (>=3) followed by `login_success` within 300s (`90`).
  - `login_success` → `privilege_change` → `download` (`95`).
  - `login_success` → (`token_change` or device change) → >=5 distinct objects → (`privilege_change` or `sensitive`) → `download` >=1 MB (`99`).
- **Gaps:** Static hardcoded thresholds (not tenant/environment configurable), no rule-suppression/allowlist mechanism, no per-rule unit tests covering all rules and boundary conditions.

### 2.11 Model Artifacts & Dependencies

- **Local model artifact:** `models/29504d87d05744818f24ab1c109e040e.joblib` (528,243 bytes), SHA-256 matches `sentinel.db` `models.digest`. Local mode uses plain SHA-256 (tamperable if both disk and DB are compromised); hosted mode upgrades to HMAC-SHA256 via `MODEL_SIGNING_KEY`. `joblib` deserialization remains inherently executable pickle format.
- **Missing artifact:** `flow.joblib` absent.
- **Python dependencies (`requirements.txt`):** `fastapi==0.116.1`, `uvicorn==0.35.0`, `SQLAlchemy==2.0.43`, `psycopg[binary]==3.2.9`, `scikit-learn==1.7.1`, `pwdlib[argon2]==0.2.1`, `httpx==0.28.1`, `pytest==8.4.1`. All 37 resolved packages in `.venv` are compatible (`uv pip check`).
  - **Version drift:** `Dockerfile`, `Dockerfile.vercel`, `Dockerfile.worker`, and `README.md` target Python **3.12**; local `.venv` uses Python **3.11.15** (and `pip` is absent inside the `uv`-created `.venv`). Also transitive packages (`numpy==2.4.6`, `scipy==1.17.1`, `pydantic==2.14.4`, `joblib==1.6.0`) are unpinned in `requirements.txt` (no lockfile/hashes).
  - **Deprecation warning:** `starlette/testclient.py:51` triggers `anyio.abc.BlockingPortal` deprecation warning under `anyio==4.16.0`.
- **Agent dependencies (`requirements-agent.txt`):** `psutil>=6,<8`, `httpx==0.28.1` — missing from `.venv`, present in global Python 3.14.5.
- **Node dependencies (`package.json`, `package-lock.json`):** `npm audit --omit=dev` → **0 vulnerabilities**. Full `npm audit` reports **2 high** dev-only vulnerabilities via `jsdom@26.1.0` → `parse5` (`GHSA-wp8c-jm64-5g84`, DoS). Fix requires breaking upgrade to `jsdom@31.3.0`.

### 2.12 Existing Testing Scripts

| Script | Status | What It Tests / Limitation |
| --- | --- | --- |
| `test_system.py` | **PASS** (4/4) | API lifecycle, auth/RBAC, dedup, multi-layer correlation, late arrivals, 5-retry dead-letter, 5-stage sequence, host MAD baseline, adaptive automation, device IF (SQLite temp DB only) |
| `test_database_url.py` | **PASS** (3/3) | Hosted PostgreSQL URL TLS upgrade/rejection, local URL passthrough |
| `check_hosted.py` | **PASS** | Simulated `SECURENET_HOSTED=1` policy, secrets, CSP/headers, `/api/windows`, HMAC corruption check (in-memory SQLite only) |
| `smoke_ui.mjs` | **PASS*** | React client in jsdom vs live API (*hardcodes `:8080`; verified via temp copy targeting `:8000`) |
| `smoke_live.py` | **BLOCKED** | Concurrent ingest, dedup, PostgreSQL worker, review isolation (*hardcodes `:8080` and asserts `database == 'postgresql'`) |
| `verify_sequence.py` | **BLOCKED** | 4-layer sequence fixture against live API (*hardcodes `:8080`) |
| `verify_flow.py` | **BLOCKED** | Re-scores UNSW-NB15 split & checks runtime parity (*requires absent `flow.joblib` + CSVs) |
| `test-local-spike.py` | Not run | Manual socket spike generator (creates 32 loopback TCP connections for 25s; not an automated test) |

### 2.13 Git Configuration & Secret Exposure

- **Branch & remote:** `master` tracking `origin/master` at `https://github.com/kukuaiworld/SecureNet.git`.
- **History:** 7 commits (`aa1605a` → `9c4ea4b`). Working tree clean prior to creating this audit document.
- **Tracked sensitive files:** **None.** Searched all commit histories (`git log --all --name-only`) for `.env`, `*secret*`, `*credential*`, `*.db`, `*joblib*`, `*.pem`, `*key*`, `*sqlite*`, `node_modules`, `.venv`, `agent.log` — zero matches.
- **Tracked secret patterns:** `git grep` across tracked files (excluding `benchmark.json`, `package-lock.json`, and synthetic fixture values in `check_hosted.py`) returned zero matches (exit `1`).
- **Ignored local files properly excluded:** `.env`, `.pytest_cache/`, `.venv/`, `__pycache__/`, `dist/`, `models/`, `node_modules/`, `sentinel.db`.
- **Minor hygiene notes:** `check_hosted.py` uses deterministic synthetic fixture strings (safe, clearly test-only). `.gitignore` ignores `flow.joblib` and `UNSW_NB15_*-set.csv`, keeping binary models/datasets out of Git.

---

## 3. Evaluation of All 18 Project Requirements

> **Note:** No numbered "18 project requirements" specification document exists inside this repository. The 18 requirements below are mapped directly from `README.md`, `VERCEL.md`, the implemented codebase, and the audit scope — clearly evaluated strictly on observed evidence.

| # | Project Requirement | Status | Evidence & Key Gap |
| --- | --- | --- | --- |
| 1 | React operations console & views | **PARTIAL** | All 7 views build & pass `smoke_ui.mjs`; gaps: login-screen polling, broken Events context search, hardcoded bridge origin, `key={e.ts}`, stale sensor feature join, no pagination |
| 2 | FastAPI backend & strict input validation | **PARTIAL** | Strict Pydantic schemas & full CRUD/workflow endpoints pass tests; gaps: `422` before `403` on `/api/events`, running `:8000` server stale (pre-`9c4ea4b`), missing security headers in local mode |
| 3 | PostgreSQL persistence & transactional enqueue | **PARTIAL** | Schema, hosted TLS `verify-full`, & SQLite fallback implemented and unit-tested (`test_database_url.py`); **unverified against live PostgreSQL** (Docker stopped); no migrations, missing indexes, no retention |
| 4 | Python background worker & retries | **PARTIAL** | `SKIP LOCKED`, advisory locks, 5-attempt dead-letter, `SIGTERM`, heartbeat verified in tests & SQLite live; `row.context.get` lacks `or {}`; no dead-letter replay API; PG concurrency unverified |
| 5 | Authentication & session management | **PARTIAL** | Argon2 hashing, SHA-256 session tokens, HttpOnly/SameSite=Strict, 8h TTL, logout invalidation verified; gaps: shared role identities (no MFA/individual users), no login rate limit, unauth failed-login DB writes, logout not logged |
| 6 | Role-based access control (RBAC) | **PARTIAL** | `viewer`/`analyst`/`admin` restrictions enforced on verdicts/train/replay/models; gaps: `viewer` sees per-incident audit `history` in `GET /api/incidents/{key}` and can re-flag `inconclusive` back to `flagged` |
| 7 | Event ingestion, dedup & idempotency | **PARTIAL** | `X-Source-Key`, unique `(source, external)`, `duplicate=true`, `409` conflict, future-time rejection pass `test_system.py`; gaps: schema validated before auth (`422` leak), no ingestion rate limit |
| 8 | Multi-layer session correlation | **PASS** | Session ID, token fingerprint, request ID, device, client, actor+time, and `logout` boundary verified across `test_system.py`; caveat: console logout emits no `logout` event, and Docker proxy peer IP can mask clients |
| 9 | Rule-based & multi-stage sequence detection | **PASS (with tuning gaps)** | Host, access/API, adaptive automation, and 3-stage/5-stage sequence rules verified in `test_system.py`; gaps: `received` missing from MAD rules, authorized `sensitive` actions always alert (`70`), static thresholds, no allowlisting |
| 10 | Isolation Forest — session anomaly detector | **PARTIAL** | Active (`models/29504d87...joblib`, SHA-256 match), retraining & holdout split tested; trained solely on 300 synthetic samples (`confirmed_training: 0`, `holdout: 0`), unscaled heuristic score mapping |
| 11 | Device rolling baseline & rolling IF | **PARTIAL** | MAD (20 samples) + rolling IF (40 samples, 70/30 split) pass `test_system.py`; no empty-`fields` guard, unsupervised poisoning risk, unvalidated Windows accuracy |
| 12 | Random Forest + flow IF (`UNSW-NB15`) | **FAIL / MISSING** | `flow.joblib` & CSVs absent; runtime returns `503` (disabled on hosted); `benchmark.json` shows `40.5%` unseen recall, `0.395` macro F1, rare-class naming near zero (`Analysis` `0/384`) |
| 13 | Human-in-the-loop review, flagging & labels | **PASS (with minor RBAC gap)** | Flagging rate-limited (10/min/role), flags excluded from training, malicious/benign verdicts freeze labels; minor gap: `viewer` can downgrade `inconclusive` to `flagged`, Review queue hides `inconclusive` |
| 14 | Model lifecycle & artifact integrity | **PARTIAL** | Train/approve/rollback audited & tested; hosted HMAC-SHA256 verified in `check_hosted.py`; local mode uses plain SHA-256; `joblib` pickle remains executable serialization |
| 15 | Windows monitoring agent & collector bridge | **PARTIAL** | Code implements metadata sampling, Event Log polling, local retry queue & bridge; `psutil` missing from `.venv`, `Security` log unreadable without elevation, hardcoded `:8080` & Vercel origin, `:memory:` bridge queue, weak bridge auth, no tests |
| 16 | Alerting & live monitoring UX | **PARTIAL** | 2.5s dashboard polling, worker heartbeat staleness (`16s`), and Web Notifications work in `smoke_ui.mjs`; no background/email/webhook/SSE notifications; polls even when logged out |
| 17 | Docker Compose & hosted Vercel deployment | **BLOCKED / PARTIAL** | `compose.yaml` parses cleanly (`COMPOSE_EXIT:0`), hosted checks pass on SQLite; Docker daemon stopped so containers never verified here; `Dockerfile` copies test scripts as root; `nginx.conf` lacks headers/rate limits; Vercel deploy untested |
| 18 | Testing, dependencies & Git secret hygiene | **PARTIAL** | `pytest` (7/7), `check_hosted.py`, `npm run build`, `smoke_ui.mjs` (adapted to `:8000`), `uv pip check`, `npm audit --omit=dev` (0 vulns), clean Git history; blocked: `smoke_live.py`, `verify_sequence.py`, `verify_flow.py`; 2 high devDependency vulns (`parse5`); unpinned transitive Python deps |

**Summary tally (18 requirements):** `PASS` / `PASS (with gaps)`: **3** · `PARTIAL`: **13** · `BLOCKED / PARTIAL`: **1** · `FAIL / MISSING`: **1**.

---

## 4. Prioritized Fix Backlog

### P0 — Critical Security & Correctness

1. **Block unauthenticated DB/alert flooding & add rate limiting (`api.py`):** Rate-limit `/api/login` (per IP + role) and `/api/events`; stop inserting `events`/`jobs` for unauthenticated failed logins directly into the production event queue (or isolate/aggregate auth failure telemetry separately with real client IP behind trusted proxies).
2. **Authenticate `/api/events` before body validation (`api.py`):** Move `x_source_key` validation into a FastAPI dependency so unauthorized requests always return `403` without leaking schema validation (`422`).
3. **Fix RBAC leaks in incident review & history (`api.py`):** Restrict `history` in `GET /api/incidents/{key}` (or filter audit notes) consistently with `dashboard().audit` for `viewer`, and prevent `viewer` from reverting `inconclusive` incidents back to `flagged`.
4. **Harden Windows bridge authentication (`agent.py`, `web/app.jsx`):** Add a user-generated pairing token (avoid static `X-Sentinel: 1`), switch ACK/delete from `GET` to `POST`, persist bridge queue/checkpoints or warn on restart, and make allowed origin configurable instead of hardcoded.
5. **Restart stale local server (`local.py`):** Stop the pre-`9c4ea4b` running process on port `8000` before testing `/api/windows` locally so backend and `dist/` match `HEAD`.

### P1 — High-Priority Reliability, Detection & Deployment

6. **Eliminate hardcoded URLs in `agent.py`, `smoke_live.py`, `verify_sequence.py`, and `web/app.jsx`:** Read target URL / allowed bridge origin from environment/config so Compose (`:8080`), native (`:8000`), and custom hosted domains work cleanly.
7. **Fix React UI bugs (`web/app.jsx`):** Stop 2.5s dashboard polling while logged out; search nested `e.context` values properly in Events; use event ID instead of `e.ts` as row key in Monitoring; match `features` to the exact `flow` row displayed.
8. **Add security headers in local/Compose (`api.py`, `nginx.conf`):** Apply `X-Content-Type-Options: nosniff`, `Cache-Control: no-store` on `/api/*`, `X-Frame-Options: DENY`, `Referrer-Policy`, and CSP across all modes; add `client_max_body_size` and rate limiting in `nginx.conf`.
9. **Verify live PostgreSQL + Docker Compose + Vercel staging:** Start Docker Desktop, run `docker compose up --build -d`, `smoke_live.py`, `verify_sequence.py`, and concurrent multi-worker tests against PostgreSQL 17.
10. **Decide & document UNSW-NB15 `flow.joblib` path:** Either run `benchmark.py` with verified CSV checksums and validate with `verify_flow.py` (including improving rare-class naming and unseen recall beyond `40.5%`), or explicitly document flow classification as offline-only / separate optional module.
11. **Clean up `Dockerfile` (Compose):** Copy only runtime files (matching `Dockerfile.vercel`/`Dockerfile.worker`) instead of `COPY *.py .`, and use `--chown=sentinel:sentinel`.
12. **Fix `agent.py` poison-pill stall & `.venv` agent deps:** Skip/dead-letter rejected events in non-bridge `flush()`, parse `.env` ignoring comments/quotes, and document or install `requirements-agent.txt` cleanly.

### P2 — Medium-Priority Engineering & Observability

13. **Schema migrations, indexes, and retention (`db.py`):** Adopt Alembic, index `jobs.created`, `incidents.ts`, `audit.ts`, `models.state`, `tokens.expires`, and add scheduled pruning for expired `tokens` and old telemetry.
14. **Emit `logout` event & audit entry (`api.py`):** Record console logout in `audit` and emit a `logout` correlation event so session boundaries close cleanly.
15. **Separate synthetic/demo telemetry from live monitoring:** Tag/isolate demo batches clearly in UI summaries and metrics (avoid mixing with live Windows collector runs).
16. **Add defensive guards in `detector.py` & `worker.py`:** Guard empty `fields` in `device_model()`, add `received` to MAD baseline evaluation, guard `row.context or {}` in `worker.py`, handle `id == 'worker'` with `.limit(1)` for heartbeat, and avoid alerting on authorized `sensitive` actions without secondary risk factors.
17. **Stop `GET /api/incidents/{key}` write amplification / metadata leak:** Make telemetry emission optional or avoid exposing server PID/thread count to `viewer`.
18. **Pin dependencies & add CI:** Lock transitive Python dependencies with hashes (Python 3.12 parity), add unit tests for `agent.py` and all detection rules, and schedule an automated CI pipeline covering `pytest`, `check_hosted.py`, `npm run build`, and `docker compose config`.

### P3 — Low-Priority Polish & Hardening

19. **Individual user accounts & MFA:** Replace shared `viewer`/`analyst`/`admin` role accounts for non-demo deployments.
20. **Remove `'unsafe-inline'` from CSP `style-src`** by moving chart heights/colors to CSS custom properties/SVG attributes.
21. **Upgrade `jsdom` (devDependency)** when ready to resolve `parse5` `GHSA-wp8c-jm64-5g84` (`npm audit` dev-only high warning) and eliminate the `starlette`/`anyio` `BlockingPortal` deprecation warning.
22. **Add pagination, dead-letter job management UI, and external alerting channels** (email/webhook/SIEM).
23. **Investigate safer model serialization** (or strict key isolation/rotation) to reduce `joblib` pickle exposure.

---

## 5. Verification Log Summary (Raw Outcomes)

- `test_system.py`: 4 passed (`test_lifecycle`, `test_host_baseline_and_weak_context`, `test_adaptive_pattern_and_identity_boundaries`, `test_device_isolation_forest`).
- `test_database_url.py`: 3 passed (`test_local_unchanged`, `test_pooled_tls`, `test_reject_unsafe_inputs`).
- `check_hosted.py`: `Hosted checks passed`.
- `npm.cmd run build`: `dist/app.js 251.1kb`, `dist/app.css 8.6kb`, `Done in 1773ms`.
- `smoke_ui.mjs` (temp copy targeting `http://127.0.0.1:8000/`): `Passed login, activity, risk, evidence, monitoring, sessions, benchmark, simulated notification and logout`.
- `docker compose config --quiet`: exit `0`.
- `uv pip check --python .venv\Scripts\python.exe`: `Checked 37 packages in 65ms — All installed packages are compatible`.
- `npm.cmd audit --omit=dev`: `found 0 vulnerabilities`.
- `npm.cmd audit`: `2 high severity vulnerabilities` (`jsdom@26.1.0` → `parse5`).
- `git log --all --name-only` / `git grep`: zero leaked credentials or tracked sensitive artifacts.
