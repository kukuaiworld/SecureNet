# Sentinel IDS — Security Fixes (Task 03A)

**Date:** 2026-12-28
**Baseline:** `af85746` (`fix: synchronize backend runtime and repair environment configuration`)
**Scope:** Authentication, authorization, RBAC, incident state transition enforcement, session security, failed-login data integrity, and trusted-proxy IP attribution. Windows permissions, ML algorithms, and the Windows bridge architecture were not modified.

---

## 1. Security Issues Fixed

1. **`POST /api/events` authenticated after body validation:**
   - **Before:** FastAPI parsed and validated `Event` before running `secrets.compare_digest` inside `ingest()`. Missing/invalid `X-Source-Key` with `{}` returned `422`, exposing schema expectations to unauthenticated callers.
   - **After:** `source_auth` dependency verifies `X-Source-Key` via constant-time `secrets.compare_digest` before `request.json()` or `Event.model_validate()` is invoked. Missing/invalid keys return `403 {"detail": "Unknown source"}` on malformed JSON, empty bodies, invalid types, and valid payloads alike, with zero DB writes. Valid keys with invalid JSON/payload return `422` (generic `{"detail": "Invalid request"}` in hosted mode). Source keys are never returned or logged.
2. **`POST /api/windows` body parsing order hardened:**
   - **Before:** `batch: list[Event]` was declared in the handler signature alongside `Depends(admin)`.
   - **After:** Body JSON and `TypeAdapter(list[Event])` validation run inside the handler after `Depends(admin)`, guaranteeing `401` (unauthenticated) and `403` (`viewer`/`analyst`) even on malformed JSON.
3. **Viewer audit history confidentiality leak (`GET /api/incidents/{key}`):**
   - **Before:** `GET /api/dashboard` hid `audit` (`[]`) for `viewer`, while `GET /api/incidents/{key}` returned `history` (per-incident `audit` rows including analyst/admin notes) to `viewer`.
   - **After:** `GET /api/incidents/{key}` returns `history: []` for `viewer`. Only `analyst` and `admin` receive audit records.
4. **Incident review state transition bypasses & duplicate label hardening (`POST /api/incidents/{key}`, `web/app.jsx`):**
   - **Before:** `viewer` could revert an `inconclusive` incident back to `flagged`, and UI displayed flag options to `viewer` when `status === 'inconclusive'`.
   - **After:** Enforced an explicit server-side `INCIDENT_TRANSITIONS` matrix per `(status, role)`, optimistic conditional update (`WHERE id = :key AND status = :prev_status`), nested savepoint `IntegrityError` handling on `labels.insert()` so duplicate/conflicting labels return `409` atomically, and matching UI hiding in `Drawer` (`web/app.jsx`).
5. **Session rotation, cookie deletion flags & logout auditing (`POST /api/login`, `POST /api/logout`):**
   - **Before:** Switching roles left prior session tokens active until TTL expiry; `delete_cookie("sid")` omitted `httponly`/`samesite`/`secure`; logout emitted neither an `audit` entry nor a `logout` correlation event; empty `sid` still queried DB.
   - **After:** `user()` rejects empty cookies immediately (`401`); `login()` deletes any prior `sid` token on successful login; `logout()` deletes the token, passes matching `httponly=True, samesite="strict", secure=COOKIE_SECURE` cookie attributes, and (when an active session existed) records an `audit` row and emits a `logout` console event. `COOKIE_SECURE` is `True` when `SECURENET_HOSTED=1` or `HTTPS=1`, and `False` for local HTTP development.
6. **Failed-login detection data pollution & client IP attribution (`POST /api/login`, `GET /api/incidents/{key}`):**
   - **Before:** Wrong passwords called `observe(c, data.role, "login_failed", "/login")`, inserting untrusted rows into `events` and `jobs` (polluting analytics/incidents/training streams) with hardcoded `"127.0.0.1"`.
   - **After:** Failed logins no longer touch `events`, `jobs`, `incidents`, or `labels`. They emit `logging.warning("Authentication failed for role=%s client_ip=%s", ...)` (no password logged) and write an `audit` record (`login_failed`, target = client IP) capped at 20 rows per IP per minute to prevent unbounded DB flooding. Added `client_ip(request)` using `TRUSTED_PROXIES` (default empty): `X-Forwarded-For` is ignored unless the peer IP is inside a configured trusted CIDR, and parsed right-to-left to stop spoofed leftmost addresses.

---

## 2. Incident State Transition Matrix

| Current Status | `viewer` | `analyst` | `admin` |
| --- | --- | --- | --- |
| `open` | `flagged` (10/min/role) | `flagged`, `inconclusive`, `malicious`, `benign` | `flagged`, `inconclusive`, `malicious`, `benign` |
| `flagged` | *(none — `409`)* | `inconclusive`, `malicious`, `benign` | `inconclusive`, `malicious`, `benign` |
| `inconclusive` | *(none — `409`)* | `malicious`, `benign` | `malicious`, `benign` |
| `malicious` | *(final — `409`)* | *(final — `409`)* | *(final — `409`)* |
| `benign` | *(final — `409`)* | *(final — `409`)* | *(final — `409`)* |

`viewer` attempting `malicious`, `benign`, or `inconclusive` from any state returns `403 Analyst required` (checked before status lookup/transition).

---

## 3. Endpoint Permission Matrix

| Method & Path | Unauthenticated | Bad `X-Source-Key` | `viewer` | `analyst` | `admin` | Valid `X-Source-Key` |
| --- | --- | --- | --- | --- | --- | --- |
| `GET /health` | `200` / `503` (minimal in hosted) | N/A | `200` / `503` | `200` / `503` | `200` / `503` | N/A |
| `POST /api/login` | `200` / `401` (rotates cookie) | N/A | `200` / `401` | `200` / `401` | `200` / `401` | N/A |
| `POST /api/logout` | `200` (clears cookie, no DB event) | N/A | `200` (revokes + logs) | `200` (revokes + logs) | `200` (revokes + logs) | N/A |
| `POST /api/events` | `403` (before body parse) | `403` (before body parse) | `403` | `403` | `403` | `202` / `409` / `422` / `503` |
| `POST /api/windows` | `401` (before body parse) | `401` | `403` (before body parse) | `403` (before body parse) | `202` / `422` | `401` |
| `POST /api/replay` | `401` | `401` | `403` | `403` | `200` (`404` if `DEMO=0`) | `401` |
| `GET /api/dashboard` | `401` | `401` | `200` (`audit: []`) | `200` (with `audit`) | `200` (with `audit`) | `401` |
| `GET /api/incidents/{key}` | `401` | `401` | `200` (`history: []`) / `404` | `200` (with `history`) / `404` | `200` (with `history`) / `404` | `401` |
| `POST /api/incidents/{key}` | `401` | `401` | `flagged` on `open` only (`403` verify, `409` invalid) | Matrix above | Matrix above | `401` |
| `GET /api/session` | `401` | `401` | `200` | `200` | `200` | `401` |
| `GET /api/benchmark` | `401` | `401` | `200` (`{}` in hosted) | `200` (`{}` in hosted) | `200` (`{}` in hosted) | `401` |
| `POST /api/train` | `401` | `401` | `403` | `403` | `200` / `409` | `401` |
| `POST /api/models/{key}/{action}` | `401` | `401` | `403` | `403` | `200` / `409` | `401` |

---

## 4. Automated Regression Tests (`test_security.py`)

- `test_ingestion_auth_before_body_validation_and_dedup`: missing/empty/wrong `X-Source-Key` on malformed JSON, `{}`, and wrong types → `403` with zero DB changes; valid key on invalid payloads → `422`; valid event, idempotent duplicate, `409` conflict, and worker detection verified; source key never leaked.
- `test_rbac_audit_confidentiality_and_incident_transitions`: unauthenticated `401` checks across protected endpoints; `viewer` `audit`/`history` confidentiality verified against analyst confidential note; `viewer`/`analyst` restrictions on admin routes including malformed JSON on `/api/windows`; full transition matrix (`open`, `flagged`, `inconclusive`, `malicious`, `benign`); duplicate/conflicting `labels` `IntegrityError` protection; admin replay, windows, train, approve, rollback.
- `test_session_security_expiration_and_rotation`: cookie flags (`HttpOnly`, `SameSite=strict`, `Secure` with `HTTPS=1`), role-switch rotation invalidating prior token, expired token `401`, logout invalidation & reuse rejection, logout `audit` + `logout` console event.
- `test_failed_login_isolation_and_trusted_proxy_ips`: 25 wrong passwords write zero rows to `events`, `jobs`, `incidents`, `labels`; spoofed `X-Forwarded-For` ignored without `TRUSTED_PROXIES` and capped at 20 `audit` rows/IP/min; trusted CIDR uses rightmost untrusted `X-Forwarded-For` entry.

---

## 5. Remaining Security Issues (Out of Scope for Task 03A)

- ~~No application-level rate limiting/backoff on `/api/login` Argon2 CPU cost or `/api/events` throughput~~ → **Resolved in Task 03B** (see [docs/RATE_LIMITING.md](RATE_LIMITING.md); edge/WAF limits remain recommended for volumetric floods).
- Shared role identities (`viewer`, `analyst`, `admin`) without individual user accounts, MFA, or password rotation workflow.
- ~~Local/Compose HTTP mode lacks CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Cache-Control: no-store` headers~~ → **Resolved in Task 03C** (see [docs/HTTP_SECURITY.md](HTTP_SECURITY.md); `nginx.conf` hardened for body caps, timeouts, and static asset headers without duplication).
- ~~`GET /api/incidents/{key}` still writes 3 console telemetry rows per view exposing `process_id`, `threads`, client port, and hostname to `viewer`~~ → **Mitigated in Task 03C** (60s per-`(actor, incident)` telemetry cooldown + role-aware redaction stripping `token_fingerprint`/`session_id` for all roles and `request_id`/`process_id`/`threads`/`port`/`destination`/`database` for `viewer`).
- ~~Windows collector bridge (`agent.py --bridge`) retains static `X-Sentinel: 1`, `GET`-based ACK deletion, `:memory:` queue, and hardcoded Vercel origin (deferred).~~ → **Resolved in Task 03D / 03D.1** (see [docs/WINDOWS_BRIDGE_SECURITY.md](WINDOWS_BRIDGE_SECURITY.md): explicit single-use expiring approval-code pairing, loopback-only Host/Origin/CORS/rate-limit/body-cap bridge with `Access-Control-Allow-Credentials` omitted, Windows DPAPI credential storage, durable SQLite queue, asymmetric Ed25519 `POST /ack` delivery receipts covering both accepted and rejected events with optional `BRIDGE_RECEIPT_PUBLIC_KEY` pinning, and dynamic-port Monitoring UI verified in isolated Playwright Chromium).
- ~~Hosted `Sec-Fetch-Site` check defaults missing header to `"same-origin"`~~ → **Resolved in Task 03C** (missing `Sec-Fetch-Site` treated as unknown; explicit `TRUSTED_ORIGINS` + CSRF tokens enforced across all cookie-based state changes).
- ~~`npm audit` reports 2 high dev-only vulnerabilities (`jsdom@26.1.0` → `parse5`, `GHSA-wp8c-jm64-5g84`)~~ → **Resolved in Task 03C** (`jsdom@31.3.0` → `parse5@8.1.1`, `0` npm vulnerabilities; `fastapi==0.170.1` / `starlette==1.11.2` / `pytest==9.2.0` → `0` `pip-audit` vulnerabilities).
- `flow.joblib` / UNSW-NB15 CSVs remain absent; Windows `Security` Event Log remains inaccessible without elevated permissions.
- **Task 04B database hardening additions:** Alembic schema revision gating (`AUTO_MIGRATE=0` fail-fast on PostgreSQL), 3-role least-privilege separation (`ids` init, `sentinel_migrate` DDL/owner only for one-shot `migrate` service, `sentinel_app` DML-only + `SELECT`-only on `alembic_version` with `CREATE` on `public` revoked), minimal public `/health` `database` payload, and admin-only `GET /api/admin/db-health` (`401` unauth, `403` viewer/analyst). See [docs/DATABASE_MIGRATIONS.md](DATABASE_MIGRATIONS.md) and [docs/DATABASE_OPTIMIZATION.md](DATABASE_OPTIMIZATION.md).
- **Task 04C backup, recovery & retention hardening:** chunked AES-256-GCM authenticated backup encryption (`cryptography` `AESGCM`, fail-closed when `BACKUP_ENCRYPTION_REQUIRED=1` or hosted/hardened), forbidden-secret manifest validation, `PGPASSFILE` (`0600`) credential isolation with `shell=False` and no passwords in argv/logs, optional read-only `BACKUP_DB_USER` (`sentinel_backup`) role in `backend/db-init/01-least-privilege.sh`, dedicated single-executor `backup` service isolated from `api`/`worker`, strict restore overwrite refusals (`sentinel.db`, `agent.db`, active `DATABASE_URL`, non-empty DBs, source dirs), dry-run-by-default retention requiring explicit confirmation + recent verified backup, and admin-only redacted `GET /api/admin/storage` (`Depends(admin)`, rate-limited, cached 30s, zero filesystem paths/keys/dumps, no restore/download/delete/exec HTTP routes). See [docs/BACKUP_RECOVERY.md](BACKUP_RECOVERY.md), [docs/DATA_RETENTION.md](DATA_RETENTION.md), and [docs/DISASTER_RECOVERY.md](DISASTER_RECOVERY.md).
- **Task 05 Windows monitoring & telemetry hardening:** 22-ID structured catalog (`Security`, `Defender`, `System`, `Application`) stripping command lines/passwords/tokens/XML/SIDs, privacy-preserving actor hashing, 9-status read-only diagnostics (`diagnose-windows.ps1`), per-device telemetry cache merging + DB-backed fallback, admin-only `permission_guidance` (omitted for `viewer` and `analyst`), and synthetic event isolation excluding synthetic incidents from ML training `labels`. See [docs/WINDOWS_EVENT_MONITORING.md](WINDOWS_EVENT_MONITORING.md), [docs/WINDOWS_PERMISSIONS.md](WINDOWS_PERMISSIONS.md), and [docs/WINDOWS_TROUBLESHOOTING.md](WINDOWS_TROUBLESHOOTING.md).
