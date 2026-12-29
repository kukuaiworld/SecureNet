# Windows Agent Bridge Security, Pairing & Durable Delivery (Task 03D)

**Date:** 2026-12-29
**Baseline:** `2ebad89` (`security: harden HTTP headers CSRF controls and frontend dependencies`)
**Scope:** Secure loopback bridge authentication, explicit user-initiated device pairing, Windows DPAPI credential storage, persistent SQLite event queueing, HMAC-SHA256 delivery receipts, automatic recovery, and Monitoring UI upgrades. Windows security permissions and ML detection algorithms were not modified.

---

## 1. Architecture Diagram

```mermaid
flowchart LR
  subgraph WinHost["Windows Endpoint (User Session)"]
    WinLogs["WinEvent / psutil<br/>(Security, Defender, TCP)"] --> Agent["agent.py --bridge<br/>(Loopback 127.0.0.1:18761)"]
    Agent <--> Queue["agent.db (SQLite WAL)<br/>Durable Queue + Checkpoints"]
    Agent <--> DPAPI["agent-creds.dpapi<br/>Windows DPAPI (CRYPTPROTECT_UI_FORBIDDEN)"]
    Console["Local Console Window"] -.->|"One-time CSPRNG<br/>Approval Code"| Admin["Administrator"]
  end

  subgraph Browser["Trusted Browser Origin"]
    UI["Monitoring UI (React)<br/>In-Memory X-Bridge-Token"]
  end

  subgraph Backend["FastAPI Backend + Worker"]
    API["POST /api/devices/*<br/>POST /api/windows<br/>GET /api/devices"]
    DB[("SQLite / PostgreSQL<br/>devices, device_pairings,<br/>delivery_receipts, events, jobs")]
    Worker["Worker<br/>(Rules + Isolation Forest)"]
    API <--> DB
    Worker <--> DB
  end

  Admin -->|"Enters Approval Code"| UI
  UI <-->|"Loopback HTTP + Strict Host/Origin/CORS<br/>GET /samples (read-only) · POST /ack"| Agent
  UI <-->|"HTTPS/HTTP + Session Cookie + CSRF<br/>POST /api/windows (envelope)"| API
```

---

## 2. Device Pairing Workflow

1. **Administrator starts the local bridge** (`start-cloud-monitor.cmd` or `agent.py --bridge`). The bridge binds exclusively to loopback (`127.0.0.1` by default; non-loopback addresses such as `0.0.0.0`, `::`, or LAN IPs raise `ValueError`) and prints a fresh cryptographically random **Local Approval Code** once to the local console window. The plaintext reference is cleared from memory immediately after printing; only its SHA-256 hash is kept in `BridgeState`.
2. **Admin initiates pairing in Monitoring** by clicking **Pair Device** (`POST /api/devices/pairing`, protected by `admin_csrf` and `RATE_PAIRING_LIMIT`). The backend stores only `SHA-256(pairing_code)` in `device_pairings` with a short TTL (`BRIDGE_PAIRING_TTL_SECONDS`, default `300s`).
3. **Admin enters the console approval code** in Monitoring and submits **Confirm Pairing**:
   - Browser calls `POST http://127.0.0.1:<port>/pair` with exact `Host` and trusted `Origin`. The bridge rate-limits pairing attempts (`BRIDGE_PAIRING_RATE_LIMIT`, default `5/300s`), checks the approval code in constant time, and returns a fresh CSPRNG `bridge_token` (stored **only** hashed in memory on the bridge).
   - Browser calls `POST /api/devices/confirm` (`admin_csrf`). The backend atomically marks the pairing code consumed (`WHERE used_ts IS NULL AND expires_ts > stamp`) so expired or reused codes fail with `409`, creates/updates `devices` with an incremented `key_version`, stores `SHA-256(bridge_token)` + `session_expires_ts`, and derives a per-device `receipt_key = HMAC-SHA256(DEVICE_RECEIPT_MASTER_KEY, "receipt:{device_id}:{key_version}")`, returned **once**.
   - Browser calls `POST http://127.0.0.1:<port>/pair/complete` (authenticated by `X-Bridge-Token`). The bridge verifies `device_id` and `paired_origin == Origin` and persists `{device_id, key_version, receipt_key, paired_origin, paired_ts, label}` in Windows DPAPI (`agent-creds.dpapi`).
4. **Immediate secret cleanup:** React clears `pairingCode` and `approvalCode` in `finally`; `bridgeToken` lives exclusively in React state memory (never `localStorage`, `sessionStorage`, URL query parameters, logs, or DPAPI).
5. **Reconnect & Rotation:** After an agent restart, tab close, or session expiration, the admin clicks **Reconnect** and enters the console approval code. The flow obtains a new in-memory `bridge_token`, calls `POST /api/devices/{id}/rotate` (rotating `key_version` and `receipt_key`), and updates DPAPI via `POST /pair/complete`.
6. **Disconnect vs. Unpair:**
   - **Disconnect Device** revokes the session (`POST /api/devices/{id}/revoke` + `POST /disconnect`), preserving DPAPI pairing and queued events.
   - **Unpair Device** marks the device `unpaired`, increments `key_version`, clears backend session fields (`POST /api/devices/{id}/unpair`), deletes `agent-creds.dpapi` (`POST /unpair`), and retains undelivered SQLite queue events.

---

## 3. Authentication Design & Trust Boundaries

| Boundary | Control Enforced |
| --- | --- |
| **Arbitrary website → Bridge** | Strict loopback bind (`127.0.0.1`/`::1`), exact `Host == <bind>:<port>`, exact `Origin` in `BRIDGE_TRUSTED_ORIGINS` (missing/untrusted → `403`, no wildcards), restrictive CORS (`Access-Control-Allow-Credentials: false`), `X-Bridge-Token` required on all endpoints except `/pair`. Static `X-Sentinel: 1` is removed and ignored. |
| **Browser tab → Bridge** | Short-lived CSPRNG `X-Bridge-Token` bound to `session_origin` and `session_expires_ts`; kept in memory only. No shell, command execution, or filesystem endpoints exist. Body cap (`413`), socket timeout, per-endpoint rate limiting (`429` + `Retry-After`), sanitized JSON errors, `Server` version suppressed. |
| **Dashboard → Backend** | Session cookie (`HttpOnly`, `SameSite=strict`, `Secure` on HTTPS/hosted) + HMAC CSRF token (`X-CSRF-Token`) + `TRUSTED_ORIGINS` + Fetch Metadata checks. Mutating device routes require `admin_csrf`. The Windows agent never receives dashboard admin passwords or `SOURCE_KEY`. |
| **Backend → Storage** | `device_pairings`, `devices`, and `delivery_receipts` never store raw pairing codes, bridge tokens, or receipt keys—only SHA-256 digests and derived HMAC verification metadata. `GET /api/devices` redacts `key_version`, `paired_by`, `paired_origin`, `session_expires_at`, and `delivery_history` from `viewer`. |
| **At-rest on Windows** | `agent-creds.dpapi` is encrypted via Windows DPAPI (`CryptProtectData` with `CRYPTPROTECT_UI_FORBIDDEN=0x1`); POSIX fallback writes atomic `0600` files. |
| **Separate credential planes** | Dashboard sessions (`sid`), CSRF tokens, device ingestion keys (`SOURCE_KEY`), in-memory bridge sessions (`X-Bridge-Token`), and per-device HMAC receipt keys (`receipt_key`) are strictly separated. |

---

## 4. Event Delivery Lifecycle & Authenticated Acknowledgements

1. **Enqueue:** Collector writes telemetry into `agent.db` (`WAL`, `busy_timeout=15000`) with stable unique `external` IDs and `status='pending'`.
2. **Read-Only Fetch:** Dashboard calls `GET http://127.0.0.1:<port>/samples` with `X-Bridge-Token`. **`GET` never deletes or mutates queue rows** (legacy `X-Ack` header and query parameters are ignored).
3. **Upload Envelope:** Dashboard posts `{device_id, bridge_token, status, events}` to `POST /api/windows` (legacy `list[Event]` format remains supported for existing integrations). Each event runs inside a `begin_nested()` savepoint so partial batch failures do not abort valid events. Identical retries are accepted idempotently (`duplicate_ids`) without creating duplicate rows in `events`.
4. **Delivery Receipt:** Backend records a summary row in `delivery_receipts` and signs an HMAC-SHA256 receipt over `"{device_id}|{origin}|{','.join(sorted(set(external_ids)))}|{ts}|{key_version}"` using that device's current `key_version` receipt key.
5. **Authenticated `POST /ack`:** Dashboard posts `{receipt, rejected}` to the bridge with `X-Bridge-Token`. The bridge validates `device_id`, `origin == paired_origin`, `key_version`, freshness (`|now - ts| <= BRIDGE_RECEIPT_MAX_AGE_SECONDS`), and constant-time HMAC signature before marking matched events `acked`. Invalid, tampered, stale, wrong-origin, or cross-device receipts return `403` and leave queue rows untouched. Duplicate acknowledgements are idempotent (`acked=0` on repeat). Permanent rejections (`409`, `413`, `422`) are marked `status='failed'` visibly with `last_error` instead of being silently dropped.

---

## 5. Queue Recovery & Error Handling

- **Schema & Migration:** `EventQueue` creates `queue(id, payload, status, retry_count, created_ts, last_attempt_ts, next_retry_ts, acked_ts, last_error)`, `checkpoints`, and `meta`. Legacy 2-column `agent.db` files auto-migrate via `ALTER TABLE`.
- **Bounded Capacity:** Default `AGENT_QUEUE_MAX=5000`. When full, oldest `acked` rows are pruned first. If all rows are undelivered (`pending`/`failed`), new events are refused with `overflow_count` incremented in `meta` and printed—existing undelivered events are never silently discarded.
- **Restart & Outage Survival:** Both bridge mode and direct `agent.py` mode persist events in `agent.db` across agent restarts, backend outages, dashboard restarts, browser closures, and network disconnects.
- **HTTP Status Handling:**
  - `401` (expired/revoked session): stops polling, clears in-memory token, prompts **Reconnect**.
  - `403` (invalid token/receipt/unpaired): rejects without deleting queued events.
  - `409`, `413`, `422` (permanent item rejection): marks affected event `failed` visibly without stalling the queue head.
  - `429`, `503` (rate limit / backpressure / backend busy): bounded exponential backoff with random jitter honoring `Retry-After` (capped at `60s`), persisting `next_retry_ts` via `POST /ack` (bridge) or `schedule_retry` (direct mode) while keeping original `external` IDs intact.

---

## 6. Configuration Variables

### Backend (`api.py`)

| Variable | Default | Valid Range / Notes |
| --- | --- | --- |
| `BRIDGE_PORT` | `18761` | `1024..65535`; injected into CSP `connect-src 'self' http://127.0.0.1:<port>` and returned by `GET /api/devices` |
| `BRIDGE_PAIRING_TTL_SECONDS` | `300` | `60..900`; lifetime of single-use pairing codes |
| `BRIDGE_SESSION_TTL_SECONDS` | `3600` | `60..86400`; lifetime of bridge sessions |
| `RATE_PAIRING_LIMIT` | `10` | `1..100` per 300s per admin |
| `RATE_DEVICES_LIMIT` | `60` | `1..1000` per 60s |
| `DEVICE_RECEIPT_KEY` | Derived from `SOURCE_KEY` | Optional dedicated master key for HMAC receipt derivation |
| `TRUSTED_ORIGINS` | Local ports / Vercel host | Exact allowed origins; wildcards rejected at startup |

### Local Agent (`agent.py`)

| Variable | Default | Valid Range / Notes |
| --- | --- | --- |
| `BRIDGE_HOST` | `127.0.0.1` | Must be loopback (`127.0.0.1` or `::1`); `0.0.0.0` rejected |
| `BRIDGE_PORT` | `18761` | `1024..65535` |
| `BRIDGE_TRUSTED_ORIGINS` | `http://127.0.0.1:8000,http://localhost:8000,http://127.0.0.1:8080,http://localhost:8080,https://secure-net-blond.vercel.app` | Comma-separated exact `http(s)://` origins; no wildcards |
| `BRIDGE_TIMEOUT_SECONDS` | `5.0` | `0.5..30.0` socket timeout |
| `BRIDGE_MAX_BODY_BYTES` | `65536` | `1024..1048576` |
| `BRIDGE_RATE_LIMIT` | `60` | `1..1000` per `BRIDGE_RATE_WINDOW_SECONDS` (`60`) |
| `BRIDGE_PAIRING_RATE_LIMIT` | `5` | `1..100` per `BRIDGE_PAIRING_RATE_WINDOW_SECONDS` (`300`) |
| `BRIDGE_SESSION_TTL_SECONDS` | `3600` | `60..86400` |
| `BRIDGE_MAX_BATCH` | `20` | `1..50` |
| `BRIDGE_RECEIPT_MAX_AGE_SECONDS` | `300` | `30..900` |
| `AGENT_QUEUE_MAX` | `5000` | `10..100000` |
| `AGENT_DB_PATH` | `agent.db` | Persistent SQLite queue path |
| `AGENT_CRED_PATH` | `agent-creds.dpapi` | DPAPI credential file path |
| `AGENT_HTTP_TIMEOUT_SECONDS` | `4.0` | `1.0..30.0` (direct mode) |

---

## 7. Browser Permission Requirements (Chrome / Edge Local Network Access)

Modern Chrome and Edge gate requests from HTTPS/public or cross-space origins to `http://127.0.0.1:<port>` behind **Local Network Access** (formerly Private Network Access). The bridge responds with `Access-Control-Allow-Private-Network: true` only for explicitly trusted origins.

The Monitoring UI queries `navigator.permissions.query({ name: 'local-network-access' })` (falling back to `'loopback-network'` if exposed) and displays the live status (`granted`, `prompt`, `denied`, or `unsupported`). If denied:

1. Click the site-info icon in the Chrome/Edge address bar on your dashboard origin.
2. Open **Site settings** and set **Local network access** (or **Loopback network**) to **Allow**.
3. Reload the page and retry **Pair Device** or **Reconnect**.

The application never attempts to bypass browser permission checks or disable TLS verification.

---

## 8. Troubleshooting

- **Bridge unreachable message:** Confirm `start-cloud-monitor.cmd` is running, verify `BRIDGE_PORT` matches on backend and agent, confirm `BRIDGE_TRUSTED_ORIGINS` contains the exact dashboard origin (scheme + host + port), and check browser Local Network Access permissions.
- **`401 Bridge session expired`:** Bridge sessions expire after `BRIDGE_SESSION_TTL_SECONDS` (default 1h) or upon agent restart/disconnect. Click **Reconnect** and enter the current console approval code.
- **`409 Pairing code invalid, expired, or already used`:** Pairing codes are single-use and expire after `BRIDGE_PAIRING_TTL_SECONDS` (default 5m). Click **Pair Device** again.
- **`403` on `POST /ack`:** Receipt signature, origin, timestamp skew (`>300s`), or `key_version` did not match the paired device. Verify local clock synchronization or re-pair/rotate.
- **`Failed deliveries > 0`:** Permanent rejections (`409`/`413`/`422`) stay marked `status='failed'` in `agent.db` with `last_error` for operator inspection.
- **Nginx static CSP port override:** `nginx.conf` sets `connect-src 'self' http://127.0.0.1:18761`. If you customize `BRIDGE_PORT` behind Docker Compose, update `nginx.conf` to match.

---

## 9. Security Limitations

- **Shared dashboard role accounts:** `viewer`, `analyst`, and `admin` remain shared demo accounts without individual MFA or per-user attribution.
- **DPAPI user scope:** `agent-creds.dpapi` protects against offline theft and other OS users, not malware executing inside the same interactive Windows user session.
- **In-memory browser bridge token:** Closing or refreshing the dashboard tab ends the browser's active bridge session (intentional—no credential persistence in `localStorage`); reconnect using the local console approval code.
- **Windows `Security` Event Log:** Reading Security events `4625`/`4728`/`4732` remains unavailable without elevated privileges on the test host (`Defender/Operational` is readable). Permissions are not modified automatically.
- **Environment-blocked live checks:** Docker Desktop / PostgreSQL / live nginx execution, hosted Vercel deployment routing, and UNSW-NB15 `flow.joblib` evaluation could not be executed live in this environment.
- **Interactive authenticated browser testing:** Headless Chrome verified the live login UI and CSP enforcement with zero errors; interactive Chrome pairing with an active DevTools session was unavailable because user Chrome lacked remote debugging enabled.

---

## 10. Rollback Procedure

To revert Task 03D safely without losing existing event/incident history:

1. Stop `agent.py --bridge` and `local.py`.
2. Delete `agent-creds.dpapi` if removing local pairing credentials (preserve `agent.db` if undelivered events remain).
3. Restore `git revert <task-03d-commit>` (or checkout `2ebad89`), rebuild `dist/` with `npm.cmd run build`, and restart `local.py` via `.\start-local.ps1 -Restart`.
4. The three additive SQLite/PostgreSQL tables (`device_pairings`, `devices`, `delivery_receipts`) do not alter existing tables and may safely remain dormant or be dropped manually after backup.

---

## 11. Test Evidence

- **Combined pytest suite (`24 passed, 1 warning, 7 subtests passed in 60.03s`):** `test_system.py`, `test_database_url.py`, `test_runtime.py`, `test_security.py`, `test_rate_limits.py`, `test_http_security.py`, and `test_bridge_security.py` (all 28 Task 03D scenarios).
- **Isolated E2E outage & recovery test (`E2E_WORKFLOW_OK`):** Temporary `uvicorn` + worker + loopback bridge validated pairing → delivery → persistence → worker scoring → dashboard/history update → backend outage → queue survival across bridge restart → recovery → duplicate retry (`COUNT(*) == 1`, `duplicate_ids`) → HMAC `POST /ack` → authorized unpairing (DPAPI file deleted).
- **Isolated schema upgrade check:** Backed-up copy of `sentinel.db` upgraded cleanly from `12` → `15` tables (`delivery_receipts`, `device_pairings`, `devices` added; all existing row counts preserved).
- **Live runtime checks:** `verify_runtime.py --url http://127.0.0.1:8000 --wait 45` (`PASS` all 7 checks), `smoke_ui.mjs` (`Passed`), live DB (`15` tables, `0` failed jobs), headless Chrome (`CHROME_EXIT: 0`, `HAS_SIGN_IN: True`, `HAS_META_VERSION: True`, `CSP_OR_JS_ERRORS: NONE`).
- **Static & dependency checks:** `check_hosted.py` (`Hosted checks passed`), `npm.cmd ci`, `npm.cmd run build`, `npm.cmd audit` (`0` vulnerabilities), `npm.cmd audit --omit=dev` (`0` vulnerabilities), `uv pip check` (`40` packages compatible), `uvx pip-audit` (`No known vulnerabilities found`), `docker compose config --quiet` (`OK`), `py_compile` (`OK`).
