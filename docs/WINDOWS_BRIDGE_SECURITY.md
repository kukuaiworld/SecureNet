# Windows Agent Bridge Security, Pairing & Durable Delivery (Task 03D / 03D.1)

## Automatic monitoring on sign-in

Sign-in, sign-out and incident views are recorded by the application for all roles.
For Windows logs, run `start-cloud-monitor.cmd` on the PC you want to monitor.
It starts a visible collector with `--bridge --auto-connect` for the configured
HTTPS site. Keep it open, sign in as Administrator and allow local network access
if the browser asks. If you started the agent after signing in, select **Check connection**.
No approval code is needed in this mode. Close the agent to stop it completely.

The collector obtains a verification key from the configured site over HTTPS.
An optional `BRIDGE_RECEIPT_PUBLIC_KEY` must match it. The admin session signs
a single-use, origin-bound challenge valid for 45 seconds via the CSRF-protected
`/api/devices/auto` endpoint. The existing device registration and signed delivery
receipt checks still apply. The dashboard keeps the bridge token in memory.
The agent pauses collection after 30 seconds without an authenticated poll.
Queued events and log checkpoints survive pauses. Windows may return earlier
log records on resumption. **Stop sync** ends the connection for this tab.
Removing a device disables automatic access until the collector is restarted.

For manual approval, start `python backend/agent.py --bridge` with the trusted
origin configured and use **Windows settings and diagnostics**. The original
manual approval flow is documented below.

**Date:** 2026-12-29
**Baselines:** `2ebad89` (Task 03C) → `f973e1b` (Task 03D) → Task 03D.1 trust-boundary & configuration hardening
**Scope:** Secure loopback bridge authentication, explicit single-use expiring approval codes, asymmetric Ed25519 delivery receipts (zero signing secrets exposed to frontend JS), Windows DPAPI storage, persistent SQLite event queueing, configurable origins/ports, automatic recovery, and isolated real-Chromium verification. Windows security permissions and ML detection algorithms were not modified.

---

## 1. Architecture Diagram

```mermaid
flowchart LR
  subgraph WinHost["Windows Endpoint (User Session)"]
    WinLogs["WinEvent / psutil<br/>(Security, Defender, TCP)"] --> Agent["agent.py --bridge<br/>(Loopback 127.0.0.1:<BRIDGE_PORT>)"]
    Agent <--> Queue["agent.db (SQLite WAL)<br/>Durable Queue + Checkpoints"]
    Agent <--> DPAPI["agent-creds.dpapi<br/>Ed25519 Public Key + Device Metadata"]
    Console["Local Console Window"] -.->|"Single-use expiring<br/>CSPRNG Approval Code"| Admin["Administrator"]
  end

  subgraph Browser["Trusted Browser Origin"]
    UI["Monitoring UI (React)<br/>In-Memory X-Bridge-Token<br/>Public Key Only (No Signing Secret)"]
  end

  subgraph Backend["FastAPI Backend + Worker"]
    API["POST /api/devices/*<br/>POST /api/windows<br/>GET /api/devices<br/>(Ed25519 Private Key)"]
    DB[("SQLite / PostgreSQL<br/>devices, device_pairings,<br/>delivery_receipts, events, jobs")]
    Worker["Worker<br/>(Rules + Isolation Forest)"]
    API <--> DB
    Worker <--> DB
  end

  Admin -->|"Enters Fresh Approval Code"| UI
  UI <-->|"Loopback HTTP + Strict Host/Origin/CORS<br/>GET /samples (read-only) · POST /ack (signed receipt)"| Agent
  UI <-->|"HTTPS/HTTP + Session Cookie + CSRF<br/>POST /api/windows (envelope)"| API
```

---

## 2. Device Pairing & Reconnection Workflow

1. **Administrator starts the local bridge** (`start-cloud-monitor.cmd` or `agent.py --bridge`). The bridge binds exclusively to loopback (`127.0.0.1` or `::1`; non-loopback addresses raise `ValueError`) and prints a fresh CSPRNG **single-use, expiring approval code** (`BRIDGE_APPROVAL_TTL_SECONDS`, default `300s`) once to the local console window. Only its SHA-256 hash and expiry timestamp are stored in `BridgeState`.
2. **Admin initiates pairing in Monitoring** by clicking **Pair Device** (`POST /api/devices/pairing`, protected by `admin_csrf` and `RATE_PAIRING_LIMIT`). The backend stores only `SHA-256(pairing_code)` in `device_pairings` with TTL `BRIDGE_PAIRING_TTL_SECONDS` (default `300s`).
3. **Admin enters the console approval code** and submits **Confirm Pairing**:
   - Browser calls `POST http://127.0.0.1:<BRIDGE_PORT>/pair` with exact `Host` and trusted `Origin`. The bridge rate-limits pairing attempts (`BRIDGE_PAIRING_RATE_LIMIT`, default `5/300s`), rejects expired/reused codes (`403`), **atomically consumes the approval code** (`_approval_used = True`), enables a **one-shot pairing flag** (`_pairing_pending = True`), and returns a fresh CSPRNG in-memory `bridge_token`.
   - Browser calls `POST /api/devices/confirm` (`admin_csrf`). The backend atomically marks the pairing code used (`WHERE used_ts IS NULL AND expires_ts > stamp`), increments `key_version`, stores `SHA-256(bridge_token)` + `session_expires_ts`, and returns the backend's **Ed25519 public key** (`receipt_public_key`) and SHA-256 `receipt_key_fingerprint`. **No signing private key or symmetric receipt secret ever leaves the backend.**
   - Browser calls `POST http://127.0.0.1:<BRIDGE_PORT>/pair/complete` (authenticated by `X-Bridge-Token`). The bridge requires `_pairing_pending == True` (cleared immediately afterward so an active session cannot call `/pair/complete` again to swap keys), verifies `device_id`, `paired_origin == Origin`, optional pinned `BRIDGE_RECEIPT_PUBLIC_KEY` (`403` on mismatch), and rejects `key_version` downgrades (`409`). It persists `{device_id, key_version, receipt_public_key, paired_origin, paired_ts, label}` in Windows DPAPI (`agent-creds.dpapi`) and prints the paired `receipt_key_fingerprint` to the console for optional out-of-band verification against Monitoring.
4. **Immediate secret cleanup:** React clears `pairingCode` and `approvalCode` in `finally`; `bridgeToken` stays exclusively in React memory (never `localStorage`, `sessionStorage`, URL query params, logs, or DPAPI).
5. **Reconnect & Rotation (No Manual File Deletion):** Whenever an approval code is consumed or expires while no bridge session is active (or on `/disconnect` / `/unpair`), the live agent automatically rotates and prints a **fresh single-use approval code**. After a tab refresh, restart, disconnect, or session expiration, the admin clicks **Reconnect** and enters the fresh code: `/pair` → `POST /api/devices/{id}/rotate` (increments `key_version`) → one-shot `/pair/complete`. All pending queued events in `agent.db` remain intact across rotation.
6. **Disconnect vs. Unpair:**
   - **Disconnect Device** revokes the session (`POST /api/devices/{id}/revoke` + `POST /disconnect`), preserving DPAPI pairing and queued events.
   - **Unpair Device** marks the device `unpaired`, increments `key_version`, clears backend session fields (`POST /api/devices/{id}/unpair`), deletes `agent-creds.dpapi` (`POST /unpair`), and preserves undelivered SQLite queue events.

---

## 3. Authentication Design & Final Trust Boundaries

| Boundary | Control Enforced |
| --- | --- |
| **Backend signing key vs. Browser** | The backend derives an **Ed25519 private key** (via `cryptography==51.0.1`) from optional `DEVICE_RECEIPT_KEY` (or domain-separated `SOURCE_KEY`). Only the **public key** (`receipt_public_key`) and 16-hex `receipt_key_fingerprint` ever reach frontend JS or the Windows agent. |
| **Compromised browser → Bridge `/ack`** | Cannot forge Ed25519 delivery receipts for `accepted_ids` **or** `rejected` items. Unsigned browser-supplied `rejected` arrays are completely ignored; only backend-signed `v: 2` receipts mutate event statuses (`acked` or `failed`). `retry_status` (`429`/`503`) only schedules a bounded backoff `<= 60s` and never removes or fails events. |
| **Compromised browser → Bridge `/pair/complete`** | Cannot swap `receipt_public_key` on an active session (`_pairing_pending` is cleared after a single completion and requires a fresh single-use local console approval code). Setting `BRIDGE_RECEIPT_PUBLIC_KEY` pins the backend public key out-of-band even against a compromised browser during initial pairing. |
| **Arbitrary website → Bridge** | Loopback-only bind (`127.0.0.1`/`::1`), exact `Host == <bind>:<port>`, exact `Origin` in `BRIDGE_TRUSTED_ORIGINS` (missing/untrusted → `403`, no wildcards, no hardcoded deployment domains), `Access-Control-Allow-Credentials` **omitted** (never emits invalid `false`), `X-Bridge-Token` required except on `/pair`. Static `X-Sentinel: 1` is ignored. |
| **Browser tab → Bridge** | Short-lived CSPRNG `X-Bridge-Token` bound to `session_origin` and `session_expires_ts`; kept in memory only. No shell, command execution, or filesystem endpoints. Body cap (`413`), bounded unread-POST draining for clean Windows error responses, socket timeout, rate limits (`429` + `Retry-After`), sanitized JSON errors, `Server` version suppressed. |
| **Dashboard → Backend** | Session cookie (`HttpOnly`, `SameSite=strict`, `Secure` on HTTPS/hosted) + HMAC CSRF token (`X-CSRF-Token`) + `TRUSTED_ORIGINS` + Fetch Metadata checks. Mutating device routes require `admin_csrf`. Agent never receives dashboard admin passwords or `SOURCE_KEY`. |
| **Backend → Storage** | `device_pairings`, `devices`, and `delivery_receipts` never store raw pairing codes, bridge tokens, or private signing keys. `GET /api/devices` redacts `key_version`, `paired_by`, `paired_origin`, `session_expires_at`, `receipt_key_fingerprint`, and `delivery_history` from `viewer`. |
| **At-rest on Windows** | `agent-creds.dpapi` is encrypted via Windows DPAPI (`CryptProtectData`, `CRYPTPROTECT_UI_FORBIDDEN=0x1`); POSIX fallback uses atomic `0600` files. |

---

## 4. Event Delivery Lifecycle & Signed Receipts

1. **Enqueue:** Collector writes telemetry into `agent.db` (`WAL`, `busy_timeout=15000`) with stable unique `external` IDs and `status='pending'`.
2. **Read-Only Fetch:** Dashboard calls `GET http://127.0.0.1:<BRIDGE_PORT>/samples` with `X-Bridge-Token`. **`GET` never deletes or mutates queue rows** (legacy `X-Ack` header/query parameters ignored).
3. **Upload Envelope:** Dashboard posts `{device_id, bridge_token, status, events}` to `POST /api/windows` (legacy `list[Event]` remains supported). Each event runs in a `begin_nested()` savepoint so partial failures do not abort valid items. Identical retries are accepted idempotently (`duplicate_ids`).
4. **Ed25519 Delivery Receipt:** Backend writes a summary row to `delivery_receipts` and signs canonical JSON:
   `{"accepted_ids":[...],"device_id":"...","key_version":2,"origin":"...","rejected":[{"external":"...","status":422}],"ts":...,"v":2}`
   using the backend Ed25519 private key (even when `accepted_ids` is empty and only `rejected` items exist).
5. **Authenticated `POST /ack`:** Dashboard posts `{receipt}` to the bridge with `X-Bridge-Token`. The bridge validates format (`v == 2`), `device_id`, `origin == paired_origin`, `key_version`, freshness (`|now - ts| <= BRIDGE_RECEIPT_MAX_AGE_SECONDS`), optional pinned public key, and Ed25519 signature before marking `accepted_ids` as `acked` and `rejected` (`409`/`413`/`422`) as `failed` (`WHERE status='pending'`, making replays fully idempotent with `acked=0, failed=0`). Invalid/tampered/forged/stale/wrong-origin/cross-device receipts return `403` without touching queue rows.

---

## 5. Queue Recovery & Error Handling

- **Schema & Migration:** `EventQueue` creates `queue(id, payload, status, retry_count, created_ts, last_attempt_ts, next_retry_ts, acked_ts, last_error)`, `checkpoints`, and `meta`. Legacy 2-column `agent.db` files auto-migrate via `ALTER TABLE`.
- **Bounded Capacity:** Default `AGENT_QUEUE_MAX=5000`. Oldest `acked` rows are pruned first when full; if all rows are undelivered, new events return `False` and increment `overflow_count` instead of silently discarding pending events.
- **HTTP Status Handling:**
  - `401`: clears in-memory token and prompts **Reconnect**.
  - `403`: rejects without mutating queue rows.
  - `409`, `413`, `422` (signed in receipt, or direct mode response): marks item `status='failed'` visibly once (`WHERE status='pending'`).
  - `429`, `503`: bounded exponential backoff with jitter honoring `Retry-After` (capped at `60s`) while retaining original `external` IDs.

---

## 6. Configuration Variables

### Backend (`api.py`) & Docker Compose (`compose.yaml`, `nginx.conf`, `Dockerfile`)

| Variable | Default | Notes |
| --- | --- | --- |
| `BRIDGE_PORT` | `18761` | `1024..65535`; injected into FastAPI CSP, `GET /api/devices`, and `nginx.conf` via `envsubst` template (`NGINX_ENVSUBST_FILTER=^BRIDGE_PORT$`) |
| `FRONTEND_PORT` | `8080` | Included in local `TRUSTED_ORIGINS` and Compose frontend mapping |
| `BRIDGE_PAIRING_TTL_SECONDS` | `300` | `60..900`; single-use pairing code TTL |
| `BRIDGE_SESSION_TTL_SECONDS` | `3600` | `60..86400`; bridge session TTL |
| `RATE_PAIRING_LIMIT` | `10` | `1..100` per 300s per admin |
| `RATE_DEVICES_LIMIT` | `60` | `1..1000` per 60s |
| `DEVICE_RECEIPT_KEY` | Derived from `SOURCE_KEY` | Optional dedicated master secret for backend Ed25519 receipt signing key derivation |
| `TRUSTED_ORIGINS` | Local ports / Vercel host env | Exact comma-separated origins; wildcards rejected |

### Local Agent (`agent.py`)

| Variable | Default | Notes |
| --- | --- | --- |
| `BRIDGE_HOST` | `127.0.0.1` | Loopback only (`127.0.0.1` or `::1`) |
| `BRIDGE_PORT` | `18761` | `1024..65535` |
| `BRIDGE_TRUSTED_ORIGINS` | Local `8000`/`8080` (+ `API_PORT`/`FRONTEND_PORT`/`SENTINEL_URL` origin) | No hardcoded Vercel domain; explicit comma-separated origins required for hosted/custom domains; wildcards rejected |
| `BRIDGE_RECEIPT_PUBLIC_KEY` | *(unset)* | Optional pinned 64-hex Ed25519 public key for out-of-band pairing verification |
| `BRIDGE_APPROVAL_TTL_SECONDS` | `300` | `30..1800`; single-use console approval code TTL |
| `BRIDGE_TIMEOUT_SECONDS` | `5.0` | `0.5..30.0` socket timeout |
| `BRIDGE_MAX_BODY_BYTES` | `65536` | `1024..1048576` |
| `BRIDGE_RATE_LIMIT` / `BRIDGE_RATE_WINDOW_SECONDS` | `60` / `60` | General bridge endpoint limit |
| `BRIDGE_PAIRING_RATE_LIMIT` / `BRIDGE_PAIRING_RATE_WINDOW_SECONDS` | `5` / `300` | `/pair` and `/pair/complete` limit |
| `BRIDGE_SESSION_TTL_SECONDS` | `3600` | `60..86400` |
| `BRIDGE_MAX_BATCH` | `20` | `1..50` |
| `BRIDGE_RECEIPT_MAX_AGE_SECONDS` | `300` | `30..900` |
| `AGENT_QUEUE_MAX` | `5000` | `10..100000` |
| `AGENT_DB_PATH` / `AGENT_CRED_PATH` | `agent.db` / `agent-creds.dpapi` | Persistent queue and DPAPI file |
| `AGENT_HTTP_TIMEOUT_SECONDS` | `4.0` | `1.0..30.0` (direct mode) |

Frontend (`web/app.jsx`) contains **zero hardcoded bridge ports or Vercel URLs**; it discovers `bridge_port` and `receipt_key_fingerprint` from `GET /api/devices`.

---

## 7. Browser Permission Requirements (Chrome / Edge Local Network Access)

The bridge sends `Access-Control-Allow-Private-Network: true` only for explicitly trusted origins (and omits `Access-Control-Allow-Credentials`). Monitoring queries `navigator.permissions.query({ name: 'local-network-access' })` (fallback `'loopback-network'`). If denied:

1. Open Chrome/Edge **Site settings** for your dashboard origin.
2. Set **Local network access** (or **Loopback network**) to **Allow**.
3. Reload and click **Pair Device** or **Reconnect**.

---

## 8. Troubleshooting

- **Bridge unreachable:** Verify `start-cloud-monitor.cmd` is running, `BRIDGE_PORT` matches backend/frontend/agent, `BRIDGE_TRUSTED_ORIGINS` contains your exact dashboard origin, and Local Network Access is allowed.
- **`403 Invalid or expired approval code`:** Approval codes are single-use and expire after `BRIDGE_APPROVAL_TTL_SECONDS`. Read the newly printed code in the agent console window.
- **`403 Receipt public key does not match pinned configuration`:** Confirm `BRIDGE_RECEIPT_PUBLIC_KEY` matches the backend's `RECEIPT_PUBLIC_KEY_HEX` (derived from `DEVICE_RECEIPT_KEY` or `SOURCE_KEY`).
- **`409 Key version downgrade rejected`:** Rotate cleanly via **Reconnect** rather than replaying an older pairing message.
- **Browser refresh cleared session:** Intentional (in-memory `X-Bridge-Token`). Click **Reconnect** and enter the fresh console approval code; queued events remain safe in `agent.db`.

---

## 9. Security Limitations

- **Initial unpinned pairing TOFU:** When `BRIDGE_RECEIPT_PUBLIC_KEY` is unset, initial pairing trusts the public key delivered through the browser (operator should compare `receipt_key_fingerprint` between Monitoring and the agent console, or pin `BRIDGE_RECEIPT_PUBLIC_KEY` for full cryptographic defense against a compromised browser on first pair).
- **Shared dashboard role accounts:** `viewer`, `analyst`, and `admin` remain shared demo accounts without individual MFA.
- **DPAPI user scope:** Protects against offline theft and other OS users, not malware executing inside the same interactive Windows user session.
- **Windows `Security` Event Log:** Reading Security events remains unavailable (`ACCESS_DENIED`) without elevation or `Event Log Readers` membership on the test host (`Defender/Operational`, `System`, and `Application` are readable — `3/4` = `75%` coverage). See [WINDOWS_EVENT_MONITORING.md](WINDOWS_EVENT_MONITORING.md), [WINDOWS_PERMISSIONS.md](WINDOWS_PERMISSIONS.md), and [WINDOWS_TROUBLESHOOTING.md](WINDOWS_TROUBLESHOOTING.md).
- **Environment-blocked live checks:** Docker Desktop / PostgreSQL / live nginx execution, hosted Vercel deployment routing, and UNSW-NB15 `flow.joblib` evaluation could not be executed live here.
- **Minor browser console notices:** Real Chromium emits the initial unauthenticated `401` on `/api/dashboard` (session discovery on login screen) and `404` on `/favicon.ico` (no favicon asset bundled).
- **`StarletteDeprecationWarning`:** Informational warning about `httpx` vs `httpx2` in `starlette.testclient`.

---

## 10. Rollback Procedure

1. Stop `agent.py --bridge` and `local.py`.
2. Delete `agent-creds.dpapi` if discarding pairing metadata (keep `agent.db` if undelivered events exist).
3. Revert with `git revert <commit>`, run `npm.cmd run build`, and restart via `.\start-local.ps1 -Restart`.
4. Additive tables (`device_pairings`, `devices`, `delivery_receipts`) remain safe if dormant.

---

## 11. Test Evidence (Task 03D.1)

- **Combined pytest suite (`24 passed, 1 warning, 7 subtests passed in 102.11s`):** `test_system.py`, `test_database_url.py`, `test_runtime.py`, `test_security.py`, `test_rate_limits.py`, `test_http_security.py`, and `test_bridge_security.py` (including Ed25519 signing/verification, forged-key rejection, unsigned `rejected` spoofing rejection, single-use/expiring approval codes, one-shot `/pair/complete`, `BRIDGE_RECEIPT_PUBLIC_KEY` pinning, `key_version` downgrade `409`, pending event survival across rotation, idempotent duplicate accepted+rejected acknowledgements, omitted `Access-Control-Allow-Credentials`, and zero hardcoded deployment defaults).
- **Isolated Playwright real-Chromium E2E test** (launching installed Google Chrome against isolated `uvicorn` + worker + loopback bridge + temp SQLite/DPAPI): completed admin login, Monitoring fingerprint display, dynamic `bridge_port` discovery, single-use approval pairing, bridge connection, live telemetry sync, queue status, Ed25519 ack (`pending_count=0`, `acked_count=1`, `events=1`, `receipts=1`), disconnect, `page.reload()` recovery message, fresh-code reconnect (`key_version=2`, `events=2`, `acked_count=2`), unpairing (DPAPI deleted, undelivered event retained), CSRF `403`, rate limit `429` + `Retry-After`, 0 CSP violations, 0 page errors, and 0 `localStorage`/`sessionStorage` entries. (Console logged only the initial unauthenticated `401` on `/api/dashboard` and `404` on `/favicon.ico`.)
- **Live runtime & static checks:** `verify_runtime.py --url http://127.0.0.1:8000 --wait 45` (`PASS` all 7 checks, `worker_age=0.67s`, `source_sha256` `3334cadfefa3`), `smoke_ui.mjs` (`Passed`), live DB (`15` tables, `0` pending / `0` failed jobs), `check_hosted.py` (`Hosted checks passed`), `npm.cmd run build` (`dist/app.js 264.5kb`, `dist/app.css 8.6kb`), `npm.cmd audit` / `--omit=dev` (`0` vulnerabilities), `uv pip check` (`41` packages compatible including `cryptography==51.0.1`), `uvx pip-audit` (`No known vulnerabilities found`), `docker compose config --quiet` (`DOCKER_COMPOSE_CONFIG_OK`).
