# Sentinel IDS — HTTP Security Headers, CSP, CSRF & Dependency Remediation (Task 03C)

**Date:** 2026-12-29
**Baseline:** `4a1e27a` (`security: implement API rate limiting and resource consumption protection`)
**Scope:** Consistent HTTP security headers, strict compatible CSP, CSRF protection (Origin + Fetch Metadata + bound tokens), explicit trusted origins / CORS, role-based sensitive metadata filtering, incident-view telemetry cooldown, nginx hardening, and npm + Python dependency remediation. No ML algorithms, Windows permissions, or Windows bridge architecture changes were made.

---

## 1. Security Header Matrix (Before vs After)

| Header | Before Local/Compose | After Local/Compose | After Hosted (`SECURENET_HOSTED=1` / `HTTPS=1`) |
| --- | --- | --- | --- |
| `Content-Security-Policy` | *(missing)* | `default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; font-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'` | Same + `http://127.0.0.1:18761` in `connect-src` (for optional local collector bridge) |
| `X-Content-Type-Options` | *(missing)* | `nosniff` | `nosniff` |
| `X-Frame-Options` | *(missing)* | `DENY` | `DENY` |
| `Referrer-Policy` | *(missing)* | `no-referrer` | `no-referrer` |
| `Permissions-Policy` | *(missing)* | `camera=(), microphone=(), geolocation=(), payment=(), usb=()` | `camera=(), microphone=(), geolocation=(), payment=(), usb=()` |
| `Cache-Control` | *(missing)* | `private, no-store` (`/api/*`, `/health`); `no-cache` (static assets) | `private, no-store` (all responses) |
| `Strict-Transport-Security` | *(missing)* | *(omitted on plaintext HTTP)* | `max-age=31536000; includeSubDomains` |
| `Server` | `uvicorn` / nginx version | Stripped (`server_header=False`, `server_tokens off`, `proxy_hide_header Server`) | Not added by app (`Dockerfile.vercel` / platform edge controls apply) |

Headers apply to both successful responses and error responses (`401`, `403`, `404`, `413`, `422`, `429`, `500`, `503`). Unhandled exceptions return `{"detail": "Internal server error"}` (`500`) with security headers and no traceback disclosure.

**Duplicate-header avoidance (`nginx.conf`):**
- `location /api/` proxies to FastAPI and does **not** re-emit security headers (FastAPI is the single source of truth for `/api/*`).
- `location /` serves static files directly from nginx and emits the matching security headers with `always` (so nginx never duplicates FastAPI's headers).

---

## 2. Content Security Policy (CSP) Rationale

Inspected resources across `web/index.html`, `web/app.jsx`, and `web/style.css`:
- Scripts: `/app.js` only (`script-src 'self'`; zero `unsafe-eval`, zero inline `<script>`).
- Styles: `/app.css` plus React inline styles for activity bar heights and the risk conic-gradient ring (`style-src 'self' 'unsafe-inline'` retained intentionally to avoid regressions in charts).
- Fonts & images: System fonts and inline SVGs only (`font-src 'self'`, `img-src 'self' data:`).
- Network: Same-origin API only locally (`connect-src 'self'`), adding `http://127.0.0.1:18761` only when `hosted=True`.
- Framing, plugins, base URI, forms: `frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'none'`, `form-action 'self'`.

---

## 3. CSRF & Trusted-Origin Architecture

1. **Explicit `TRUSTED_ORIGINS` (no wildcards with credentials):**
   - Validated strictly at startup (`^https?://[A-Za-z0-9.\-\[\]:]+$`; `*`, wildcards, paths, and malformed entries raise `RuntimeError`).
   - Local default (when unset): `http://127.0.0.1:8000`, `http://localhost:8000`, `http://127.0.0.1:8080`, `http://localhost:8080` (plus `API_PORT` if customized).
   - Hosted default (when unset): derived from `VERCEL_PROJECT_PRODUCTION_URL` / `VERCEL_URL` (`https://...`); configure `TRUSTED_ORIGINS` explicitly for custom domains.
   - `OPTIONS` preflight allows only `GET, POST, OPTIONS` and `Content-Type, X-CSRF-Token` for exact trusted origins (`204`); untrusted origins receive `403`.
2. **Fetch Metadata validation (fixed Task 01/03A gap):**
   - Previously, missing `Sec-Fetch-Site` defaulted to `"same-origin"`.
   - Now, if `Sec-Fetch-Site` is present and not `"same-origin"`, non-M2M mutating requests are rejected with `403`. If `Sec-Fetch-Site` is **missing**, it is treated as unknown and requests **must** still satisfy both `Origin` validation (when present) **and** CSRF token verification.
3. **CSRF tokens (`HttpOnly` pre-login + session-bound HMAC):**
   - **Pre-login (`GET /api/csrf` → `POST /api/login`):** Sets an `HttpOnly`, `SameSite=Strict`, `Secure` (when HTTPS/hosted) `csrf_pre` cookie and returns `{"csrf": token}`. `POST /api/login` verifies `X-CSRF-Token` against `csrf_pre` using `secrets.compare_digest` (rotates/clears `csrf_pre` upon login).
   - **Authenticated state changes:** `POST /api/login` and `GET /api/dashboard` return a session-bound HMAC-SHA256 CSRF token (`_session_csrf(sid)`). `POST /api/incidents/{key}`, `POST /api/windows`, `POST /api/replay`, `POST /api/train`, `POST /api/models/{key}/{action}`, and active-session `POST /api/logout` require a matching `X-CSRF-Token` header.
   - **Machine-to-machine exemption:** `POST /api/events` uses `X-Source-Key` (no cookies) and remains exempt from CSRF/Origin checks while preserving auth-before-validation (`403` before body read) and Task 03B rate limits.

---

## 4. Role-Based Sensitive Metadata Filtering & Telemetry Cooldown

- **Removed for ALL roles in HTTP responses:** `context.token_fingerprint`, `context.session_id` (kept only in DB for server-side correlation).
- **Removed additionally for `viewer`:** `context.request_id`, `context.process_id`, `context.threads`, `context.port`, `context.destination`, `dashboard.database` (returned as `None`, displayed as `Protected DB`), `dashboard.audit` (`[]`), and `incident.history` (`[]`).
- **Preserved for `analyst` and `admin`:** Correlated investigation evidence (`request_id`, `process_id`, `threads`, `port`, `destination`), DB dialect indicator, and authorized audit history.
- **Incident-view telemetry cooldown:** `GET /api/incidents/{key}` now checks for a recent console access event for the same `(actor, /incidents/{key})` within `INCIDENT_VIEW_LOG_COOLDOWN_SECONDS` (default `60s`), preventing repeat refreshes from amplifying 3 telemetry rows per click while preserving initial correlated trace logging.

---

## 5. Dependency Remediation Results

### Frontend (`npm`)
| Metric | Before | After |
| --- | --- | --- |
| `jsdom` (devDependency) | `26.1.0` | `31.3.0` |
| `parse5` (transitive) | `7.x–8.1.0` (**vulnerable**, `GHSA-wp8c-jm64-5g84`) | `8.1.1` (**patched**) |
| `npm audit` | `2 high severity vulnerabilities` | **`found 0 vulnerabilities`** |
| `npm audit --omit=dev` | `found 0 vulnerabilities` | **`found 0 vulnerabilities`** |

### Backend (`pip-audit` against `.venv` freeze)
| Package | Before | After | Advisories Resolved |
| --- | --- | --- | --- |
| `fastapi` | `0.116.1` | `0.170.1` | Pulls patched `starlette>=1.6.0` |
| `starlette` | `0.47.3` | `1.11.2` | `PYSEC-2026-1942`, `PYSEC-2026-161`, `PYSEC-2026-2281`, `PYSEC-2026-2280`, `PYSEC-2026-249`, `PYSEC-2026-248` |
| `pytest` | `8.4.1` | `9.2.0` | `PYSEC-2026-1845` |
| `uvx pip-audit` total | `14 known vulnerabilities in 2 packages` | **`No known vulnerabilities found`** | All resolved |

*Note on warnings:* The previous `anyio.abc.BlockingPortal` warning from `starlette/testclient.py:51` is gone. `starlette 1.11.2` introduces a new informational `StarletteDeprecationWarning` noting `httpx` in `TestClient` is deprecated in favor of `httpx2` (kept on `httpx==0.28.1` for compatibility with `agent.py` and `requirements-agent.txt`).

---

## 6. Local vs Production Differences

| Setting | Local HTTP (`local.py`) | Docker Compose (`nginx.conf`) | Hosted HTTPS (`SECURENET_HOSTED=1`) |
| --- | --- | --- | --- |
| `Strict-Transport-Security` | Omitted | Omitted unless TLS added at proxy | `max-age=31536000; includeSubDomains` |
| `Secure` cookie flag | `False` (`HTTPS=1` enables) | `False` (`HTTPS=1` enables) | Always `True` |
| CSP `connect-src` | `'self'` | `'self'` | `'self' http://127.0.0.1:18761` |
| `Cache-Control` (static) | `no-cache` | `no-cache` | `private, no-store` |
| Body cap | FastAPI streaming (`16 KB` / `32 KB` / `256 KB`) | nginx `320k` + FastAPI streaming | FastAPI streaming + platform edge |
| Default `TRUSTED_ORIGINS` | `127.0.0.1`/`localhost` `:8000` & `:8080` | Same (`API_PORT` respected) | `VERCEL_PROJECT_PRODUCTION_URL` / `VERCEL_URL` |

---

## 7. Verification Evidence

- Combined pytest (`test_system.py`, `test_database_url.py`, `test_runtime.py`, `test_security.py`, `test_rate_limits.py`, `test_http_security.py`) → **`20 passed, 1 warning, 7 subtests passed in 272.26s`**.
- `check_hosted.py` → **`Hosted checks passed`**.
- `npm.cmd ci`, `npm.cmd audit`, `npm.cmd audit --omit=dev`, `npm.cmd ls parse5` (`8.1.1`), `npm.cmd run build` (`dist/app.js 252.2 KB`, `dist/app.css 8.6 KB`).
- `uv pip check --python .venv\Scripts\python.exe` → `Checked 40 packages in 90ms — All installed packages are compatible`.
- `uvx pip-audit` → `No known vulnerabilities found`.
- `docker compose config --quiet` & `py_compile` → exit `0`.
- Live server (`127.0.0.1:8000`, `source_sha256` `094fe20d1bfa`): `verify_runtime.py --wait 45` **ALL PASS** (`db=redacted` for viewer, `worker_age=0.95s`, version `1.0.0`), live headers confirmed on `/`, `/health`, and `/api/dashboard` (`401`) with `Server` and `HSTS` absent on local HTTP.
- `SENTINEL_URL=http://127.0.0.1:8000 node smoke_ui.mjs` (under `jsdom@31.3.0`) → **PASS**.
- Real headless Google Chrome check on `http://127.0.0.1:8000` (`CHROME_EXIT: 0`, `DOM_LEN: 101886`): rendered `Sentinel`, `Sign in`, password field, and wireframe SVG landscape with **0 CSP violations** and **0 JS runtime errors** (1 informational browser password-form username accessibility hint).

---

## 8. Remaining Limitations

- **Authenticated real-browser interactive check:** The `browser` subagent could not connect to the user's running Chrome (`DevToolsActivePort` missing). Real headless Chrome verified the **login page** rendering and CSP cleanliness; authenticated dashboard flows were verified via `smoke_ui.mjs` (`jsdom@31.3.0`), `verify_runtime.py`, and `test_http_security.py`.
- **`style-src 'unsafe-inline'`:** Retained for dynamic inline React styles on the activity chart bars and risk donut ring (moving them to SVG/CSS classes would allow removing `'unsafe-inline'`).
- **Nginx & PostgreSQL live containers:** Docker Desktop (`com.docker.service`) is stopped; `nginx.conf` is verified syntactically via code review and `compose.yaml` validation, not live container traffic.
- **`httpx2` deprecation warning:** `starlette 1.11.2` warns on `TestClient` with `httpx`; deferred until `httpx2` adoption is evaluated across `agent.py` and tests.
- **Unchanged deferred items:** Shared role accounts (no MFA/individual users), Windows collector bridge auth (`X-Sentinel: 1`, `GET` ACK, `:memory:` queue, hardcoded Vercel origin), `flow.joblib`/UNSW CSVs absent, Windows `Security` Event Log inaccessible without elevation, minor Chrome DOM hint (`username` field on password form).
