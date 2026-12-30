# Sentinel IDS

Python services, requirements, tests, trained models, ML tools and database migrations live in `backend/`. Run launchers, Docker Compose and npm commands from the repository root. Keep your existing `.env`, local databases, model data and agent credentials at the root. Run the Python tests with `python -m pytest backend` after `npm run build`. For direct FastAPI startup use `python -m uvicorn api:app --app-dir backend`.


A local, defensive detection and review application for structured security events. The React console uses FastAPI. PostgreSQL stores events, jobs, decisions, model metadata and audit records. A Python worker combines rules, event sequences and a scikit-learn Isolation Forest. The Windows agent observes local metadata. It does not capture packet contents or automatically block traffic.

## Automatic monitoring on this PC

Start Docker Desktop and double-click start-monitor.cmd in the project directory. Leave the console running. Ctrl+C stops that collector. One agent runs per folder. If already running, use Monitoring to see the latest timestamp. No Windows startup entry is installed. After a reboot, launch the script again. On another PC, install requirements-agent.txt in the Python environment used by the launcher and create .env first.

- Open Monitoring on port 8080. Each cycle samples TCP connections, distinct remote addresses and ports, process count, process starts and system-wide byte deltas, then waits 15 seconds. The first sample has only a short transfer interval. Compare multiple timestamps. SQLite agent.db holds local delivery retries and event-log checkpoints. The host identifier is derived from the computer name. Up to five executable names and their TCP connection counts are sent to localhost. Newly observed sockets and closures with an observed lifetime under 45 seconds are counted. No Windows command lines, passwords or packet payloads are sent.
- Windows Event Log subscriptions use polling. After the first successful checkpoint, the agent collects new Defender 1116 and Security 4625, 4728 and 4732 records if the current account can read them. Unavailable logs are displayed separately. Security access failed on the original test account. No permissions are changed automatically.
- The first 20 prior samples per kind establish a rolling device baseline. Deviations use a median and median absolute deviation over up to one hour. This assumes most activity in the window is normal. A snapshot can miss short connections. After 40 prior network samples, a separate rolling Isolation Forest fits the earliest 70% of up to 160 previous observations in the last hour. The remaining 30% set a 98th percentile cutoff with a minimum score of 0.5. The newest observation is never part of its own fit. The device model is unsupervised, assumes a mostly benign history and can learn sustained anomalies. Independent Windows attack accuracy has not been established. Windows aggregate counts are not individual packet flows and do not identify a particular signed-in person.
- Sentinel login results and incident detail requests produce console events. Third-party applications must provide their own trusted telemetry. Send an optional context with layer, opaque session_id, device, client, token_fingerprint (64 lowercase hex characters), object_id, method, status, destination, port, protocol and duration. Never send raw authentication tokens. Within one source and actor, correlation prefers session ID, then fingerprint, then device, request ID, client or actor and time. The incident detail endpoint links API, HTTP peer metadata and API process/thread counts by request ID, then links the login via a shared fingerprint. A Docker peer can be the proxy. This instrumentation observes the server process, not a Windows endpoint identity. Logout ends the current evidence window. Use consistent IDs across layers. No joins based only on IP. Clock skew, missing IDs and device sharing can affect attribution. The correlation indicator describes the identity evidence, not a probability.
- Sessions shows up to 100 groups with up to 500 events per detail view. Alerts update while the tab is open. Desktop notifications require browser support and permission. Flags are limited to ten per role per minute. Use demo mode only for synthetic testing.

## Flow model and evaluation

The optional flow.joblib is generated locally from CSV files. Never load externally supplied joblib files. From the project directory run python benchmark.py then docker compose up -d --build. The training and testing CSV files come from https://github.com/tichill/UNSW_DATA/tree/master with original filenames UNSW_NB15_training-set.csv and UNSW_NB15_testing-set.csv. The report in benchmark.json includes local file checksums. CSV files and the binary model are ignored by Git. The checked-in report describes the experiment, not whether an artifact is installed.

The benchmark deduplicates complete 15-field vectors across splits. Reconnaissance is excluded from training and validation. Three permutation repeats on 3,000 training-fold rows select 12 fields using macro F1. Selection before/after compares models on that selection fold, not on the final test. Dropping columns can leave identical reduced vectors. The validation data is split between isotonic calibration of binary RF attack scores and operating-point selection. Two independent thresholds maximize validation F1 subject to a 5% validation false-positive budget. The log-transformed Isolation Forest uses only normal training rows. Either detector can alert. Calibrated probability describes the RF binary score under the benchmark distribution. Class votes below 60% remain uncertain. Risk scores and correlation evidence are separate from probabilities.

Rare means fewer than 1% of training rows per known attack class. The Models view separates alerts from correctly named alerts. Unseen recall measures whether an excluded-family example was flagged, regardless of its displayed category. The same benchmark has informed development. A fresh external evaluation is needed before claiming generalization. The offline throughput number excludes ingestion and storage. The benchmark cannot demonstrate AI authorship or guarantee zero-day detection. The adaptive rule looks for changing pace, varying routes, object diversity and denials together. Ordinary automated clients can exhibit that pattern too.

A flow event must include context.flow_features with at least the selected fields in benchmark.json, in UNSW units. Run python -X utf8 verify_flow.py to re-score the split, verify rare class alert totals, and compare four representative rows with runtime decisions. Versioned session candidates, the installed flow model and the rolling Windows model have separate training paths. The approved session model still starts from synthetic examples.

Worker alerts and escalations are persisted in Audit. Platform notifications require an open tab and user permission. The automated browser test uses a mock notification provider and does not grant real permissions.

## Start with Docker Compose

Use Docker Desktop with Linux containers and Node 22+ for the one-time credential generator. In this directory run the following in PowerShell.

```powershell
if (!(Test-Path .env)) { node setup.mjs }
docker compose up --build -d
docker compose ps
```

Open [the dashboard](http://127.0.0.1:8080) or [API documentation](http://127.0.0.1:8000/docs). Stop the native demo first if port 8000 is occupied. The frontend proxies /api to FastAPI. The database has no host port. Named volumes preserve PostgreSQL and model artifacts across `docker compose down`. Back them up together. Keep .env private, especially in synced folders.

The roles are **viewer**, **analyst**, and **admin**. Choose one in the login form and use the corresponding VIEWER_PASSWORD, ANALYST_PASSWORD or ADMIN_PASSWORD from .env. setup.mjs never overwrites existing secrets. Passwords are hashed with Argon2 at initial database creation. Changing .env later does not reset existing accounts. Each role is a shared demo identity. Browser sessions expire in eight hours.

## Native demo on Windows

Recommended repeatable startup (verifies `.env`, `.venv`, `psutil`, builds `dist/` if missing/stale, avoids duplicate port listeners, and runs `verify_runtime.py`):

```powershell
.\start-local.ps1 -Background
```

To safely restart only this repository's `local.py` process (for example after pulling new code):

```powershell
.\start-local.ps1 -Restart -Background
```

To run in the foreground (Ctrl+C to stop), omit `-Background`. On a fresh checkout install both runtime and Windows agent requirements into `.venv` (Python 3.11+ locally; Docker/Vercel images pin Python 3.12) and build the UI with Node 22+:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend/requirements.txt -r backend/requirements-agent.txt
npm.cmd ci
npm.cmd run build
if (!(Test-Path .env)) { node setup.mjs }
.\start-local.ps1
```

If this workspace already has `.venv` (created via `uv`), use `uv pip install --python .venv\Scripts\python.exe -r backend/requirements.txt -r backend/requirements-agent.txt`. Both `start-monitor.cmd` and `start-cloud-monitor.cmd` prefer `.venv\Scripts\python.exe`, falling back to `.python\python.exe` and `python`.

`local.py` reads optional `API_PORT` (default `8000`), uses `sentinel.db` (SQLite), `models/`, and one background thread. Run a single instance. Use Compose for concurrent workers and row locking. The two installations do not share databases.

## Try the complete flow

1. With DEMO=1, first startup seeds ten synthetic actors. The worker consumes jobs and the dashboard refreshes every 2.5 seconds. Admin can replay a new batch. Set DEMO=0 before first startup for a clean environment.
2. Open an incident to inspect contributing events, features, scores and model version. A viewer can flag it as suspicious or likely legitimate with a reason.
3. An analyst or admin can verify incidents directly or use Review queue. Malicious and benign verdicts freeze a feature snapshot and create a final label. Inconclusive decisions stay available under the incidents filter. Flags alone never enter training.
4. Confirm at least four incidents, including a benign example in the earliest 75%. Under Models, admin can train a candidate independently of live scoring. The newest quarter of labels is held out. Inspect TP, TN, FP and FN for the anomaly detector alone. Admin can approve and activate a candidate or roll back to a retired model. Each change is audited. Existing decisions stay intact.
5. The demo baseline contains 300 synthetic samples. Confirmed benign training rows augment the baseline. Malicious rows are never fitted as normal. Scores are heuristics, not probabilities. Small or single-class holdouts cannot establish accuracy. Keep demo data separate from real evaluation.

## Send structured telemetry

The single configured gateway uses SOURCE_KEY. For example, from this directory in PowerShell run the following.

```powershell
$key = ((Get-Content .env | Where-Object { $_ -like 'SOURCE_KEY=*' }) -split '=', 2)[1]
$event = @{
  external = [guid]::NewGuid().ToString()
  ts = [DateTime]::UtcNow.ToString('o')
  actor = 'example.user'
  ip = '192.0.2.10'
  kind = 'access'
  target = 'finance/report.csv'
  authorized = $false
  sensitive = $true
} | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/events -Headers @{'X-Source-Key'=$key} -Body $event -ContentType application/json
```

The gateway must supply trusted authorization and sensitivity context. Accepted kinds include login_failed, login_success, privilege_change, download, access and logout. size is bytes. Use timezone-aware timestamps and stable external IDs. Identical retries return duplicate=true. Changed payloads with the same ID return 409. Events over a minute in the future are rejected.

## Processing and limits

- Event and job insertion share a transaction. Workers lock jobs with SKIP LOCKED and serialize each actor stream with PostgreSQL advisory locks. A crash rolls back processing. Five failed attempts retain the job as failed and generate an audit entry. Inspect worker logs before manually resetting attempts on a repaired job.
- Without explicit session or token context, processed events use a UTC quarter-hour group within their source, actor and optional device. Features use a trailing 15-minute window across bucket boundaries. Failures use five minutes. Equal timestamps sort by external ID. Late events trigger recomputation of subsequent processed windows up to one hour ahead.
- A risk score of 65 opens one incident per session. The highest scoring evidence wins, with later processing breaking ties. Additional signals add five points each, capped at 100. A sequence can span a session boundary. Confirmed cases are frozen, so new events in a closed bucket remain in the event store without a fresh alert. Explicit session IDs should be unique per login. The console lists the newest 500 incidents and 100 audit records.
- Local development only. Before wider deployment use TLS, secure cookies (HTTPS=1), individual identities, backup and retention policies, isolated trusted model storage and independent evaluation. Only load trusted joblib files. A stored SHA-256 digest checks integrity but cannot protect against compromise of both storage and the database.

## Live acceptance check

1. Open Monitoring. Check the last delivery time, process count, network history and Defender / Security availability. With the collector running, open an ordinary application and check again after two cycles. Background processes can also change these totals.
2. In Events, search for windows to see device events, or console to see Sentinel login and investigation activity. Open Sessions and select an entry to inspect ordered events. A normal event need not create an incident.
3. With DEMO=1, run `python -X utf8 verify_sequence.py`. This test sends nine synthetic metadata records through the local API with a shared session and actor. It leaves an open incident prefixed fixture. for inspection. It does not produce a training label or perform an attack. The four layers are supplied by the test fixture, not discovered from independent live systems.
4. To see the Windows agent process ID or stop this collector only, use PowerShell in the project folder. Inspect the returned command line before using Stop-Process -Id with that exact PID.

```powershell
Get-CimInstance Win32_Process -Filter "Name='python.exe'" | Where-Object { $_.ExecutablePath -eq (Resolve-Path .python/python.exe).Path -and $_.CommandLine -match 'agent\.py' } | Select-Object ProcessId,CommandLine
```

## Verify

Run `.\.venv\Scripts\python.exe -B -m pytest -v -p no:cacheprovider backend/test_system.py backend/test_database_url.py backend/test_runtime.py backend/test_security.py backend/test_rate_limits.py backend/test_http_security.py backend/test_bridge_security.py backend/test_migrations.py backend/test_database_integrity.py backend/test_database_indexes.py backend/test_database_permissions.py backend/test_database_performance.py backend/test_backup.py backend/test_restore.py backend/test_retention.py backend/test_backup_security.py backend/test_backup_scheduler.py backend/test_windows_diagnostics.py backend/test_windows_events.py backend/test_windows_integration.py backend/test_postgresql.py backend/test_multiworker.py`, `.\.venv\Scripts\python.exe -B backend/check_hosted.py`, `npm.cmd run build`, and `docker compose config --quiet`. Windows 4-channel Event Log monitoring (22 event IDs), read-only diagnostics (`diagnose-windows.ps1`), telemetry merge/fallback, admin-only permission guidance, and synthetic event isolation live in `windows_events.py` and `windows_diagnostics.py` (see [docs/WINDOWS_EVENT_MONITORING.md](WINDOWS_EVENT_MONITORING.md), [docs/WINDOWS_PERMISSIONS.md](WINDOWS_PERMISSIONS.md), and [docs/WINDOWS_TROUBLESHOOTING.md](WINDOWS_TROUBLESHOOTING.md)). Backups, isolated disaster recovery, verification, scheduling, and dry-run-by-default data retention live in `backup.py`, `verify_backup.py`, `restore.py`, `retention.py`, and `backup_scheduler.py` (see [docs/BACKUP_RECOVERY.md](docs/BACKUP_RECOVERY.md), [docs/DATA_RETENTION.md](docs/DATA_RETENTION.md), [docs/DISASTER_RECOVERY.md](docs/DISASTER_RECOVERY.md), and [docs/BACKUP_BENCHMARKS.md](docs/BACKUP_BENCHMARKS.md)). Use `docker compose --profile backup up -d backup` to enable the dedicated single-executor PostgreSQL backup service with optional read-only `BACKUP_DB_USER`. Schema changes use Alembic (`python migrate.py status|current|pending|history|upgrade|validate`; see [docs/DATABASE_MIGRATIONS.md](docs/DATABASE_MIGRATIONS.md) and [docs/DATABASE_OPTIMIZATION.md](docs/DATABASE_OPTIMIZATION.md)). `compose.yaml` runs a one-shot `migrate` service with `MIGRATE_DB_USER` before `api`/`worker` start with `AUTO_MIGRATE=0` and DML-only `APP_DB_USER`. `backend/test_postgresql.py`, `backend/test_multiworker.py`, `backend/test_database_permissions.py`, and PG migration/index tests run against live PostgreSQL when `SENTINEL_PG_URL` / `SENTINEL_PG_APP_URL` / `SENTINEL_PG_MIGRATE_URL` are set; `verify_database.py` inspects live schema, Alembic revision, constraints, indexes, roles, and SQL latency. See [docs/SECURITY_FIXES.md](docs/SECURITY_FIXES.md), [docs/RATE_LIMITING.md](docs/RATE_LIMITING.md), [docs/HTTP_SECURITY.md](docs/HTTP_SECURITY.md), [docs/WINDOWS_BRIDGE_SECURITY.md](docs/WINDOWS_BRIDGE_SECURITY.md), [docs/DATABASE_ARCHITECTURE.md](docs/DATABASE_ARCHITECTURE.md), [docs/POSTGRESQL_VERIFICATION.md](docs/POSTGRESQL_VERIFICATION.md), [docs/WORKER_RELIABILITY.md](docs/WORKER_RELIABILITY.md), and [docs/DATABASE_BENCHMARKS.md](docs/DATABASE_BENCHMARKS.md) for endpoint matrices, Docker/PostgreSQL architecture, benchmarks, and configuration variables (`TRUSTED_PROXIES`, `TRUSTED_ORIGINS`, `FRONTEND_PORT`, `MIGRATE_DB_USER`, `MIGRATE_DB_PASSWORD`, `APP_DB_USER`, `APP_DB_PASSWORD`, `BACKUP_DB_USER`, `BACKUP_DB_PASSWORD`, `BACKUP_*`, `RETENTION_*`, `AUTO_MIGRATE`, `DB_POOL_*`, `DB_CONNECT_TIMEOUT`, `WORKER_ID`, `WORKER_STALE_SECONDS`, `WORKER_PRUNE_SECONDS`, `RATE_*`, `MAX_*`, `INCIDENT_VIEW_LOG_COOLDOWN_SECONDS`, `BRIDGE_*`, `AGENT_*`, `DEVICE_RECEIPT_KEY`, `SENTINEL_ENV_FILE`).

To verify a live instance (version match, asset SHA-256 hashes, backend source hash, `/health?require_worker=true`, `POST /api/windows` registration, and login/dashboard/logout):

```powershell
.\.venv\Scripts\python.exe backend/verify_runtime.py --url http://127.0.0.1:8000
```

Testing scripts and non-bridge `agent.py` accept `SENTINEL_URL` (default `http://127.0.0.1:8080` for Compose/nginx; set `SENTINEL_URL=http://127.0.0.1:8000` for native `local.py`):

- `$env:SENTINEL_URL='http://127.0.0.1:8000'; node smoke_ui.mjs` — exercises the built React client in jsdom against the live API and verifies `<meta name="sentinel-version">`.
- `.\.venv\Scripts\python.exe backend/smoke_live.py` — concurrent ingestion, deduplication, worker scoring, and review isolation (defaults to `SENTINEL_EXPECT_DB=postgresql`; requires Compose/PostgreSQL in demo mode).
- `.\.venv\Scripts\python.exe -X utf8 verify_sequence.py` — sends a synthetic 4-layer sequence fixture (leaves a `fixture.` incident).

`GET /health` returns HTTP `200` when database connectivity and the active model integrity check succeed, and HTTP `503` otherwise (avoiding Docker Compose startup deadlocks before the worker posts its first heartbeat). Pass `?require_worker=true` to also require a fresh worker heartbeat (<16s). Hosted mode returns minimal boolean status fields only.

### Known baseline limitations

- Local `.venv` uses Python 3.11.15 while container images (`Dockerfile`, `Dockerfile.vercel`, `Dockerfile.worker`) pin Python 3.12.
- Docker Compose / PostgreSQL `17.12` (including least-privilege `sentinel_app` role, `internal: true` network isolation, 2-API distributed rate limiting, 1/2/4-worker scaling, and container restart recovery) was verified live in Task 04A on an isolated Compose stack (`docs/POSTGRESQL_VERIFICATION.md`, `docs/DATABASE_BENCHMARKS.md`). Remote managed PostgreSQL TLS (`sslmode=verify-full`) and hosted Vercel routing remain tested only via unit/mocked checks (`test_database_url.py`, `check_hosted.py`).
- `flow.joblib` and the UNSW-NB15 CSVs are not installed in this checkout (`flow_features` ingestion returns `503`; `verify_flow.py` is blocked).
- Windows `Security` Event Log polling returns `ACCESS_DENIED` (`LogInfoUnavailable`) without elevation or `Event Log Readers` membership on this host; `Defender/Operational`, `System`, and `Application` are readable (`3/4` = `75%` coverage). Run `.\diagnose-windows.ps1` for read-only diagnostics.
- `npm audit`, `npm audit --omit=dev`, and `pip-audit` report `0` known vulnerabilities (after Task 03C upgrades to `jsdom@31.3.0`, `fastapi==0.170.1` / `starlette==1.11.2`, and `pytest==9.2.0`). See [docs/PROJECT_AUDIT.md](docs/PROJECT_AUDIT.md), [docs/SECURITY_FIXES.md](docs/SECURITY_FIXES.md), [docs/RATE_LIMITING.md](docs/RATE_LIMITING.md), [docs/HTTP_SECURITY.md](docs/HTTP_SECURITY.md), and [docs/WINDOWS_BRIDGE_SECURITY.md](docs/WINDOWS_BRIDGE_SECURITY.md) for full findings and remaining backlog.

The activity chart counts all events in the selected window. Event drill-down filters the latest 100 records. Incident metrics use the latest 500 incidents. A heartbeat older than 16 seconds is marked stale. Each worker replica posts its own heartbeat row (`WORKER_ID`) with stale/recovered/pruned audit events (`docs/WORKER_RELIABILITY.md`). These checks do not measure production throughput or model accuracy.

