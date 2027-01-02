# SecureNet deployment checklist

Use the repository root. The [container service](https://vercel.com/docs/services)
builds the UI with Node 24 and serves it from FastAPI on Python 3.12.
The [daemon](https://vercel.com/docs/daemons) runs one independent worker in
Washington, D.C. Both the project-level regions array and the daemon instance
map specify [iad1 (us-east-1)](https://vercel.com/docs/regions).
Both images need registry and package access at build time. No local
volumes, model files, test fixtures or environment files are required.
Use a clean build context containing only the files allowed by .vercelignore.
Both build contexts are the project root. Preserve the two Dockerfile-specific
ignore files. The Compose .dockerignore permits local artifacts and must not
be used to select hosted inputs. Docker ignore rules do not filter a Git
checkout. Use a clean source tree with only approved inputs and verify the
upload manifest before connecting any source. Leave Output Directory unset.
The daemon root cannot also be the static output directory. Only FastAPI
serves dist inside the HTTP image. The catch-all rewrite preserves paths
including /api/* and /health. Never publish the project root.
Confirm Vercel accepts both root-level Dockerfile paths in a protected staging
project before opening traffic. Ordinary preview deployments do not run daemons.

## Required project settings

- Set PORT to 8000. Both images set SECURENET_HOSTED=1. Keep it enabled.
  Leave DEMO unset or set it to 0. HTTPS is required. Use the same origin
  for the UI and API, and set TRUSTED_ORIGINS to the exact allowed HTTPS
  origin(s) (no wildcards) when serving custom domains. Keep production
  secrets out of previews. Vercel passes
  deployment variables as daemon build arguments. Neither Dockerfile declares
  secret ARGs. Review build changes and restrict project and build access.
- Use a fresh, dedicated managed PostgreSQL database near compute with backups,
  a publicly trusted TLS certificate, and **separate migration and runtime roles**
  (neither superuser):
  - **Migration role (pre-deploy only):** grant `CONNECT`, schema `USAGE` and `CREATE`,
    and ownership of application tables and `alembic_version`. Run `python backend/migrate.py upgrade`
    once before rolling out new web/worker containers (see `docs/DATABASE_MIGRATIONS.md`).
  - **Runtime role (web container + worker daemon):** grant `CONNECT`, schema `USAGE`
    (no `CREATE`), `SELECT, INSERT, UPDATE, DELETE` on application tables, and `SELECT`
    only on `alembic_version`. Keep `AUTO_MIGRATE=0` so replicas fail fast instead of
    racing DDL.
  Set DATABASE_URL to
  a provider connection URI using postgresql:// with sslmode=verify-full.
  The only other supported query option is channel_binding. Use a pooled
  endpoint supporting transactions, advisory transaction locks and SKIP LOCKED.
  Each hosted process reuses two connections with up to two more under load.
  Budget for concurrent API instances and rolling deployments. Automatic
  prepared statements are disabled for transaction pooling.
- Set SOURCE_KEY, MODEL_SIGNING_KEY, ADMIN_PASSWORD, ANALYST_PASSWORD and
  VIEWER_PASSWORD as five independent random secrets. Use 32 random bytes
  encoded as 64 hex characters each. Validation requires 32–128 printable
  ASCII characters without spaces, at least 14 distinct characters and no
  placeholder terms. Never reuse example or local values. The worker needs
  only DATABASE_URL and MODEL_SIGNING_KEY among these secrets. Limit access
  where supported. Configure trusted senders with X-Source-Key over HTTPS.
- Back up the signing key separately. Models and their authentication tags
  commit together in PostgreSQL. Key replacement requires a planned migration
  of trusted versions. Account password changes also require updating stored
  hashes and revoking sessions. Changing environment values alone fails startup.
  Do not attach the local database or import untrusted joblib data.
- **Backups & retention on serverless deployments:** Vercel containers have no
  persistent local storage; do not set `BACKUP_DIRECTORY` on Vercel. Enable
  managed PostgreSQL automated backups and PITR, and schedule external
  encrypted logical dumps (`python backend/backup.py create` with `BACKUP_PG_URL` using
  a read-only `sslmode=verify-full` role and `BACKUP_ENCRYPTION_REQUIRED=1`) from
  an off-platform runner into encrypted object storage with separate key custody.
  See `docs/BACKUP_RECOVERY.md`, `docs/DATA_RETENTION.md`, and
  `docs/DISASTER_RECOVERY.md`.

## Release gates

Before any deployment select Settings → Deployment Protection → Vercel
Authentication → All Deployments. Keep it enabled. Standard Protection
leaves production domains open. Review exceptions, share links and automation
bypasses. Test anonymous requests against production and generated URLs.
On Windows, run `start-cloud-monitor.cmd` to enable sync during authenticated
administrator sessions. Set `SENTINEL_URL` to your trusted HTTPS origin before
launching for deployments other than SecureNet. Allow local network access if
prompted. See [Windows monitoring](docs/WINDOWS_BRIDGE_SECURITY.md).

The manual agent targets localhost (or pairs with an authorized dashboard origin via
the loopback bridge documented in `docs/WINDOWS_BRIDGE_SECURITY.md`, requiring
explicit single-use local approval, Chrome/Edge Local Network Access permission, and matching
`BRIDGE_TRUSTED_ORIGINS` / `TRUSTED_ORIGINS`; optionally set `BRIDGE_RECEIPT_PUBLIC_KEY`
on the agent to pin the backend Ed25519 receipt signing key). Its source key alone cannot pass Vercel
Authentication. Arrange a trusted HTTPS ingestion gateway or approved sender
integration that passes both controls. Never distribute a project-wide
automation bypass to endpoints or put it in URLs or client code. Optionally set
`DEVICE_RECEIPT_KEY`, `BRIDGE_PORT`, `BRIDGE_PAIRING_TTL_SECONDS`, and
`BRIDGE_SESSION_TTL_SECONDS` when customizing bridge pairing behavior. Restrict
the console to trusted operators and ingestion to approved senders. Enforce
request size and rate limits at the edge, especially on /api/login and
/api/events (in addition to the application-level DB-backed rate limits, streaming
body caps, and concurrency semaphores documented in docs/RATE_LIMITING.md). Verify
sender access through any deployment protection. Review
log redaction, retention, dependency vulnerabilities and database recovery.
The shared role accounts lack MFA and individual attribution. Joblib remains
executable serialization. Protect the signing key and database write access.

Confirm effective function placement and clear conflicting daemon scaling
overrides. Request /health to initialize the API and database. This checks database
connectivity, active model integrity, and reports minimal boolean worker liveness
(append ?require_worker=true to return 503 when the worker heartbeat is stale). Verify a recent worker timestamp on the
authenticated dashboard, submit a synthetic event, confirm scoring, and test
approval and rollback across cold restarts. Monitor failed jobs and stale
heartbeats. The optional UNSW flow bundle and benchmark are excluded. Requests
with flow_features return 503 until a trusted distribution path exists.

Local Compose and local.py keep filesystem model storage. Run the synthetic
test suite with hosted flags unset in separate processes using the existing
environment, from the project root.

    python -B -m pytest -q -p no:cacheprovider backend/test_system.py
    python -B backend/check_hosted.py

The second command substitutes in-memory SQLite for the network connection.
Local Docker Compose PostgreSQL `17.12` concurrency, least-privilege roles,
and container restart recovery are verified in `docs/POSTGRESQL_VERIFICATION.md`;
neither local check validates managed cloud PostgreSQL TLS or Vercel routing.
