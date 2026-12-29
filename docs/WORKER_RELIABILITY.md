# Worker Reliability & Individual Heartbeat Monitoring (Task 04A.1)

**Date:** 2026-12-29
**Baseline:** `94c841e` (Task 04A)
**Scope:** Replace single-row aggregate `worker_health` overwrites with per-worker heartbeats, stale worker detection, recovery auditing, dead-worker pruning, and clean shutdown deregistration using the existing `worker_health(id, ts)` table. No schema changes or ML changes.

## Design

- **Unique Worker Identity (`WORKER_ID`):** Each worker uses `WORKER_ID` (if set) or generates `<hostname>-<pid>-<8hex>` (max 64 chars).
- **Per-Worker Upsert (`record_heartbeat`):** Uses dialect-native `ON CONFLICT (id) DO UPDATE SET ts = EXCLUDED.ts` (PostgreSQL and SQLite) under advisory lock `heartbeat`, so scaling workers never overwrites sibling rows.
- **Failure Detection (`WORKER_STALE_SECONDS`, default `16s`):** Active workers inspect `worker_health` rows with `ts <= now - WORKER_STALE_SECONDS` and record one `audit` entry (`action='worker_stale'`, `target=<worker_id>`) per stale event window.
- **Recovery Auditing:** When a previously stale worker resumes heartbeating (`now - prev_ts >= WORKER_STALE_SECONDS`), it records `audit` (`action='worker_recovered'`, `target=<worker_id>`).
- **Pruning (`WORKER_PRUNE_SECONDS`, default `300s`):** Crashed worker rows older than the prune threshold are deleted with `audit` (`action='worker_pruned'`).
- **Graceful Shutdown (`SIGTERM`):** Workers delete their own `worker_health` row via `remove_heartbeat()` when exiting cleanly.
- **Health & Dashboard Exposure:**
  - Hosted `/health` stays minimal boolean (`worker: {"ok": bool}`).
  - Non-hosted `/health` exposes `active_workers`, `stale_workers`, `age_seconds` (freshest), and `workers` (up to 20 entries: `id`, `status`, `age_seconds`).
  - `GET /api/dashboard` preserves `worker` (freshest timestamp) and adds `worker_summary: {"active": n, "stale": m}`.

## Limitations

- Single-replica hosted/local deployments show 1 row (`active=1, stale=0`).
- Stale detection runs during another active worker's heartbeat tick; if **all** workers crash simultaneously, `/health?require_worker=true` immediately returns `503` while `worker_stale` audit entries wait until a worker restarts.
- Schema changes, Alembic migrations, and query indexes belong to Task 04B.
