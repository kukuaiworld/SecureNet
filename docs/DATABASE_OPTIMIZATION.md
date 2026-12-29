# Sentinel IDS — Database Index & Query Optimization (Task 04B)

**Date:** 2026-12-29
**Baseline Revision:** `0001_baseline` (15 tables) → **Optimized Revision:** `0002_indexes`.

---

## 1. Indexes Implemented (`0002_indexes`)

Every index added in [`migrations/versions/0002_indexes.py`](../migrations/versions/0002_indexes.py) and mirrored in [`db.py`](../db.py) addresses a verified hot-path query:

| Index | Table & Columns | Predicate (Partial) | Target Query | Planner Result (PG 17.12 @ 50k / SQLite @ 10k) |
| --- | --- | --- | --- | --- |
| `ix_jobs_pending_created` | `jobs (created)` | `WHERE attempts < 5` | Worker claim (`ORDER BY created LIMIT 1`) | PG: `Seq Scan + heapsort` → `Index Scan` (`0.119 → 0.026 ms`, `5 → 3` buffers); SQLite: `SCAN jobs USING INDEX` |
| `ix_incidents_ts` | `incidents (ts)` | — | Dashboard newest 500 incidents | PG: `Seq Scan + heapsort` → `Index Scan Backward` (`2.353 → 0.118 ms`, `46 → 17` buffers); SQLite: `SCAN incidents USING INDEX` |
| `ix_audit_ts` | `audit (ts)` | — | Dashboard newest 100 audit rows; PG flag-rate count | PG: `Seq Scan + heapsort` → `Index Scan Backward` (`7.532 → 0.086 ms`, `106 → 4` buffers); SQLite: `SCAN audit USING INDEX` |
| `ix_audit_target_ts` | `audit (target, ts)` | — | Incident detail audit history | PG: `106 → 7` buffers (`0.853 → 0.113 ms`); SQLite: `SEARCH audit USING INDEX` (no temp B-tree) |
| `ix_audit_action_ts` | `audit (action, ts)` | — | Flag cap / login failure / stale worker lookups | SQLite: `SEARCH audit USING INDEX` (`4.30×` faster @ 50k); PG chose `ix_audit_ts` for the tight 60s window (`106 → 2` buffers, `0.397 → 0.012 ms`) |
| `ix_tokens_expires` | `tokens (expires)` | — | Expired session cleanup on login | SQLite: `SEARCH tokens USING INDEX`; PG rationally `Seq Scan`s a 250-row table (`2` buffers, `0.020 ms`), protecting larger backlogs |
| `ix_events_source_actor_ts` | `events (source, actor, ts, external)` | — | Worker correlation window + view cooldown | PG: `Bitmap Heap Scan + Sort` → `Index Scan` (`6 → 3` buffers, `0.057 → 0.040 ms`, zero sort); SQLite: `SEARCH events USING INDEX` |
| `ix_events_windows_sensors_ts` | `events (ts)` | `WHERE source = 'windows' AND kind IN ('flow', 'snapshot')` | Dashboard latest 20 Windows sensor rows | PG: `cost 696.24 → 2.92`, `480 → 0` rows removed (`0.210 → 0.064 ms`); SQLite recognizes predicate (`INDEXED BY` verified, zero temp B-tree) though ties cost `109` vs `sqlite_autoindex_events_2` at 1k–10k |
| `ix_events_session_ts_ext` | `events (session, ts, external)` | — | Session detail (`ORDER BY ts DESC, external DESC`) | Replaces single-column `ix_events_session` (eliminates duplicate index & SQLite temp B-tree sort); PG @ 100k p50 `1.023 → 0.671 ms` (`1.52×`) |

---

## 2. Rejected Indexes & Reasons

| Candidate Index | Decision | Evidence / Reason |
| --- | --- | --- |
| `ix_models_state` (`models.state`) | **Rejected** | Tiny registry table (typically `1–20` rows; 5 rows in benchmark = `1` buffer hit, `0.008 ms`). Index overhead exceeds benefit. |
| `ix_worker_health_ts` (`worker_health.ts`) | **Rejected** | One row per active worker replica (typically `1–4` rows; `1` buffer hit, `0.009 ms`). |
| `ix_incidents_status_ts` (`incidents(status, ts)`) | **Rejected** | No application SQL query filters `incidents` by `status`; dashboard always fetches newest `500` ordered by `ts DESC` (covered by `ix_incidents_ts`). |
| `ix_delivery_receipts_device_ts` | **Rejected** | Existing `ix_delivery_receipts_device_id` and `ix_delivery_receipts_ts` already cover the bounded `LIMIT 50` lookup on a small metadata table. |
| Keeping `ix_events_session` alongside `ix_events_session_ts_ext` | **Dropped** | Leftmost prefix `(session)` of `ix_events_session_ts_ext` completely subsumes `ix_events_session`, eliminating redundant write/storage cost. |

---

## 3. Application Query & Connection Optimizations

1. **Combined `jobs` count scan in `GET /api/dashboard` ([`api.py`](../api.py)):**
   - Replaced two separate `SELECT COUNT(*) FROM jobs WHERE ...` queries (`pending` and `failed`) with a single aggregated scan using `SUM(CASE WHEN attempts < 5 THEN 1 ELSE 0 END)` and `SUM(CASE WHEN attempts >= 5 THEN 1 ELSE 0 END)`.
   - Verified deterministically via SQLAlchemy `before_cursor_execute` in [`test_database_performance.py`](../test_database_performance.py) (`1` `FROM jobs` query per dashboard request).
2. **Single-connection `GET /api/admin/db-health` ([`api.py`](../api.py)):**
   - Reuses the already-open SQLAlchemy connection for `get_current_revision(c)`, `get_head_revision()`, and `get_pending_revisions(c)` instead of opening a nested second pool checkout via `status_info(c.engine)`.
3. **Cached schema revision check on `GET /health` ([`api.py`](../api.py)):**
   - Caches `alembic_version` comparison for `15s` (`SCHEMA_CACHE_TTL`) with a thread lock so frequent container/LB probes do not repeatedly inspect Alembic state.
4. **Defensive revision-walk bug fixed in [`migrate.py`](../migrate.py):**
   - `get_pending_revisions()` fixed `sd.walk_revisions(current, "head")` argument order and filtered out the inclusive `current` base revision so pending migrations report accurately (e.g. `["0002_indexes"]` when at `0001_baseline`).

---

## 4. Known Unindexed Query Remaining

- `dash_sessions` (`SELECT session, min(ts), max(ts), count(*), max(score) FROM events WHERE session IS NOT NULL GROUP BY session ORDER BY max(ts) DESC LIMIT 100`) still aggregates across all non-null sessions in `events` (`~15–33 ms` @ 50k–100k PG; `~155 ms` @ 50k SQLite). Solving this requires either a materialized/maintained `sessions` summary table or time-bounding the window, which would alter historical semantics and is deferred to a future task.
