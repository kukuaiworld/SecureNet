# Sentinel IDS — PostgreSQL Benchmarks (Task 04A)

**Date:** 2026-12-29
**Environment:** Docker Desktop `29.6.2` on Windows (WSL2), `postgres:17-alpine` (`17.12`), `api` (`python:3.12-slim`, uvicorn), `worker` (`python:3.12-slim`), isolated project `sentinel-task04a`. All events are synthetic `access`/`login_*` metadata payloads.

---

## 1. Concurrent Ingestion Benchmarks (`POST /api/events` + 1 Worker)

Batches `10`, `50`, and `100` ran against the default API (`RATE_EVENTS_LIMIT=300/60s`). Batches `500` and `1000` ran against an ephemeral API container sharing the same isolated PostgreSQL database with `RATE_EVENTS_LIMIT=5000` solely for bounded measurement.

| Batch (`n`) | Concurrency | Accepted | Dup | Rejected | Processed | Pending | Failed | Ingest Rate | E2E Rate (Total Time) | API P50 (ms) | API P95 (ms) | API P99 (ms) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `10` | `4` | `10` | `0` | `0` | `10` | `0` | `0` | `59.7 ev/s` (`0.17s`) | `12.6 ev/s` (`0.79s`) | `37.27` | `47.11` | `47.11` |
| `50` | `8` | `50` | `0` | `0` | `50` | `0` | `0` | `106.6 ev/s` (`0.47s`) | `43.9 ev/s` (`1.14s`) | `69.54` | `88.24` | `89.69` |
| `100` | `10` | `100` | `0` | `0` | `100` | `0` | `0` | `108.0 ev/s` (`0.93s`) | `65.0 ev/s` (`1.54s`) | `89.14` | `105.82` | `112.82` |
| `500` | `12` | `500` | `0` | `0` | `500` | `0` | `0` | `104.4 ev/s` (`4.79s`) | `84.4 ev/s` (`5.92s`) | `113.04` | `133.22` | `140.12` |
| `1000` | `16` | `1000` | `0` | `0` | `1000` | `0` | `0` | `103.8 ev/s` (`9.64s`) | `85.9 ev/s` (`11.65s`) | `151.00` | `181.91` | `192.85` |

### Container Resource Snapshots (Post-Batch `docker stats --no-stream`)

| Batch (`n`) | `api` CPU / Mem | `db` CPU / Mem | `worker` CPU / Mem |
| ---: | --- | --- | --- |
| `10` | `0.22%` / `139 MiB` | `2.47%` / `43.51 MiB` | `0.67%` / `113 MiB` |
| `50` | `18.79%` / `140 MiB` | `2.67%` / `44.26 MiB` | `0.22%` / `113 MiB` |
| `100` | `0.21%` / `140.2 MiB` | `0.23%` / `45.14 MiB` | `0.36%` / `112.9 MiB` |
| `500` | `0.22%` / `140 MiB` | `0.23%` / `49.15 MiB` | `0.24%` / `113.6 MiB` |
| `1000` | `0.25%` / `139.8 MiB` | `5.81%` / `52.35 MiB` | `0.41%` / `113.8 MiB` |

*(Container memory ceiling reported by Docker Desktop WSL2: `7.611 GiB`. Snapshots are point-in-time post-drain readings, not continuous peak sampling.)*

---

## 2. In-Session PostgreSQL SQL Query Latency (`verify_database.py`)

Measured directly from inside the `api` container over the internal Docker network (10 executions per query, excluding `docker exec` spawn overhead):

| Query | P50 (ms) | P95 (ms) |
| --- | ---: | ---: |
| `SELECT 1` | `0.102` | `0.196` |
| `SELECT COUNT(*) FROM events` | `0.111` | `0.171` |
| `SELECT id, score FROM events WHERE actor = 'probe.none' LIMIT 20` | `0.133` | `0.217` |

*(Note: during the ingestion script, `docker compose exec psql` wall time measured `199.66–219.13 ms` due to container CLI process spawn overhead.)*

---

## 3. Single-Worker vs. Multi-Worker Drain Throughput

Workers were paused while **200 shuffled synthetic events** (`20` distinct actors × `10` events each, `3 login_failed + 1 login_success + 6 access`) were enqueued, then unpaused simultaneously to measure pure drain throughput with real `SKIP LOCKED` and per-`(source, actor)` advisory lock contention:

| Workers | Queued | Remaining | Failed | Drain Time | Throughput | Speedup vs. 1W | Incidents | Duplicate Sessions | Scores (`min\|max\|cnt`) | `worker_health` Rows |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: |
| `1` | `200` | `0` | `0` | `5.54s` | `36.1 ev/s` | `1.0×` | `20` | `0` | `90\|90\|20` | `1` |
| `2` | `200` | `0` | `0` | `1.41s` | `141.4 ev/s` | `3.9×` | `20` | `0` | `90\|90\|20` | `1` |
| `4` | `200` | `0` | `0` | `1.27s` | `158.1 ev/s` | `4.4×` | `20` | `0` | `90\|90\|20` | `1` |

---

## 4. Key Observations & Optimization Opportunities

- **API plateau at ~104–108 ev/s:** Single-process `uvicorn` plateaus cleanly around `104–108 ev/s` as client concurrency grows from `8` → `16` (P50 scales linearly from `69.54ms` to `151.00ms` with zero errors or dropped jobs). Running multiple API replicas behind a load balancer can raise HTTP ingest capacity; PostgreSQL CPU stayed low (`<= 5.81%`).
- **Strong 2-worker scaling, diminishing returns at 4 workers:** Moving from `1` → `2` workers delivered a **`3.9×`** drain speedup (`36.1` → `141.4 ev/s`), while `2` → `4` reached `158.1 ev/s` (`4.4×` vs 1W) as polling overhead, advisory locks on shared actors, and `0.15s` poll-check granularity dominated a `1.27s` burst.
- **Completed in Task 04A.1 / 04B:** individual per-worker heartbeats (`docs/WORKER_RELIABILITY.md`), Alembic schema migrations, 9 query-plan-verified indexes + duplicate drop (`docs/DATABASE_OPTIMIZATION.md`), and 3-role least-privilege database hardening (`docs/DATABASE_MIGRATIONS.md`).
- **Remaining backlog:** `dash_sessions` full-history `GROUP BY session` rollup, optional `jsonb` migration if server-side JSON filtering is added, and continuous peak-CPU sampling / Prometheus metrics.

---

## 5. Task 04B Paired Back-to-Back Index Benchmarks (`0001_baseline` vs. `0002_indexes`)

Measured sequentially back-to-back inside the same run via [`benchmark_db.py`](../benchmark_db.py) (`15` repetitions after warm-up, synthetic dataset with deterministic seed `42`, `ANALYZE` executed after seeding). Note: an earlier non-paired cross-session run showed a ~3.2× host clock drift even on untouched 3–5 row scans (`active_model`, `worker_health`), so only paired back-to-back measurements below are used for before/after comparison.

### SQLite Paired Comparison (`p50` ms)

| Query | 10k Before → After | 50k Before → After | Ratio (50k) |
| --- | ---: | ---: | ---: |
| `dash_audit` | `4.764 → 1.490` | `21.682 → 1.332` | **`16.28×`** |
| `flag_rate_count` | `1.040 → 0.623` | `2.819 → 0.656` | **`4.30×`** |
| `incident_history` | `1.216 → 0.717` | `2.971 → 0.834` | **`3.56×`** |
| `dash_incidents` | `6.165 → 4.992` | `14.280 → 6.408` | **`2.23×`** |
| `worker_claim` | `0.670 → 0.601` | `0.722 → 0.669` | `1.08×` |
| `dash_stream` | `1.810 → 1.833` | `1.933 → 1.728` | `1.12×` |
| `session_detail` | `0.936 → 1.129` | `1.147 → 1.116` | `1.03×` |
| `dash_sensors` | `1.879 → 1.896` | `36.021 → 36.216` | `0.99×` |
| `dash_sessions` | `17.165 → 16.136` | `145.578 → 154.953` | `0.94×` |
| **Write 500 ev (eps)** | `461.1 → 584.8` | `416.9 → 422.5` | ~neutral |
| **DB file size (bytes)** | `3,129,344 → 4,030,464` | `14,528,512 → 18,857,984` | `+29.8%` |

### PostgreSQL `17.12` Paired Comparison (`p50` ms)

| Query | 10k Before → After | 50k Before → After | 100k Before → After | Ratio (100k) |
| --- | ---: | ---: | ---: | ---: |
| `dash_audit` | `0.753 → 0.534` | `6.845 → 0.905` | `9.059 → 0.354` | **`25.59×`** |
| `incident_history` | `0.483 → 0.444` | `2.919 → 1.110` | `2.707 → 0.365` | **`7.42×`** |
| `flag_rate_count` | `0.344 → 0.387` | `0.865 → 0.496` | `2.694 → 0.430` | **`6.27×`** |
| `dash_incidents` | `4.451 → 3.045` | `5.197 → 9.379` *(CPU spike)* | `11.051 → 3.912` | **`2.82×`** |
| `token_cleanup_scan` | `0.311 → 0.391` | `0.297 → 0.502` | `0.570 → 0.269` | `2.12×` |
| `worker_corr` | `0.404 → 0.397` | `0.634 → 1.207` | `0.871 → 0.466` | `1.87×` |
| `worker_claim` | `0.286 → 0.288` | `0.366 → 0.529` | `0.442 → 0.278` | `1.59×` |
| `session_detail` | `0.655 → 0.595` | `0.717 → 1.022` | `1.023 → 0.671` | `1.52×` |
| `dash_sessions` | `6.086 → 2.854` | `14.588 → 20.117` | `32.858 → 28.336` | `1.16×` |
| **Write 500 ev (eps)** | `1149.2 → 1044.1` | `660.8 → 551.1` | `787.8 → 926.3` | ~neutral |
| **Total DB size (bytes)** | `12,821,007 → 14,737,935` | `28,918,287 → 38,494,735` | `49,062,415 → 67,813,903` | `+38.2%` |
| **Index size (bytes)** | `2,162,688 → 4,063,232` | `9,486,336 → 19,062,784` | `18,677,760 → 37,404,672` | `+18.7 MB` |

### PostgreSQL `17.12` Server-Side `EXPLAIN (ANALYZE, BUFFERS)` @ 50k Events

*(Immune to host-to-container client timing variance.)*

| Query | Before Plan / Buffers / Time | After Plan / Buffers / Time |
| --- | --- | --- |
| `dash_audit` | `Seq Scan + top-N heapsort`, `106` buffers, `7.532 ms` | `Index Scan Backward (ix_audit_ts)`, **`4` buffers**, **`0.086 ms`** (`87.6×`) |
| `flag_rate_count` | `Seq Scan (10,000 removed)`, `106` buffers, `0.397 ms` | `Index Scan (ix_audit_ts, 0 removed)`, **`2` buffers**, **`0.012 ms`** (`33.1×`) |
| `dash_incidents` | `Seq Scan + top-N heapsort`, `46` buffers, `2.353 ms` | `Index Scan Backward (ix_incidents_ts)`, **`17` buffers**, **`0.118 ms`** (`19.9×`) |
| `incident_history` | `Seq Scan + Sort`, `106` buffers, `0.853 ms` | `Index/Bitmap + Sort`, **`7` buffers**, **`0.113 ms`** (`7.5×`) |
| `worker_claim` | `Seq Scan + top-N heapsort`, `5` buffers, `0.119 ms` | `Index Scan (ix_jobs_pending_created)`, **`3` buffers**, **`0.026 ms`** (`4.6×`) |
| `dash_sensors` | `ix_events_ts (480 removed)`, `17` buffers, `0.210 ms` | `Index Scan Backward (ix_events_windows_sensors_ts)`, **`15` buffers**, **`0.064 ms`** (`3.3×`) |
| `worker_corr` | `Bitmap Heap Scan + Sort`, `6` buffers, `0.057 ms` | `Index Scan (ix_events_source_actor_ts)`, **`3` buffers**, **`0.040 ms`** (`1.4×`) |
| `session_detail` | `Bitmap + Sort (30 kB)`, `22` buffers, `0.053 ms` | `Bitmap + Sort (30 kB)`, `23` buffers, `0.076 ms` *(dup dropped)* |
| `token_cleanup_scan` | `Seq Scan (250 rows)`, `2` buffers, `0.020 ms` | `Seq Scan (250 rows)`, `2` buffers, `0.020 ms` *(small table)* |
