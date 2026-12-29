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
- **Optimization backlog (deferred):**
  - Add indexes on `jobs.created`, `incidents.ts`, `audit.ts`, `models.state`, and `tokens.expires` (via Alembic in a future task).
  - Replace single-row `worker_health` with per-worker heartbeat rows (`id = worker_instance_id`) + stale pruning.
  - Evaluate `jsonb` for `events.context`/`incidents.evidence` if server-side JSON filtering is added.
  - Add continuous peak-CPU sampling / Prometheus metrics when benchmarking larger datasets.
