# Sentinel IDS — Backup & Recovery Performance Benchmarks (Task 04C)

**Date:** 2026-12-29
**Environment:** Local Windows host, Python `3.14.6`, SQLite `3.50.4` (WAL mode), gzip level 6 + AES-256-GCM 4 MiB chunk encryption (`cryptography 51.0.1`), synthetic 15-table Alembic `0002_indexes` datasets seeded via `benchmark_db.seed_dataset()`.

> **Important:** All SQLite scale measurements below (1k–100k events) are **observed** from real benchmark runs on this Windows host. Live PostgreSQL `17.12` backup/verify/restore timings were also measured against the isolated `sentinel-task04c` demo stack (`56` events, `12` incidents, `29` audit rows, `8.89 MB` DB + `528 KB` model artifact): `pg_dump` + gzip + AES-256-GCM = `0.517 s` (`35.4 KB` DB dump + `525.4 KB` artifacts), deep verification = `0.049 s`–`0.054 s`, isolated `pg_restore` into empty `ids_recovery` = `0.105 s`. Larger PostgreSQL scale benchmarks (10k–100k events) remain pending.

---

## 1. SQLite Backup, Verification & Restore Measurements (Encrypted + Compressed)

| Events | Original DB | Backup Size | Ratio | Backup (s) | Verify Deep (s) | Restore (s) | CPU (s) | Peak Python Mem (MB) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `1,000` | `589.8 KB` (`589,824 B`) | `155.8 KB` (`155,759 B`) | `3.79×` | `0.0605` | `0.0170` | `0.0377` | `0.0469` | `4.54` |
| `10,000` | `3.84 MB` (`3,837,952 B`) | `1.15 MB` (`1,145,329 B`) | `3.35×` | `0.1380` | `0.0755` | `0.2030` | `0.1250` | `5.48` |
| `50,000` | `18.65 MB` (`18,653,184 B`) | `5.56 MB` (`5,556,940 B`) | `3.36×` | `1.0823` | `1.0287` | `2.1529` | `1.0469` | `9.69` |
| `100,000` | `37.49 MB` (`37,486,592 B`) | `11.14 MB` (`11,141,124 B`) | `3.36×` | `1.8974` | `2.1937` | `4.3731` | `1.8281` | `15.02` |

*Notes:*
- `Peak Python Mem` measures `tracemalloc` allocations during `create_backup()`; streaming 4 MiB AES-256-GCM chunks keeps memory bounded at ~15 MB even for a 37.5 MB database.
- `Verify Deep` includes full SHA-256 check, AES-256-GCM decryption, gzip decompression, `PRAGMA integrity_check`, `PRAGMA foreign_key_check`, schema/revision validation, orphan checks, and snapshot digest verification.

---

## 2. Baseline vs. Backup-Active Impact

| Events | Dash p50 Base (ms) | Dash p50 Active (ms) | Dash Max Base (ms) | Dash Max Active (ms) | Ingest Base (eps) | Ingest Active (eps) | Worker Base (jps) | Worker Active (jps) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `1,000` | `0.130` | `0.469` | `1.117` | `1.124` | `1,066.9` | `1,084.1` | `1,066.9` | `1,084.1` |
| `10,000` | `0.314` | `0.734` | `1.349` | `6.038` | `1,235.3` | `784.0` | `1,235.3` | `784.0` |
| `50,000` | `0.370` | `0.932` | `4.155` | `5.886` | `889.5` | `491.4` | `889.5` | `491.4` |
| `100,000` | `5.576` | `4.705` | `7.232` | `7.431` | `784.3` | `526.2` | `784.3` | `526.2` |

*Observations:*
- SQLite `Connection.backup(pages=250, sleep=0.01)` keeps concurrent dashboard queries fast (<8 ms max even at 100,000 events) and allows sustained concurrent WAL ingestion/worker throughput (~491–784 eps/jps at 10k–100k events; ~33–45% transient slowdown during active page copy + gzip + encryption).

---

## 3. Measured Technical Restore Time vs. Operational RTO / RPO

| Metric | Value | Basis / Assumptions |
| --- | --- | --- |
| **Measured SQLite technical restore time (100k events)** | `4.37 s` (restore) + `2.19 s` (verify) ≈ **`6.57 s`** | Local SSD, pre-downloaded archive, valid key available |
| **Estimated operational RTO (local SQLite)** | `15–45 minutes` | Includes incident detection, operator authorization, locating backup & encryption key, isolated validation, session sanitization, cutover, and `/health?require_worker=true` smoke checks |
| **Estimated operational RTO (Docker PostgreSQL)** | `30–90 minutes` | Includes provisioning empty PG volume/DB, re-creating roles/grants, `pg_restore`, `migrate.py validate`, secret rotation if needed, and restart verification (live PG restore time not yet measured here) |
| **RPO (default daily schedule, `BACKUP_INTERVAL_HOURS=24`)** | Up to **`24 hours`** | Logical snapshots only; reduce interval or enable managed PostgreSQL PITR for tighter RPO |
| **RPO (hosted managed PostgreSQL with PITR)** | Provider-dependent (typically minutes) | Managed PITR complements periodic encrypted external logical dumps |
