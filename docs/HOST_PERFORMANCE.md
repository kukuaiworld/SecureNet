# Host Monitoring Performance Measurements (Task 06A)

Measured on native Windows (`Python 3.14.6`, `psutil 7.2.2`, 12 logical cores, 264 active processes):

| Metric | Measured Value |
| --- | --- |
| Full sample duration (host + process + network) | `870.0 ms` |
| Serialized `host_telemetry_v1` payload size | `2,637 bytes` (limit: `16,384 bytes`) |
| Agent RSS memory footprint | `26.02 MB` |
| Live CPU utilization during check | `28.5%` |
| Live memory utilization | `70.7%` |
| Live disk utilization | `82.6%` |
| Network throughput (sent / recv) | `61,257.76 B/s` / `16,289.53 B/s` |
| Active TCP (established / listening) | `31` / `41` |
| Component health | All 5 `AVAILABLE` (`data_quality: complete`) |

## Integrated `HostTelemetryRunner` Benchmark (Task 06A.1)

Measured over 4 live cycles on native Windows (`Python 3.14.6`, `psutil 7.2.2`, 2s sample interval, 4s upload interval):

| Metric | Measured Value |
| --- | --- |
| Successful samples / errors | `4` / `0` |
| Emitted snapshots / queued / delivered | `3` / `3` / `3` |
| Oversized events | `0` |
| Per-cycle durations | `3838.18`, `1424.95`, `1301.03`, `1352.64 ms` |
| Average / P95 / Peak duration | `1979.2 ms` / `3838.18 ms` / `3838.18 ms` |
| Serialized payload range | `2,546`–`2,679 bytes` |
| Agent RSS memory footprint | `43.59 MB` |
| Health (`windows_events=ACCESS_DENIED`) | `cpu/memory/disk/network/process: AVAILABLE` (`data_quality: partial`) |

## Per-Component Profiling (Task 06A.2)

Measured on native Windows (`297` active processes, `52–55` TCP connections, `psutil 7.2.2`):

| Component | Warm Steady-State Latency | Notes |
| --- | --- | --- |
| `HostMonitor.sample()` | `16.44–23.70 ms` | CPU, RAM, disk, network I/O, uptime, overhead |
| `NetworkMonitor.sample()` | `3.43–3.88 ms` | TCP state counts, local/external, hashed diversity |
| `build_host_telemetry()` + validation | `0.43–0.64 ms` | Strict schema & forbidden-key validation |
| JSON serialization | `0.08–0.11 ms` | Compact UTF-8 (`~2.6 KB`) |
| `ProcessMonitor.sample()` | `1,547.22–1,732.75 ms` | Dominated by per-process Windows kernel queries (`OpenProcess`/`oneshot`) |

`ProcessMonitor` now caches `psutil.Process` handles keyed by `(pid, create_time_ms)` with `oneshot()`, enabling accurate cross-tick `cpu_percent` aggregation (`1145.7%` across 12 logical cores including idle process time) while bounding cache size to live processes.

## 120-Second Live Monitoring Benchmark (Task 06A.2)

Executed with realistic default intervals (`sample_interval=5s`, `process_interval=10s`, `network_interval=10s`, `upload_interval=15s`):

| Metric | Measured Value |
| --- | --- |
| Actual duration | `120.0 s` |
| Total cycles (`sample_ok` / `sample_err`) | `20` (`20` / `0`) |
| Emitted snapshots / queue pending | `7` / `7` |
| Warm-up cycle latency | `4,710.16 ms` |
| Steady-state average latency | `814.52 ms` |
| Steady-state P50 latency | `23.92 ms` (host-only cycles) |
| Steady-state P95 / Max latency | `1,750.92 ms` / `1,750.99 ms` (process-scan cycles) |
| Agent CPU (avg / peak) | `16.12%` / `97.4%` |
| Agent RSS memory (avg / peak) | `43.58 MB` / `43.66 MB` (`+0.08 MB` drift — flat) |
| Payload size (min / avg / max) | `2,545` / `2,668.8` / `2,692 bytes` |
