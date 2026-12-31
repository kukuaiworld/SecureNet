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
