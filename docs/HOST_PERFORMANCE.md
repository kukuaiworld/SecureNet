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
