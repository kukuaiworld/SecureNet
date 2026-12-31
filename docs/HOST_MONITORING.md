# Host Telemetry & Endpoint Resource Monitoring (Task 06A)

## Architecture

The host monitoring engine runs locally inside the Windows agent with zero active scanning and strict privacy guarantees:

- `backend/host_monitor.py` — CPU, memory, disk, network I/O, system uptime, boot time, and agent overhead collector using `psutil` and monotonic clocks.
- `backend/process_monitor.py` — Passive process lifecycle monitor using `(pid, create_time)` to handle PID reuse safely. Uses coarse categories and parent-child category summaries only.
- `backend/network_monitor.py` — Passive TCP/socket metadata monitor reporting aggregate counts, TCP state distributions, local vs external ratios, and hashed destination diversity (no raw remote IPs).
- `backend/host_telemetry.py` — Versioned `host_telemetry_v1` schema, strict finite-value validation, payload size bounds, and environment configuration loader.

## Configuration

| Variable | Default | Range |
| --- | --- | --- |
| `HOST_MONITOR_ENABLED` | `true` | boolean |
| `HOST_SAMPLE_INTERVAL_SECONDS` | `5.0` | `1.0`–`300.0` |
| `HOST_UPLOAD_INTERVAL_SECONDS` | `15.0` | `5.0`–`600.0` (`>= sample_interval`) |
| `HOST_PROCESS_INTERVAL_SECONDS` | `10.0` | `2.0`–`300.0` |
| `HOST_NETWORK_INTERVAL_SECONDS` | `10.0` | `2.0`–`300.0` |
| `HOST_HISTORY_MAX_SAMPLES` | `120` | `2`–`1000` |
| `HOST_MAX_PAYLOAD_BYTES` | `16384` | `1024`–`65536` |

## Queue Priority Protection

`EventQueue.enqueue()` reserves capacity (10% of `max_size`, clamped to `[1, 100]` for queues with `max_size >= 20`) for high-priority Windows security events. Both periodic `snapshot` (`layer=host`) and `flow` (`layer=network`) observations are classified as routine. Before enforcing the routine threshold or maximum queue size, eligible `status='acked'` rows are safely reclaimed. Pending security events and failed rows are never evicted or silently deleted.

## Byte-Aware Batching

`EventQueue.due_batch_bytes()` bounds `GET /samples` responses by both `BRIDGE_MAX_BATCH` and `BRIDGE_MAX_UPLOAD_BYTES` (default `245760`, leaving margin under backend `MAX_BODY_BYTES_WINDOWS=262144`) including serialized `status` envelope overhead. `web/app.jsx` applies matching UTF-8 byte slicing on upload, and `flush_direct()` marks individually oversized events failed (`HTTP 413`) instead of retrying infinitely.

## Privacy & Limitations

- Never collects passwords, tokens, clipboard contents, keystrokes, browser history, screenshots, full command-line arguments, environment variables, or packet contents.
- Unavailable metrics are reported as `None` with typed health states (`AVAILABLE`, `WARMING_UP`, `PARTIAL`, `ACCESS_DENIED`, `UNAVAILABLE`, `STALE`, `COLLECTION_ERROR`), never as zero.
- Sampled polling cannot observe processes or TCP connections that both start and exit completely between consecutive sampling intervals.
