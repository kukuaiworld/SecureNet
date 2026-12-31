# Host Telemetry Schema (`host_telemetry_v1`)

Independent from the UNSW-NB15 network-flow ML feature schema. Does not modify ML feature dimensions or retrain models.

## Top-Level Fields

| Field | Type | Description |
| --- | --- | --- |
| `schema_version` | `string` | Fixed `"host_telemetry_v1"` |
| `device_id` | `string` | Hex device identifier (`12`–`64` chars) |
| `ts` | `string` | UTC ISO-8601 observation timestamp |
| `sampling_interval_seconds` | `float \| null` | Monotonic delta since previous sample |
| `cpu` | `object` | Overall/per-core percent, counts, frequency MHz, time distribution |
| `memory` | `object` | RAM/swap bytes, percent, `used_delta_bytes` |
| `disk` | `object` | Capacity bytes, percent, read/write B/s and ops/s |
| `network_io` | `object` | Bytes/packets per sec, errors, drops |
| `network` | `object \| null` | Passive TCP state counts, churn, local/external, unique destination count |
| `process` | `object \| null` | Active/new/terminated/short-lived counts, coarse category stats |
| `system` | `object` | Boot time, uptime seconds, active process count |
| `agent_overhead` | `object` | Agent CPU %, RSS bytes, thread count, `collection_ms` |
| `health` | `object` | Per-component health states |
| `errors` | `list[str]` | Bounded collection error codes (max 16) |
| `data_quality` | `string` | `"complete"` or `"partial"` |
| `source` | `string` | Collector identifier |
| `synthetic` | `bool` | Distinguishes synthetic test fixtures from live data |

## Validation Rules

- Rejects `NaN`, `Infinity`, and `-Infinity` anywhere in the payload.
- Enforces percentage bounds `[0, 100]` and non-negative numeric counters.
- Bounds arrays to 128 elements and serialized JSON to `HOST_MAX_PAYLOAD_BYTES`.
