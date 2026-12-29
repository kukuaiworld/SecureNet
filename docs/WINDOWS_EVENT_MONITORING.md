# Windows Event Log Monitoring (Task 05)

**Date:** 2026-12-29
**Modules:** [`windows_events.py`](../windows_events.py), [`windows_diagnostics.py`](../windows_diagnostics.py), [`agent.py`](../agent.py), [`detector.py`](../detector.py), [`diagnose-windows.ps1`](../diagnose-windows.ps1).

---

## 1. Monitored Channels & Event Catalog (22 Event IDs)

| Channel Key | Windows Log Name | Event IDs & Normalized Mapping |
| --- | --- | --- |
| `security` | `Security` | `4624` (`login_success`, `authentication`), `4625` (`login_failed`, `authentication`), `4648` (`login_success`, `authentication`), `4672` (`privilege_change`, `privilege`), `4688` (`access`, `process`), `4720` (`privilege_change`, `account`), `4726` (`privilege_change`, `account`), `4728` (`privilege_change`, `account`), `4732` (`privilege_change`, `account`), `4740` (`login_failed`, `account`), `1102` (`privilege_change`, `audit`) |
| `defender` | `Microsoft-Windows-Windows Defender/Operational` | `1116` (`defender_alert`, `defender`), `1117` (`defender_alert`, `defender`), `5001` (`defender_alert`, `defender`), `5007` (`defender_alert`, `defender`) |
| `system` | `System` | `7045` (`privilege_change`, `system`), `6005` (`snapshot`, `system`), `6006` (`snapshot`, `system`), `6008` (`snapshot`, `system`) |
| `application` | `Application` | `1000` (`access`, `application`), `1002` (`access`, `application`), `11707` (`access`, `application`) |

---

## 2. Privacy, Normalization & Reliability Controls

- **Zero secrets collected:** passwords, raw command lines, authentication tokens, raw XML, and SIDs (`commandline`, `password`, `token`, `credential`, `xml`, `subjectusersid`, `targetusersid`) are explicitly stripped before normalization.
- **Actor privacy:** `anonymize_actor()` hashes any local user identifier into deterministic `win.<12-hex>`; normalized envelope events emit `actor = host.<device_id>` so raw Windows usernames never leave the host.
- **Stable external IDs & deduplication:** `build_external_id()` generates bounded deterministic IDs (`{syn-}{device}-{ch3}-{event_id}-{record_id}-{ts_ms}`), preventing duplicates across retries and restarts.
- **UTC timestamps:** all normalized events emit timezone-aware UTC ISO-8601 strings.
- **Independent per-channel checkpoints & log rotation recovery:** each channel tracks its own `RecordId` in SQLite `checkpoints`. When log rotation or clearing resets `end < start`, collection resets `start = 0` safely. On queue overflow, the checkpoint does **not** advance so events are not silently lost.
- **Routine noise filtering:** `is_routine_noise()` skips background `SYSTEM`/`LOCAL SERVICE`/`NETWORK SERVICE`/machine-account `$` chatter on `4624`/`4672`/`4688` while keeping all high-signal IDs (`4625`, `4720`, `4726`, `4728`, `4732`, `4740`, `1102`, `1116`, `1117`, `5001`, `5007`, `7045`, `6005`, `6006`, `6008`, `1000`, `1002`, `11707`).
- **Synthetic event isolation:** events tagged `context.synthetic = true` render with a **Synthetic** badge in Events/Incidents/Drawer and are excluded from ML training `labels` upon analyst/admin verification (audit records `[synthetic; excluded from training]`).

---

## 3. Defensive Detection Rules (`detector.py`)

Existing Isolation Forest models, `KEYS`, and training flows are unchanged. Additional Windows rule signals:

| Event ID / Sequence | Signal Title | Base Score |
| --- | --- | ---: |
| `1102` | Windows security audit log cleared | `96` |
| `5001` | Windows Defender protection disabled | `94` |
| `1116` | Windows Defender detection | `98` |
| `1117` | Windows Defender threat remediation | `85` |
| `5007` | Windows Defender configuration changed | `70` |
| `4740` | Windows account lockout detected | `78` |
| `4720` / `4726` | Windows local account created / deleted | `75` / `78` |
| `4728` / `4732` | Windows group membership changed | `80` |
| `7045` | Windows service installed | `72` |
| `4672` (`>= 5` in 300s) | Repeated Windows privilege assignments | `76` |
| `4625` (`>= 5` in 300s) | Repeated host authentication failures | `85` |
| `4625` (`>= 3`) → `4624` | Failed attempts followed by access | `90` |

Single ordinary `4624`, `4672`, `4688`, `6005`, `6006`, `1000`, `1002`, and `11707` events produce **no** alert signal.

---

## 4. Telemetry Merging & DB Fallback (`api.py`)

- `POST /api/windows` validates optional `channel_status`, `in_event_log_readers`, `last_collection_ts`, and `collected_events` using `DeviceTelemetry.model_fields_set`. Minimal updates (e.g., `{"pending_count": 1}`) preserve previously reported channel statuses without overwriting them with defaults.
- Per-device telemetry cache is strictly keyed by `device_id` (zero cross-device leakage).
- On cache miss (API restart or multi-replica deployment), `GET /api/devices` reconstructs `channel_status`, `monitoring_coverage`, `last_collection_ts`, and `collected_events` from the device's latest `snapshot` event in SQLite/PostgreSQL.

---

## 5. Configuration Variables

| Variable | Default | Range / Notes |
| --- | --- | --- |
| `AGENT_POLL_INTERVAL_SECONDS` | `15.0` | `5.0..300.0` |
| `AGENT_EVENT_BATCH_SIZE` | `100` | `1..100` events per channel poll |
| `AGENT_QUERY_TIMEOUT_SECONDS` | `10.0` | `1.0..30.0` PowerShell query timeout |
