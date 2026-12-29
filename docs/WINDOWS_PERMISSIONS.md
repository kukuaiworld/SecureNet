# Windows Event Log Permissions & Diagnostics (Task 05)

**Date:** 2026-12-29
**Policy:** SecureNet **never** automatically modifies Windows permissions, local group membership, Event Log ACLs, registry security settings, audit policies, or group policies.

---

## 1. Canonical Diagnostic Statuses

| Status | Meaning | Healthy Coverage? |
| --- | --- | --- |
| `AVAILABLE` | Channel enabled and readable with recent events | Yes |
| `NO_MATCHING_EVENTS` | Channel enabled and readable; no events matched query window | Yes |
| `ACCESS_DENIED` | Account lacks read access (`UnauthorizedAccessException` / `LogInfoUnavailable`) | No |
| `CHANNEL_DISABLED` | Windows Event Log channel exists but `IsEnabled == False` | No |
| `CHANNEL_UNAVAILABLE` | Channel does not exist on this Windows host | No |
| `DEPENDENCY_MISSING` | `powershell.exe` or required tooling unavailable | No |
| `QUERY_TIMEOUT` | Read-only query exceeded `AGENT_QUERY_TIMEOUT_SECONDS` | No |
| `UNSUPPORTED_PLATFORM` | Running on a non-Windows OS | No |
| `UNKNOWN_ERROR` | Unclassified error during probing/collection | No |

---

## 2. Verified Test Host Status (2026-12-29)

Read-only check via [`diagnose-windows.ps1`](../diagnose-windows.ps1) and [`windows_diagnostics.py`](../windows_diagnostics.py):

- `Event Log Readers` membership: **`False`**
- `Administrators` membership: **`False`**
- `Security`: **`ACCESS_DENIED`** (`LogInfoUnavailable`) — known external permission limitation on this non-elevated account.
- `Microsoft-Windows-Windows Defender/Operational`: **`AVAILABLE`**
- `System`: **`AVAILABLE`**
- `Application`: **`AVAILABLE`**
- Partial monitoring continues cleanly (`3/4` channels, `75%` coverage).

---

## 3. Role-Based Visibility of Permission Guidance

- **`viewer`:** sees channel status badges and coverage only (no `in_event_log_readers`, no `permission_guidance`, no `delivery_history`, no key fingerprints).
- **`analyst`:** sees channel statuses, coverage, and `delivery_history` (no `permission_guidance`).
- **`admin`:** receives `in_event_log_readers` and sanitized `permission_guidance` in `GET /api/devices` and Monitoring.

No real usernames, SIDs, or machine identifiers are returned by `windows_diagnostics.py`, `diagnose-windows.ps1`, or `/api/devices`.

---

## 4. Administrator-Reviewed Guidance (Manual Only)

If an organization approves least-privilege `Security` channel reading for a dedicated collector account, an administrator can review and apply:

```powershell
# Review-only example — requires explicit administrator approval:
Add-LocalGroupMember -Group 'Event Log Readers' -Member '<collector-account>'
```

Sign out and back in (or restart the service) so the new security token takes effect, then re-run `.\diagnose-windows.ps1`.
