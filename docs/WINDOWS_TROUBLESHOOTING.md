# Windows Monitoring Troubleshooting (Task 05)

## 1. Run Read-Only Diagnostics

```powershell
pwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\diagnose-windows.ps1
```

Checks Python executable selection (`.venv-agent` → `.venv` → `.python` → `python`), `psutil`/`httpx`/`cryptography`, `Event Log Readers` / `Administrators` membership (booleans only), and read-only accessibility of all 4 Event Log channels without printing usernames, SIDs, or event payloads.

## 2. Common Issues

| Symptom | Cause | Resolution |
| --- | --- | --- |
| `Security: ACCESS_DENIED` | Account is not in `Event Log Readers` or blocked by ACL/GPO | Partial monitoring continues on Defender/System/Application. See [`WINDOWS_PERMISSIONS.md`](WINDOWS_PERMISSIONS.md) for admin-reviewed guidance. |
| `[DEPENDENCY_MISSING] cryptography` | System Python lacks `cryptography` | Use `.venv` or `.venv-agent` with `requirements-agent.txt` installed (`psutil`, `httpx`, `cryptography`). |
| `QUERY_TIMEOUT` | Large log or slow disk | Increase `AGENT_QUERY_TIMEOUT_SECONDS` (up to `30`) or reduce `AGENT_EVENT_BATCH_SIZE`. |
| `Queue overflow` | Backend unreachable longer than `AGENT_QUEUE_MAX` | Restore backend/bridge connectivity; checkpoints do **not** advance during overflow so events remain preserved for retry. |
| Bridge unreachable | `start-cloud-monitor.cmd` stopped, port mismatch, or browser Local Network Access denied | Confirm `BRIDGE_PORT` matches backend/frontend/agent, verify `BRIDGE_TRUSTED_ORIGINS` contains the exact origin, and allow Local Network Access in Chrome/Edge site settings. |
| Synthetic events missing from training labels | Intended isolation | Events/incidents with `synthetic: true` are never written into `labels` and display a **Synthetic** badge. |
