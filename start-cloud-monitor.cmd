@echo off
cd /d "%~dp0"
if not defined SENTINEL_URL set "SENTINEL_URL=https://secure-net-blond.vercel.app"
echo Windows event and network monitoring for %SENTINEL_URL%
echo Keep this window open. Sign in as Administrator and allow local network access.
echo Windows activity will sync automatically while the dashboard is open.
echo Optional env vars: BRIDGE_PORT, BRIDGE_TRUSTED_ORIGINS, BRIDGE_RECEIPT_PUBLIC_KEY, BRIDGE_APPROVAL_TTL_SECONDS.
echo Press Ctrl+C here to quit.
if exist ".venv-agent\Scripts\python.exe" (
  ".venv-agent\Scripts\python.exe" backend\agent.py --bridge --auto-connect
) else if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" backend\agent.py --bridge --auto-connect
) else if exist ".python\python.exe" (
  ".python\python.exe" -c "import sys,runpy;sys.path.insert(0,'backend');runpy.run_module('agent',run_name='__main__')" --bridge --auto-connect
) else if exist "models\runner\python.exe" (
  "models\runner\python.exe" backend\agent.py --bridge --auto-connect
) else (
  python backend\agent.py --bridge --auto-connect
)
