@echo off
cd /d "%~dp0"
echo Open SecureNet Monitoring as Administrator and click Pair Device.
echo Copy the fresh single-use approval code printed below when prompted.
echo Optional env vars: BRIDGE_PORT, BRIDGE_TRUSTED_ORIGINS, BRIDGE_RECEIPT_PUBLIC_KEY, BRIDGE_APPROVAL_TTL_SECONDS.
echo Press Ctrl+C here to quit.
if exist ".venv-agent\Scripts\python.exe" (
  ".venv-agent\Scripts\python.exe" backend\agent.py --bridge
) else if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" backend\agent.py --bridge
) else if exist ".python\python.exe" (
  ".python\python.exe" -c "import sys,runpy;sys.path.insert(0,'backend');runpy.run_module('agent',run_name='__main__')" --bridge
) else (
  python backend\agent.py --bridge
)
