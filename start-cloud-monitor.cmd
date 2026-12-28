@echo off
cd /d "%~dp0"
echo Open SecureNet Monitoring and click Connect this PC. Press Ctrl+C here to quit.
if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" agent.py --bridge
) else if exist ".python\python.exe" (
  ".python\python.exe" agent.py --bridge
) else (
  python agent.py --bridge
)
