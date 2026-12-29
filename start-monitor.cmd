@echo off
cd /d "%~dp0"
docker compose up -d --wait
if errorlevel 1 goto failed
if exist ".venv-agent\Scripts\python.exe" (
  ".venv-agent\Scripts\python.exe" agent.py
  goto end
)
if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" agent.py
  goto end
)
if exist ".python\python.exe" (
  ".python\python.exe" agent.py
  goto end
)
python agent.py
:end
if not errorlevel 1 exit /b
:failed
echo Check Docker Desktop, Python dependencies and whether a collector is already running.
pause
