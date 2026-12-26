@echo off
cd /d "%~dp0"
docker compose up -d --wait
if errorlevel 1 goto failed
if not exist ".python\python.exe" goto standard
".python\python.exe" agent.py
goto end
:standard
python agent.py
:end
if not errorlevel 1 exit /b
:failed
echo Check Docker Desktop, Python dependencies and whether a collector is already running.
pause
