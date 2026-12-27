@echo off
cd /d "%~dp0\.."
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" -m supip.client -c config\client.json
) else (
    python -m supip.client -c config\client.json
)
pause

