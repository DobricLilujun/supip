@echo off
cd /d "%~dp0\.."
python -m supip.client -c config\client.json
pause
