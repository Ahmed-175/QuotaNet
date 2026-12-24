@echo off
REM QuotaNet launcher. Requests UAC elevation once so WinDivert can load its
REM signed kernel driver. No firewall or ICS settings are modified.
cd /d "%~dp0"
".venv\Scripts\python.exe" -m app.main --request-elevation
if errorlevel 1 (
  echo.
  echo QuotaNet failed to start. See logs\quotanet.log for details.
  pause
)
