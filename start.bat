@echo off
REM QuotaNet launcher. Requests UAC elevation once so WinDivert can load its
REM signed kernel driver. No firewall, ICS, or adapter settings are modified.
cd /d "%~dp0"
set "QUOTANET_PY=%~dp0.venv\Scripts\python.exe"
if not exist "%QUOTANET_PY%" (
  echo [QuotaNet] ERROR: Virtual environment Python not found: "%QUOTANET_PY%"
  echo Create it with: python -m venv .venv ^&^& .venv\Scripts\python.exe -m pip install -r requirements.txt
  pause
  exit /b 1
)
"%QUOTANET_PY%" -m app.launcher %*
set "QUOTANET_RC=%ERRORLEVEL%"
if not "%QUOTANET_RC%"=="0" (
  echo.
  echo [QuotaNet] Startup failed ^(exit code %QUOTANET_RC%^). See logs\quotanet.log for details.
  echo Press any key to close this window...
  pause >nul
)
exit /b %QUOTANET_RC%
