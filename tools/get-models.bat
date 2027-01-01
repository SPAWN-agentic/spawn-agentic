@echo off
REM Double-click wrapper for Windows. Installs the baseline models for every SPAWN app.
setlocal
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0get-models.ps1" %*
set "ERR=%ERRORLEVEL%"
echo.
pause
exit /b %ERR%
