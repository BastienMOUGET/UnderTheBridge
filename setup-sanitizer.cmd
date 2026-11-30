@echo off
rem Active la pseudonymisation IA sur le service Under The Bridge (double-clic).
net session >nul 2>&1
if errorlevel 1 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%*' -Verb RunAs"
    exit /b
)
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup-sanitizer.ps1" %*
echo.
pause
