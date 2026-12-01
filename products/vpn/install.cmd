@echo off
rem Double-click to install; run "install.cmd -Uninstall" in a terminal to remove.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" %*
set status=%errorlevel%
if "%~1"=="" pause
exit /b %status%
