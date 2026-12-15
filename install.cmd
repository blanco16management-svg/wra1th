@echo off
rem WRAITH from the Command Prompt. The work happens in install.ps1; versions from before the new name still update through this file.
setlocal
if not defined WRAITH_REF set "WRAITH_REF=main"
if not defined WRAITH_REPO set "WRAITH_REPO=blanco16management-svg/wraith"
if "%~1"=="--quiet" set "WRAITH_MODE=update"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$global:LASTEXITCODE=0; [Net.ServicePointManager]::SecurityProtocol = 'Tls12'; irm ('https://raw.githubusercontent.com/' + $env:WRAITH_REPO + '/' + $env:WRAITH_REF + '/install.ps1') | iex; exit $global:LASTEXITCODE"
exit /b %errorlevel%
