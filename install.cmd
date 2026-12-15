@echo off
rem WRA1TH from the Command Prompt. The work happens in install.ps1; versions from before the new name still update through this file.
setlocal
if not defined WRA1TH_REF set "WRA1TH_REF=main"
if not defined WRA1TH_REPO set "WRA1TH_REPO=blanco16management-svg/wra1th"
if "%~1"=="--quiet" set "WRA1TH_MODE=update"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$global:LASTEXITCODE=0; [Net.ServicePointManager]::SecurityProtocol = 'Tls12'; irm ('https://raw.githubusercontent.com/' + $env:WRA1TH_REPO + '/' + $env:WRA1TH_REF + '/install.ps1') | iex; exit $global:LASTEXITCODE"
exit /b %errorlevel%
