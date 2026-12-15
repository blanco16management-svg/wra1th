@echo off
rem Installs Forensic on Windows: no administrator rights needed. Adds the command "forensic".
setlocal EnableExtensions DisableDelayedExpansion
set "REPO=blanco16management-svg/forensic"
set "DIR=%LOCALAPPDATA%\forensic"
set "APPS=%LOCALAPPDATA%\Microsoft\WindowsApps"
if not exist "%DIR%" mkdir "%DIR%"
echo   Getting Forensic...
curl -fsSL "https://codeload.github.com/%REPO%/zip/refs/heads/main" -o "%DIR%\app.zip" || goto failed
if exist "%DIR%\new" rmdir /s /q "%DIR%\new"
mkdir "%DIR%\new"
tar -xf "%DIR%\app.zip" -C "%DIR%\new" --strip-components=1 || goto failed
if not exist "%DIR%\new\forensic.py" goto failed
echo yes> "%DIR%\new\.installed"
if exist "%DIR%\app" rmdir /s /q "%DIR%\app"
move "%DIR%\new" "%DIR%\app" >nul || goto failed
del "%DIR%\app.zip"

set "PY=%DIR%\python\tools\python.exe"
if exist "%PY%" goto havepython
if defined FORENSIC_OWN_PYTHON goto getpython
for /f "delims=" %%P in ('py -3 -c "import sys;print(sys.executable if sys.version_info>=(3,9) else '')" 2^>nul') do set "PY=%%P"
if exist "%PY%" goto havepython
for /f "delims=" %%P in ('python -c "import sys;print(sys.executable if sys.version_info>=(3,9) else '')" 2^>nul') do set "PY=%%P"
if exist "%PY%" goto havepython
:getpython
echo   Getting Python, about 15 MB...
set "PY=%DIR%\python\tools\python.exe"
curl -fsSL "https://www.nuget.org/api/v2/package/python/3.12.10" -o "%DIR%\python.zip" || goto failed
if not exist "%DIR%\python" mkdir "%DIR%\python"
tar -xf "%DIR%\python.zip" -C "%DIR%\python" || goto failed
del "%DIR%\python.zip"
if not exist "%PY%" goto failed
:havepython

if not exist "%APPS%" mkdir "%APPS%"
> "%DIR%\shim.txt" echo @"%PY%" -X utf8 "%DIR%\app\forensic.py" %%*
fc /b "%DIR%\shim.txt" "%APPS%\forensic.cmd" >nul 2>nul || copy /y "%DIR%\shim.txt" "%APPS%\forensic.cmd" >nul
del "%DIR%\shim.txt"
echo ;%PATH%; | find /i ";%APPS%;" >nul || powershell -NoProfile -Command "$p=[Environment]::GetEnvironmentVariable('Path','User'); if(-not (($p -split ';') -contains $env:APPS)){[Environment]::SetEnvironmentVariable('Path',($p.TrimEnd(';')+';'+$env:APPS),'User')}"
echo   Done. From now on, just type:  forensic
if "%~1"=="--quiet" exit /b 0
"%PY%" -X utf8 "%DIR%\app\forensic.py"
exit /b 0

:failed
echo   That didn't work. Check the internet connection and try again.
exit /b 1
