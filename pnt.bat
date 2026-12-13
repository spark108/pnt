@echo off
chcp 65001 >nul
set "PNT_INSTALLER=%~dp0pnt.ps1"
if not exist "%PNT_INSTALLER%" set "PNT_INSTALLER=%~dp0deploy\pnt.ps1"
if /I "%~1"=="install" if "%~2"=="-r" goto remote
set "PNT_ACTION=%~1"
if "%PNT_ACTION%"=="" set "PNT_ACTION=status"
for %%A in (install repair start stop restart status) do if /I "%PNT_ACTION%"=="%%A" goto management
if not exist "%ProgramData%\PNT\app\pnt.exe" (
  echo PNT is not installed. Run pnt.bat install from an Administrator terminal.
  exit /b 1
)
"%ProgramData%\PNT\app\pnt.exe" %*
exit /b %ERRORLEVEL%

:remote
"%ProgramData%\PNT\app\pnt.exe" %*
exit /b %ERRORLEVEL%

:management
if /I "%PNT_ACTION%"=="install" if /I "%~2"=="--package" goto package
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%PNT_INSTALLER%" -Action "%PNT_ACTION%"
set "PNT_RESULT=%ERRORLEVEL%"
set "PATH=%PATH%;%ProgramData%\PNT\bin"
exit /b %PNT_RESULT%

:package
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%PNT_INSTALLER%" -Action install -ComponentPackage "%~3"
exit /b %ERRORLEVEL%
