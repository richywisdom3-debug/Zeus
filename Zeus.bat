@echo off
rem ZEUS cockpit launcher - double-click to open the app.
rem Runs hidden when pythonw exists and always leaves a record: output goes to
rem %LOCALAPPDATA%\ZEUS\zeus-launch.log and the exit code is reported.
setlocal
cd /d "%~dp0"

set "PYW="
if exist ".venv\Scripts\pythonw.exe" set "PYW=.venv\Scripts\pythonw.exe"
if not defined PYW if exist "%LOCALAPPDATA%\Programs\Python\Python314\pythonw.exe" set "PYW=%LOCALAPPDATA%\Programs\Python\Python314\pythonw.exe"

set "DATADIR=%LOCALAPPDATA%\ZEUS"
if not exist "%DATADIR%" mkdir "%DATADIR%" >nul 2>nul
set "LOG=%DATADIR%\zeus-launch.log"

if defined PYW (
  start "" "%PYW%" -m zeus 1>>"%LOG%" 2>&1
  exit /b 0
)

where py >nul 2>nul && (
  echo Starting ZEUS... this window closes when the app closes.
  py -3 -m zeus
  if errorlevel 1 (
    echo.
    echo ZEUS exited with code %errorlevel%. Logs:
    echo   %LOG%
    echo   %DATADIR%\zeus-app.log
    echo   %DATADIR%\zeus-crash.log
    pause
  )
  exit /b %errorlevel%
)
where python >nul 2>nul && (
  echo Starting ZEUS... this window closes when the app closes.
  python -m zeus
  if errorlevel 1 (
    echo.
    echo ZEUS exited with code %errorlevel%. Logs:
    echo   %DATADIR%\zeus-app.log
    echo   %DATADIR%\zeus-crash.log
    pause
  )
  exit /b %errorlevel%
)
echo Python 3 with PySide6 was not found.
echo Install Python 3.14, then: pip install PySide6
pause
exit /b 1
