@echo off
rem ZEUS cockpit launcher - double-click to open the app.
rem Prefers a hidden window (pythonw); falls back to python with visible logs.
setlocal
cd /d "%~dp0"

set "PYW="
if exist ".venv\Scripts\pythonw.exe" set "PYW=.venv\Scripts\pythonw.exe"
if not defined PYW if exist "%LOCALAPPDATA%\Programs\Python\Python314\pythonw.exe" set "PYW=%LOCALAPPDATA%\Programs\Python\Python314\pythonw.exe"

if defined PYW (
  start "" "%PYW%" -m zeus
  exit /b 0
)

where py >nul 2>nul && (
  start "" py -3 -m zeus
  exit /b 0
)
where python >nul 2>nul && (
  echo Starting ZEUS... this window closes when the app closes.
  python -m zeus
  exit /b %errorlevel%
)
echo Python 3 with PySide6 was not found.
echo Install Python 3.14, then: pip install PySide6
pause
