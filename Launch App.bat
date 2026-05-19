@echo off
setlocal
cd /d "%~dp0"

echo.
echo Process ^& Service Trust Security Visualizer
echo -------------------------------------------
echo.

where py >nul 2>nul
if errorlevel 1 (
    echo Python launcher was not found.
    echo Install Python 3 from https://www.python.org/downloads/
    echo During install, check: Add python.exe to PATH
    pause
    exit /b 1
)

echo Installing required Python package...
py -3 -m pip install -r requirements.txt

echo.
echo Launching Python application...
py -3 app.py

pause
