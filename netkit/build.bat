@echo off
REM NetKit Build Script for Windows .exe
REM This script creates a standalone Windows executable

echo === NetKit Build Script ===
echo.

REM Check if virtual environment exists
if not exist "venv" (
    echo Creating virtual environment...
    python -m venv venv
)

REM Activate virtual environment
call venv\Scripts\activate.bat

REM Install dependencies
echo Installing dependencies...
python -m pip install --upgrade pip
pip install -r requirements.txt

REM Install PyInstaller
pip install pyinstaller

REM Create the .exe
echo.
echo Building executable...
pyinstaller --onefile --windowed --name NetKit --icon=NONE main.py

echo.
echo Build complete!
echo The executable is in the 'dist' folder: dist\NetKit.exe
echo.
echo You can distribute this .exe file to other Windows users.
pause
