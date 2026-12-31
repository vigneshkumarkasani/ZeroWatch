@echo off
cd /d "%~dp0"
python tracker.py --open
if errorlevel 1 pause
