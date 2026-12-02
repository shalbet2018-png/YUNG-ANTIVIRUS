@echo off
REM Runs YUNG-AV straight from the source code (no build needed).
cd /d "%~dp0"
if not exist .venv python -m venv .venv
call .venv\Scripts\activate.bat
pip install -q -r requirements.txt
python run.py %*
