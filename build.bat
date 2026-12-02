@echo off
REM Builds YUNG-AV.exe into the dist\YUNG-AV folder.
cd /d "%~dp0"
if not exist .venv python -m venv .venv
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r requirements.txt pyinstaller
pyinstaller --noconfirm --onefile --windowed --name YUNG-AV --icon packaging\icon.ico --add-data "ui;ui" run.py
echo.
echo Done. Run dist\YUNG-AV.exe
pause
