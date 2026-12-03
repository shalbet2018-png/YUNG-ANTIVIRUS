@echo off
REM Builds YUNG-AV.exe into the dist\YUNG-AV folder.
cd /d "%~dp0"
if not exist .venv python -m venv .venv
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r requirements.txt pyinstaller
pyinstaller --noconfirm --onedir --noupx --windowed --name YUNG-AV --icon packaging\icon.ico --version-file packaging\version_info.txt --add-data "ui;ui" run.py
echo.
echo Done. Run dist\YUNG-AV\YUNG-AV.exe
pause
