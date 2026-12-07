@echo off
setlocal
cd /d "%~dp0"
echo [=] build OmeTvTracker.exe (onefile, standalone)
python -m pip install --quiet --disable-pip-version-check pyinstaller
python -m PyInstaller --onefile --clean --noconfirm --name OmeTvTracker ^
  --distpath "%~dp0dist" --workpath "%~dp0build" --specpath "%~dp0build" ^
  ometv_tracker.py
if errorlevel 1 (
  echo [!] build echoue
  exit /b 1
)
echo.
echo [=] OK : %~dp0dist\OmeTvTracker.exe
dir /b "%~dp0dist"
endlocal
