@echo off
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0"

rem ---------------------------------------------------------------------------
rem  build.bat - construit OmeTvTracker.exe sur n'importe quel PC Windows 10/11
rem
rem  Double-clic suffit. Le script :
rem    1. trouve un Python 3.9+ (py, python, python3, dossiers standards)
rem    2. l'installe via winget s'il manque completement
rem    3. installe pip et PyInstaller si absents
rem    4. compile en un seul .exe (stdlib uniquement)
rem    5. lance le selftest du binaire produit
rem
rem  Options :
rem    --no-install    n'installe rien, echoue proprement si un outil manque
rem    --no-selftest   compile seulement, saute la verification
rem    --no-pause      ne s'arrete pas a la fin (scripts, CI)
rem    --port N        port du selftest (defaut 8802)
rem    --help          affiche cette aide
rem ---------------------------------------------------------------------------

set "APP=OmeTvTracker"
set "SRC=ometv_tracker.py"
set "DO_TEST=1"
set "DO_INSTALL=1"
set "DO_PAUSE=1"
set "TEST_PORT=8802"
set "PY="
set "PYVER="
set "PIVER="
set "DO_HELP=0"

:parse
if "%~1"=="" goto parsed
if /i "%~1"=="--no-selftest" set "DO_TEST=0"
if /i "%~1"=="--no-install"  set "DO_INSTALL=0"
if /i "%~1"=="--no-pause"    set "DO_PAUSE=0"
if /i "%~1"=="--help"        set "DO_HELP=1"
if /i "%~1"=="/?"            set "DO_HELP=1"
if /i "%~1"=="--port" (
  set "TEST_PORT=%~2"
  shift
)
shift
goto parse
:parsed
if "%DO_HELP%"=="1" goto usage

if not exist "%SRC%" (
  echo [!] %SRC% introuvable dans :
  echo     %CD%
  echo     Lance ce script depuis le dossier qui contient %SRC%.
  goto :fail
)

echo [=] build %APP%.exe - un seul fichier, stdlib uniquement
echo.

rem --- 1. trouver un Python utilisable --------------------------------------
call :findpy
if defined PY goto :havepy

if "%DO_INSTALL%"=="0" (
  echo [!] Python introuvable et --no-install demande.
  echo     Installe Python 3.9+ : https://www.python.org/downloads/windows/
  echo     Coche "Add python.exe to PATH" pendant l'installation.
  goto :fail
)

where winget >nul 2>&1
if errorlevel 1 (
  echo [!] Python introuvable et winget absent sur ce PC.
  echo     Installe Python 3.9+ : https://www.python.org/downloads/windows/
  echo     Coche "Add python.exe to PATH", puis relance build.bat.
  goto :fail
)

echo [=] Python absent - installation via winget (une seule fois, ~2 min)...
winget install --id Python.Python.3.12 -e --silent ^
  --accept-package-agreements --accept-source-agreements
echo.
call :findpy
if defined PY goto :havepy

echo [!] Python installe mais cette fenetre ne le voit pas encore.
echo     Ferme cette fenetre, rouvre-la, relance build.bat.
goto :fail

:havepy
%PY% -c "import sys;raise SystemExit(0 if sys.version_info >= (3,9) else 1)" >nul 2>&1
if errorlevel 1 (
  echo [!] Python trop ancien, 3.9 minimum. Version trouvee :
  %PY% --version
  goto :fail
)
rem La version passe par un fichier : une commande commencant par une quote
rem (chemin complet de python.exe) casse le for /f a cause des guillemets.
set "PYVERF=%TEMP%\ometv_pyver_%RANDOM%.txt"
%PY% -c "import sys;print(*sys.version_info[:3], sep='.')" >"%PYVERF%" 2>nul
set /p PYVER=<"%PYVERF%"
del "%PYVERF%" >nul 2>&1
if not defined PYVER set "PYVER=inconnu"
echo [=] python %PYVER%  (%PY%)

rem --- 2. pip puis PyInstaller ----------------------------------------------
%PY% -m pip --version >nul 2>&1
if errorlevel 1 (
  if "%DO_INSTALL%"=="0" (
    echo [!] pip introuvable et --no-install demande.
    goto :fail
  )
  echo [=] pip absent - ensurepip...
  %PY% -m ensurepip --upgrade >nul 2>&1
  %PY% -m pip --version >nul 2>&1
  if errorlevel 1 (
    echo [!] pip toujours absent. Essaie : %PY% -m ensurepip --upgrade
    goto :fail
  )
)

%PY% -m PyInstaller --version >nul 2>&1
if errorlevel 1 (
  if "%DO_INSTALL%"=="0" (
    echo [!] PyInstaller absent et --no-install demande.
    echo     Installe-le : %PY% -m pip install pyinstaller
    goto :fail
  )
  echo [=] PyInstaller absent - installation...
  %PY% -m pip install --quiet --disable-pip-version-check --upgrade pyinstaller
  if errorlevel 1 (
    echo [=] installation globale refusee - tentative --user...
    %PY% -m pip install --quiet --user --disable-pip-version-check --upgrade pyinstaller
  )
  %PY% -m PyInstaller --version >nul 2>&1
  if errorlevel 1 (
    echo [!] PyInstaller n'a pas pu etre installe.
    echo     Essaie : %PY% -m pip install pyinstaller
    goto :fail
  )
)
set "PIVERF=%TEMP%\ometv_piver_%RANDOM%.txt"
%PY% -m PyInstaller --version >"%PIVERF%" 2>nul
set /p PIVER=<"%PIVERF%"
del "%PIVERF%" >nul 2>&1
if not defined PIVER set "PIVER=inconnu"
echo [=] pyinstaller %PIVER%

rem --- 3. build -------------------------------------------------------------
echo [=] compilation...
%PY% -m PyInstaller --onefile --clean --noconfirm --optimize 2 ^
  --exclude-module tkinter --exclude-module unittest --exclude-module pydoc ^
  --exclude-module pydoc_data --exclude-module test --exclude-module lib2to3 ^
  --exclude-module distutils --exclude-module setuptools --exclude-module pip ^
  --exclude-module sqlite3 --exclude-module xmlrpc --exclude-module asyncio ^
  --exclude-module multiprocessing --exclude-module concurrent ^
  --exclude-module xml --exclude-module csv --exclude-module curses ^
  --exclude-module doctest --exclude-module inspect --exclude-module difflib ^
  --exclude-module logging --exclude-module decimal --exclude-module fractions ^
  --name %APP% ^
  --distpath "%~dp0dist" --workpath "%~dp0build" --specpath "%~dp0build" ^
  "%SRC%"
if errorlevel 1 (
  echo [!] build echoue - voir les lignes PyInstaller ci-dessus.
  goto :fail
)

set "EXE=%~dp0dist\%APP%.exe"
if not exist "%EXE%" (
  echo [!] build termine mais %EXE% est absent.
  goto :fail
)
for %%F in ("%EXE%") do set "EXESIZE=%%~zF"
echo.
echo [=] OK : %EXE%
echo     taille : %EXESIZE% octets

rem --- 4. verification du binaire -------------------------------------------
if "%DO_TEST%"=="1" (
  echo [=] selftest du binaire...
  "%EXE%" --selftest --port %TEST_PORT%
  if errorlevel 1 (
    echo [!] selftest ECHEC - le binaire ne doit pas etre distribue tel quel.
    goto :fail
  )
  echo [=] selftest OK
)

echo.
echo [=] pret. Copie dist\%APP%.exe sur n'importe quel PC Windows 10/11 x64 :
echo     ni Python, ni DLL, ni installation.
if "%DO_PAUSE%"=="1" pause
endlocal
exit /b 0

:usage
echo Usage : build.bat [--no-install] [--no-selftest] [--no-pause] [--port N]
echo.
echo   --no-install    n'installe rien, echoue si Python ou PyInstaller manque
echo   --no-selftest   compile seulement
echo   --no-pause      ne s'arrete pas a la fin
echo   --port N        port du selftest (defaut 8802)
if "%DO_PAUSE%"=="1" pause
endlocal
exit /b 0

:fail
echo.
echo [!] build interrompu.
if "%DO_PAUSE%"=="1" pause
endlocal
exit /b 1

rem --- sous-routine : localiser un Python 3.9+ -------------------------------
:findpy
set "PY="
for %%C in (py python python3) do (
  if not defined PY (
    %%C -c "import sys" >nul 2>&1 && set "PY=%%C"
  )
)
if defined PY goto :eof
for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python3*") do (
  if not defined PY if exist "%%D\python.exe" set "PY="%%D\python.exe""
)
if defined PY goto :eof
for /d %%D in ("%ProgramFiles%\Python3*") do (
  if not defined PY if exist "%%D\python.exe" set "PY="%%D\python.exe""
)
if defined PY goto :eof
for /d %%D in ("%ProgramFiles(x86)%\Python3*") do (
  if not defined PY if exist "%%D\python.exe" set "PY="%%D\python.exe""
)
if defined PY goto :eof
for /d %%D in ("C:\Python3*") do (
  if not defined PY if exist "%%D\python.exe" set "PY="%%D\python.exe""
)
goto :eof
