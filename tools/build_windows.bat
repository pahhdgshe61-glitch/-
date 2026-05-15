@echo off
REM ===========================================================================
REM GlitchHunter — Windows build script
REM
REM Usage (from a Developer PowerShell or cmd.exe at the repo root):
REM     tools\build_windows.bat
REM
REM Produces:
REM     dist\glitchhunter\glitchhunter.exe        (GUI launcher)
REM     dist\glitchhunter\glitchhunter_cli.exe    (CLI launcher with console)
REM
REM Requirements:
REM     - Python 3.10+ on PATH
REM     - Internet access for `pip install`
REM     - At least 1 GB free disk for the build cache
REM ===========================================================================

setlocal enabledelayedexpansion

where python >nul 2>&1
if errorlevel 1 (
    echo [glitchhunter] python is not on PATH. Install Python 3.10+ and retry.
    exit /b 1
)

echo [glitchhunter] creating virtual environment .venv
if not exist .venv (
    python -m venv .venv
)
call .venv\Scripts\activate.bat

echo [glitchhunter] installing build dependencies
python -m pip install --upgrade pip wheel
python -m pip install -e ".[gui,dev]"
python -m pip install pyinstaller>=6.0

echo [glitchhunter] running pyinstaller
python -m PyInstaller glitchhunter.spec --clean --noconfirm
if errorlevel 1 (
    echo [glitchhunter] PyInstaller failed. See above.
    exit /b 1
)

echo.
echo [glitchhunter] DONE. Launchers are in:
echo     dist\glitchhunter\glitchhunter.exe
echo     dist\glitchhunter\glitchhunter_cli.exe
echo.

endlocal
exit /b 0
