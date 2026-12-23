@echo off
setlocal
REM Taşınabilir FlowCap Başlatıcı — klasör nereye taşınırsa taşınsın göreli yolla çalışır.
set "APP_DIR=%~dp0"
set "VENV_PYW=%APP_DIR%..\venv\Scripts\pythonw.exe"
set "VENV_PY=%APP_DIR%..\venv\Scripts\python.exe"

if exist "%VENV_PYW%" (
    start "" "%VENV_PYW%" "%APP_DIR%main.py"
    exit /b 0
)
if exist "%VENV_PY%" (
    start "" "%VENV_PY%" "%APP_DIR%main.py"
    exit /b 0
)
where pythonw >nul 2>&1 && (
    start "" pythonw "%APP_DIR%main.py"
    exit /b 0
)
start "" python "%APP_DIR%main.py"
