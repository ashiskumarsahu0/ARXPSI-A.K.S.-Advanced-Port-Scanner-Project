@echo off
setlocal

set "PROJECT_DIR=D:\My Projects\Advance port scanner"
set "PYTHON=%PROJECT_DIR%\venv\Scripts\python.exe"

if not exist "%PYTHON%" (
    echo [ERROR] ARXPSI virtual environment not found.
    echo Expected: %PYTHON%
    exit /b 1
)

cd /d "%PROJECT_DIR%"
"%PYTHON%" "%PROJECT_DIR%\main.py" %*

endlocal