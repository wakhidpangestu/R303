@echo off
REM ============================================================================
REM  R303 - cek status tanpa mengganggu proses yang berjalan.
REM  Read-only: tidak menyalakan / mematikan apa pun.
REM ============================================================================

cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [ERROR] .venv tidak ditemukan.
    pause
    exit /b 1
)

.venv\Scripts\python.exe scripts\status.py

pause
