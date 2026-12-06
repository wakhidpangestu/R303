@echo off
REM ============================================================================
REM  R303 - satu klik untuk menjalankan semuanya.
REM
REM  Yang dijalankan:
REM    - dashboard web di http://127.0.0.1:8787  (graf 3D realtime)
REM    - pipeline penemuan kontinu (blocklist Komdigi -> permukaan path -> vault)
REM    - supervisor: otomatis restart kalau proses mati
REM
REM  Tutup jendela ini = sistem berhenti. Biarkan terbuka selama hackathon.
REM ============================================================================

cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [ERROR] .venv tidak ditemukan. Jalankan dulu:
    echo     python -m venv .venv
    echo     .venv\Scripts\python.exe -m pip install -e .
    pause
    exit /b 1
)

echo.
echo  ============================================================
echo   R303 sedang dinyalakan...
echo.
echo   Dashboard : http://127.0.0.1:8787
echo   Hentikan  : tutup jendela ini (atau Ctrl+C)
echo  ============================================================
echo.

.venv\Scripts\python.exe scripts\supervise.py --with-dashboard

echo.
echo  Sistem berhenti. Log ada di data\supervisor.log
pause
