@echo off
title CipherGateway Enterprise DLP Daemon
cd /d "%~dp0"
echo ========================================================
echo   CIPHERGATEWAY // Zero-Trust Cognitive DLP ^& Vision Guard
echo   Local Edge Gateway: http://127.0.0.1:8000
echo ========================================================
echo.

if not exist "backend\venv\Scripts\python.exe" (
    echo [!] Virtual environment not detected. Creating backend\venv...
    python -m venv backend\venv
    echo [*] Installing backend dependencies from backend\requirements.txt...
    backend\venv\Scripts\python.exe -m pip install -r backend\requirements.txt
) else (
    echo [*] Active Python virtual environment found.
)

echo [*] Launching CipherGateway FastAPI node on http://127.0.0.1:8000...
start "" "http://127.0.0.1:8000/"
backend\venv\Scripts\python.exe -m uvicorn main:app --app-dir backend --host 127.0.0.1 --port 8000
pause
