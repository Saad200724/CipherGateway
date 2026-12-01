#!/usr/bin/env bash
echo "========================================================"
echo "  CIPHERGATEWAY // The 'HTTPS for AI' Enterprise Node"
echo "  Zero-Trust Cognitive DLP, PII Masking & Vision Guard"
echo "========================================================"
cd "$(dirname "$0")/backend"

if [ ! -f "venv/bin/python" ]; then
    echo "[!] Virtual environment not detected. Creating venv..."
    python3 -m venv venv
    ./venv/bin/pip install -r requirements.txt
fi

echo "[*] Launching CipherGateway Zero-Latency Edge Daemon on 127.0.0.1:8000..."
xdg-open "http://127.0.0.1:8000/" 2>/dev/null || sensible-browser "http://127.0.0.1:8000/" 2>/dev/null &
./venv/bin/python -m uvicorn main:app --host 0.0.0.0 --port 8000
