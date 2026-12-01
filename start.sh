#!/usr/bin/env bash
# Jalankan Nessus Report (API + web UI).
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p data logs
if [ ! -x venv/bin/python ]; then
  echo "Membuat virtualenv…"
  python3 -m venv venv
  venv/bin/pip install --quiet --upgrade pip
  venv/bin/pip install --quiet -r requirements.txt
fi
PORT="${PORT:-1345}"
HOST="${HOST:-127.0.0.1}"
echo "Nessus Report → http://${HOST}:${PORT}"
exec venv/bin/python -m uvicorn app.main:app --host "$HOST" --port "$PORT" \
  >> logs/app.log 2>&1
