#!/usr/bin/env bash
# Start LatticeZero for local development: hybrid-TLS lab, API and web UI.
#
#   scripts/dev.sh            # lab + API + web
#   scripts/dev.sh --no-lab   # skip the TLS lab
#
# First run creates .venv (Python 3.12) and installs apps/api/requirements-dev.txt, and runs
# `npm ci` in apps/web. Needs OpenSSL >= 3.5 on the system (Debian 13, Ubuntu 25.10+, Fedora 42+,
# Homebrew openssl@3.5+). Press Ctrl+C to stop everything.
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT="$(pwd)"
PY="$ROOT/.venv/bin/python"
NO_LAB=0
[[ "${1:-}" == "--no-lab" ]] && NO_LAB=1

if [[ ! -x "$PY" ]]; then
  echo "[dev] Creating .venv and installing API dependencies..."
  "$(command -v python3.12 || command -v python3)" -m venv .venv
  "$PY" -m pip install -r apps/api/requirements-dev.txt
fi
if [[ ! -d apps/web/node_modules ]]; then
  echo "[dev] Installing web dependencies (npm ci)..."
  npm --prefix apps/web ci --no-audit --no-fund
fi

# Stop every child (and their children, e.g. openssl s_server) on exit.
trap 'echo "[dev] Stopping..."; kill 0 2>/dev/null || true' EXIT INT TERM

if [[ $NO_LAB -eq 0 ]]; then
  echo "[dev] Starting TLS lab on 127.0.0.1:8441-8443..."
  "$PY" services/tls-lab/lab.py &
fi

echo "[dev] Starting API on http://127.0.0.1:8000 ..."
"$PY" -m uvicorn latticezero.main:app --app-dir apps/api --host 127.0.0.1 --port 8000 --no-server-header --no-proxy-headers &

for _ in $(seq 1 60); do
  if "$PY" -c "import urllib.request,sys; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=2)" 2>/dev/null; then
    break
  fi
  sleep 0.5
done

echo "[dev] Starting web on http://localhost:3000 ..."
npm --prefix apps/web run dev &

echo "[dev] LatticeZero is starting at http://localhost:3000 - press Ctrl+C to stop."
wait -n
echo "[dev] A process exited; stopping the stack."
