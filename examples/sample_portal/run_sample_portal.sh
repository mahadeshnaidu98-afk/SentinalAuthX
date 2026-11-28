#!/usr/bin/env bash
# ==============================================================================
# SentinelAuth X — Sample Protected Application Runner (Meridian Portal)
# ==============================================================================

set -euo pipefail

PORTAL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${PORTAL_DIR}/../.." && pwd)"

echo "=========================================================="
echo "  Starting Meridian University Faculty Portal (Demo App) "
echo "  OAuth 2.0 PKCE Protected Web Portal                     "
echo "=========================================================="

export SENTINEL_API_URL="${SENTINEL_API_URL:-http://localhost:8000}"
export PORTAL_URL="${PORTAL_URL:-http://localhost:8080}"
export CLIENT_ID="${CLIENT_ID:-sentinel_sample_portal}"
export CLIENT_SECRET="${CLIENT_SECRET:-sample_secret_key_123456}"

echo "[*] SentinelAuth API URL : ${SENTINEL_API_URL}"
echo "[*] Portal Listening URL : ${PORTAL_URL}"
echo "[*] Client ID            : ${CLIENT_ID}"

cd "${PROJECT_ROOT}"

if [ -f ".venv/bin/python" ]; then
    PYTHON_BIN=".venv/bin/python"
else
    PYTHON_BIN="python3"
fi

exec "${PYTHON_BIN}" "${PORTAL_DIR}/sample_portal.py"
