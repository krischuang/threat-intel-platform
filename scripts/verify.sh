#!/usr/bin/env bash
# Read-only health check of every container and the app's /healthz.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

echo "==> Container status"
docker compose ps

echo "==> app /healthz"
curl -sf http://localhost:8000/healthz
echo
