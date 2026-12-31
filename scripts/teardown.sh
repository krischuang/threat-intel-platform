#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

echo "==> Tearing down containers and volumes"
docker compose down -v
echo "==> Done"
