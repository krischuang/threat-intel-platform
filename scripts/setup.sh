#!/usr/bin/env bash
# Starts DynamoDB Local and Keycloak (with the threat-intel realm
# pre-imported), creates the two tables, then builds and starts the app.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

echo "==> Starting DynamoDB Local and Keycloak"
docker compose up -d dynamodb-local keycloak
until [ "$(docker compose ps -q keycloak | xargs docker inspect -f '{{.State.Health.Status}}')" = "healthy" ]; do sleep 2; done

echo "==> Creating DynamoDB tables"
AWS_ENDPOINT_URL=http://localhost:8002 node scripts/create-tables.mjs

echo "==> Building and starting the app"
docker compose up -d --build app

echo "==> Waiting for the app to respond"
until curl -sf http://localhost:8000/healthz >/dev/null; do sleep 1; done

echo "==> Ready."
echo "    App (GraphQL):  http://localhost:8000/graphql"
echo "    Keycloak:       http://localhost:8081 (admin/admin)"
echo "    Try: scripts/demo.sh"
