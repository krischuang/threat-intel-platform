#!/usr/bin/env bash
# Gets real access tokens from Keycloak for the analyst-service and
# admin-service clients, then exercises the GraphQL API: an analyst
# reports a normal event (no incident), then an event from a
# known-malicious test IP (raises a critical incident), tries to
# acknowledge it (denied — analyst isn't admin), and an admin
# acknowledges it successfully.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

TOKEN_URL="http://localhost:8081/realms/threat-intel/protocol/openid-connect/token"
GRAPHQL_URL="http://localhost:8000/graphql"

get_token() {
  local client_id="$1" client_secret="$2"
  curl -sf -X POST "$TOKEN_URL" \
    -d "grant_type=client_credentials" -d "client_id=$client_id" -d "client_secret=$client_secret" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])'
}

gql() {
  local token="$1" query="$2"
  curl -sf -X POST "$GRAPHQL_URL" \
    -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
    -d "$(python3 -c "import json,sys; print(json.dumps({'query': sys.argv[1]}))" "$query")"
}

echo "==> Fetching tokens from Keycloak"
ANALYST_TOKEN=$(get_token analyst-service analyst-service-secret)
ADMIN_TOKEN=$(get_token admin-service admin-service-secret)
echo "    analyst-service and admin-service tokens obtained"

echo "==> Analyst reports a normal event (expect no incident)"
gql "$ANALYST_TOKEN" 'mutation { reportEvent(type: FAILED_LOGIN, sourceIp: "198.51.100.5", target: "ssh-bastion") { event { id } incident { id } } }'
echo

echo "==> Analyst reports an event from a known-malicious test IP (expect a critical incident)"
RESULT=$(gql "$ANALYST_TOKEN" 'mutation { reportEvent(type: WAF_BLOCK, sourceIp: "203.0.113.42", target: "public-api") { event { id } incident { id severity triggeredRules } } }')
echo "$RESULT"
INCIDENT_ID=$(echo "$RESULT" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["reportEvent"]["incident"]["id"])')

echo "==> Analyst attempts to acknowledge the incident (expect a FORBIDDEN error)"
gql "$ANALYST_TOKEN" "mutation { acknowledgeIncident(id: \"$INCIDENT_ID\") { status } }"
echo

echo "==> Admin acknowledges the incident (expect status ACKNOWLEDGED)"
gql "$ADMIN_TOKEN" "mutation { acknowledgeIncident(id: \"$INCIDENT_ID\") { id status } }"
echo

echo "==> Listing incidents as analyst"
gql "$ANALYST_TOKEN" 'query { incidents(limit: 10) { id sourceIp severity status triggeredRules } }'
echo
