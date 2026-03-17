#!/usr/bin/env bash
set -euo pipefail

KEYCLOAK_BASE="http://keycloak.127.0.0.1.nip.io:8080/realms/planka/protocol/openid-connect"
CLIENT_ID="planka"
CLIENT_SECRET="planka-client-secret"
PLANKA_BASE="http://localhost:1337"

# ── Step 1: Request device & user code ────────────────────────────────────────
DEVICE_RESP=$(curl -sf -X POST "${KEYCLOAK_BASE}/auth/device" \
  -d "client_id=${CLIENT_ID}" \
  -d "client_secret=${CLIENT_SECRET}")

DEVICE_CODE=$(echo "$DEVICE_RESP" | jq -r '.device_code')
USER_CODE=$(echo "$DEVICE_RESP"   | jq -r '.user_code')
VERIFY_URL=$(echo "$DEVICE_RESP"  | jq -r '.verification_uri_complete')
INTERVAL=$(echo "$DEVICE_RESP"    | jq -r '.interval')

echo "Open this URL in your browser and log in:"
echo "  ${VERIFY_URL}"
echo ""

# ── Step 2: Poll for the token ─────────────────────────────────────────────────
echo "Waiting for browser approval (polling every ${INTERVAL}s)…"
while true; do
  TOKEN_RESP=$(curl -s -X POST "${KEYCLOAK_BASE}/token" \
    -d "grant_type=urn:ietf:params:oauth:grant-type:device_code" \
    -d "device_code=${DEVICE_CODE}" \
    -d "client_id=${CLIENT_ID}" \
    -d "client_secret=${CLIENT_SECRET}")

  ERROR=$(echo "$TOKEN_RESP" | jq -r '.error // empty')

  if [[ "$ERROR" == "authorization_pending" ]]; then
    sleep "${INTERVAL}"
  elif [[ "$ERROR" == "slow_down" ]]; then
    INTERVAL=$(( INTERVAL + 5 ))
    sleep "${INTERVAL}"
  elif [[ -n "$ERROR" ]]; then
    echo "Error: $(echo "$TOKEN_RESP" | jq -r '.error_description // .error')" >&2
    exit 1
  else
    break
  fi
done

ACCESS_TOKEN=$(echo "$TOKEN_RESP" | jq -r '.access_token')
echo "Token acquired: ${ACCESS_TOKEN}"
echo ""

# ── Step 3: Call Planka /api/users/me ─────────────────────────────────────────
echo "GET ${PLANKA_BASE}/api/users/me"
curl -s "${PLANKA_BASE}/api/users/me" \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" \
  | jq .
