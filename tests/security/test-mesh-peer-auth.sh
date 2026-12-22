#!/usr/bin/env bash
# test-mesh-peer-auth.sh - T2-19: Mesh peer authentication enforcement
#
# Verifies that the mesh peer registration and sync endpoints reject requests
# with invalid or missing API keys/tokens.
#
# Contract (backend source): every /api/v1/peers route sits behind
# auth_middleware, which answers 401 for a missing or invalid credential before
# the request body is read. Each endpoint is first called as admin, so a 401
# below cannot come from a route that is broken for everybody.

source "$(dirname "$0")/../lib/common.sh"

begin_suite "mesh-peer-auth"
auth_admin
setup_workdir

# No peer has this id. The sync route marks a matching row and nothing else, so
# calling it as admin changes no state.
ABSENT_PEER_ID="00000000-0000-4000-8000-000000000000"
SYNC_PATH="/api/v1/peers/${ABSENT_PEER_ID}/sync"

# peer_request METHOD PATH [CURL_ARGS...]: prints the HTTP status.
peer_request() {
  local method="$1" path="$2"
  shift 2
  curl -s -o /dev/null -w '%{http_code}' "${CURL_TIMEOUT_ARGS[@]}" \
    -X "$method" "$@" "${BASE_URL}${path}" || true
}

# announce_body NAME: a complete, valid announcement.
announce_body() {
  printf '{"peer_id":"%s","name":"%s-%s","endpoint_url":"https://%s.example.com:8080","api_key":"%s"}' \
    "$ABSENT_PEER_ID" "$1" "$RUN_ID" "$1" "unused-${RUN_ID}"
}

assert_unauthorized() {
  local what="$1" status="$2"
  if [ "$status" = "401" ]; then
    pass
  else
    fail "expected 401 for ${what}, got HTTP ${status}"
  fi
}

# ---------------------------------------------------------------------------
# Positive controls
# ---------------------------------------------------------------------------

begin_test "Admin can list peers"
status=$(peer_request GET "/api/v1/peers" -H "$(auth_header)")
if [ "$status" = "200" ]; then
  pass
else
  fail "expected 200 listing peers as admin, got HTTP ${status}"
fi

begin_test "Admin reaches the announce endpoint"
# An incomplete body: past authentication it is refused as malformed, so no
# peer is registered.
status=$(peer_request POST "/api/v1/peers/announce" \
  -H "$(auth_header)" -H "Content-Type: application/json" -d '{}')
if [ "$status" = "400" ] || [ "$status" = "422" ]; then
  pass
else
  fail "expected 400/422 for an incomplete announcement as admin, got HTTP ${status}"
fi

begin_test "Admin reaches the sync endpoint"
status=$(peer_request POST "$SYNC_PATH" -H "$(auth_header)")
if [ "$status" = "200" ] || [ "$status" = "404" ]; then
  pass
else
  fail "expected 200/404 syncing an absent peer as admin, got HTTP ${status}"
fi

# ---------------------------------------------------------------------------
# Peer registration
# ---------------------------------------------------------------------------

begin_test "Peer registration with wrong API key rejected"
status=$(peer_request POST "/api/v1/peers/announce" \
  -H "Content-Type: application/json" \
  -H "X-API-Key: wrong-api-key-${RUN_ID}" \
  -d "$(announce_body evil-peer)")
assert_unauthorized "peer registration with a wrong API key" "$status"

begin_test "Peer registration with no API key rejected"
status=$(peer_request POST "/api/v1/peers/announce" \
  -H "Content-Type: application/json" \
  -d "$(announce_body nokey-peer)")
assert_unauthorized "peer registration with no API key" "$status"

# ---------------------------------------------------------------------------
# Sync API
# ---------------------------------------------------------------------------

begin_test "Sync API with wrong bearer token rejected"
status=$(peer_request POST "$SYNC_PATH" -H "Authorization: Bearer wrong-token-${RUN_ID}")
assert_unauthorized "peer sync with a wrong bearer token" "$status"

begin_test "Sync API with no auth rejected"
status=$(peer_request POST "$SYNC_PATH")
assert_unauthorized "peer sync with no credential" "$status"

end_suite
