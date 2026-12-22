#!/usr/bin/env bash
# test-api-tokens.sh - API token lifecycle E2E test
#
# Tests creating API tokens for a user, listing them, using a token
# for API access, and revoking it. The revoked token must be rejected within
# TOKEN_REVOCATION_TIMEOUT_S seconds (default 15).
#
# Requires: curl, jq
source "$(dirname "$0")/../lib/common.sh"

begin_suite "api-tokens"
auth_admin
setup_workdir

TOKEN_NAME="e2e-apitoken-${RUN_ID}"
TOKEN_REVOCATION_TIMEOUT_S="${TOKEN_REVOCATION_TIMEOUT_S:-15}"
REVOKED_STATUS=""
# Set once the token has authenticated. A token that never worked would also be
# refused after the revoke, so the revocation check fails without it.
TOKEN_WORKED=false

# wait_until predicate: true once the revoked token is refused. Leaves the last
# HTTP status in REVOKED_STATUS for the failure message, which is why the check
# calls wait_until + fail: assert_eventually fixes its message before polling.
revoked_token_rejected() {
  REVOKED_STATUS=$(curl -s -o /dev/null -w '%{http_code}' $CURL_TIMEOUT \
    -H "Authorization: Bearer ${API_TOKEN}" \
    "${BASE_URL}/api/v1/repositories" 2>/dev/null) || true
  [ "$REVOKED_STATUS" = "401" ] || [ "$REVOKED_STATUS" = "403" ]
}

# -------------------------------------------------------------------------
# Create API token
# -------------------------------------------------------------------------

begin_test "Create API token"
if resp=$(api_post "/api/v1/auth/tokens" \
    "{\"name\":\"${TOKEN_NAME}\",\"scopes\":[\"read:artifacts\",\"write:artifacts\"]}" 2>/dev/null); then
  API_TOKEN=$(echo "$resp" | jq -r '.token // .api_key // .key // empty') || true
  TOKEN_ID=$(echo "$resp" | jq -r '.id // .token_id // empty') || true
  if [ -n "$API_TOKEN" ] && [ "$API_TOKEN" != "null" ]; then
    pass
  else
    fail "token created but value not returned"
  fi
else
  skip "API tokens endpoint not available"
fi

# -------------------------------------------------------------------------
# Use token for API access
# -------------------------------------------------------------------------

begin_test "Use API token for authenticated request"
if [ -n "${API_TOKEN:-}" ] && [ "$API_TOKEN" != "null" ]; then
  status=$(curl -s -o /dev/null -w '%{http_code}' $CURL_TIMEOUT \
    -H "Authorization: Bearer ${API_TOKEN}" \
    "${BASE_URL}/api/v1/repositories" 2>/dev/null) || true
  if [ "$status" -ge 200 ] 2>/dev/null && [ "$status" -lt 300 ] 2>/dev/null; then
    TOKEN_WORKED=true
    pass
  else
    fail "API token auth returned ${status}"
  fi
else
  skip "no API token"
fi

# -------------------------------------------------------------------------
# List tokens
# -------------------------------------------------------------------------

begin_test "List API tokens"
if resp=$(api_get "/api/v1/auth/tokens" 2>/dev/null); then
  if assert_contains "$resp" "$TOKEN_NAME"; then
    pass
  fi
else
  skip "token listing not available"
fi

# -------------------------------------------------------------------------
# Revoke token
# -------------------------------------------------------------------------

begin_test "Revoke API token"
if [ -n "${TOKEN_ID:-}" ] && [ "$TOKEN_ID" != "null" ]; then
  if api_delete "/api/v1/auth/tokens/${TOKEN_ID}" > /dev/null 2>&1; then
    pass
  else
    fail "could not revoke token"
  fi
else
  skip "no token ID"
fi

begin_test "Revoked token is rejected"
if [ "$TOKEN_WORKED" = "true" ]; then
  if wait_until "revoked token to be rejected" "$TOKEN_REVOCATION_TIMEOUT_S" revoked_token_rejected; then
    pass
  else
    fail "revoked token not rejected within ${TOKEN_REVOCATION_TIMEOUT_S}s (last HTTP status ${REVOKED_STATUS}, expected 401 or 403)"
  fi
else
  fail "token never authenticated before the revoke, so revocation was not tested"
fi

end_suite
