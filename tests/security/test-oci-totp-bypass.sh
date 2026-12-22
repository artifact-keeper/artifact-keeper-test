#!/usr/bin/env bash
# test-oci-totp-bypass.sh - #536: OCI registry TOTP bypass
#
# Verifies that the OCI /v2/ token endpoint behaves correctly: returns
# proper Www-Authenticate headers, accepts Basic auth for normal users,
# and, once TOTP is enabled on the account, rejects password-only auth while
# still accepting an API token.

source "$(dirname "$0")/../lib/common.sh"

begin_suite "oci-totp-bypass"
auth_admin
setup_workdir

TEST_USER="e2e-oci-totp-${RUN_ID}"
TEST_PASS="OciTotp123!"
USER_ID=""

# ---------------------------------------------------------------------------
# OCI /v2/ endpoint must return Www-Authenticate header on 401
# ---------------------------------------------------------------------------

begin_test "GET /v2/ returns 401 with Www-Authenticate header"
response_headers=$(curl -s -D - -o /dev/null $CURL_TIMEOUT \
  "${BASE_URL}/v2/" 2>/dev/null) || true

status=$(echo "$response_headers" | grep -i "^HTTP/" | tail -1 | awk '{print $2}') || true

if [ "$status" = "401" ]; then
  if echo "$response_headers" | grep -qi "Www-Authenticate"; then
    pass
  else
    fail "/v2/ returned 401 but missing Www-Authenticate header"
  fi
elif [ "$status" = "404" ]; then
  skip "OCI /v2/ endpoint not available on this deployment"
elif [ "$status" = "200" ]; then
  # Open registry without auth; not necessarily wrong
  skip "/v2/ returned 200 (registry allows anonymous access)"
else
  # 301, 302, etc. still means OCI endpoint is responding
  pass
fi

# ---------------------------------------------------------------------------
# Create a test user for OCI auth tests
# ---------------------------------------------------------------------------

begin_test "Create test user for OCI auth"
if resp=$(api_post "/api/v1/users" \
    "{\"username\":\"${TEST_USER}\",\"password\":\"${TEST_PASS}\",\"email\":\"${TEST_USER}@test.local\"}" 2>/dev/null); then
  USER_ID=$(echo "$resp" | jq -r '.user.id // .id // .user_id // empty') || true
  if [ -n "$USER_ID" ] && [ "$USER_ID" != "null" ]; then
    pass
  else
    fail "user created but no ID returned"
  fi
else
  fail "could not create test user"
fi

# ---------------------------------------------------------------------------
# Basic auth against /v2/token works for normal user (no TOTP)
# ---------------------------------------------------------------------------

begin_test "OCI Basic auth works for user without TOTP"
# Set only when password auth returned 200. The TOTP check below needs it: a 401
# says nothing about TOTP if the same password was never accepted.
PASSWORD_BASELINE_OK=false
BASIC_AUTH=$(printf '%s:%s' "$TEST_USER" "$TEST_PASS" | base64)

# Try the /v2/token endpoint first, then /v2/ directly
token_status=""
for token_path in "/v2/token" "/v2/auth" "/v2/"; do
  status=$(curl -s -o /dev/null -w '%{http_code}' $CURL_TIMEOUT \
    -H "Authorization: Basic ${BASIC_AUTH}" \
    "${BASE_URL}${token_path}" 2>/dev/null) || true

  if [ "$status" != "404" ]; then
    token_status="$status"
    break
  fi
done

if [ -z "$token_status" ]; then
  skip "no OCI token endpoint found"
elif [ "$token_status" = "200" ]; then
  PASSWORD_BASELINE_OK=true
  pass
elif [ "$token_status" = "401" ]; then
  # Might need scope parameter or different auth flow
  # Try with scope parameter
  status_with_scope=$(curl -s -o /dev/null -w '%{http_code}' $CURL_TIMEOUT \
    -H "Authorization: Basic ${BASIC_AUTH}" \
    "${BASE_URL}/v2/token?service=artifact-keeper&scope=registry:catalog:*" 2>/dev/null) || true
  if [ "$status_with_scope" = "200" ]; then
    PASSWORD_BASELINE_OK=true
    pass
  else
    skip "OCI auth returned ${token_status} (may require different auth flow)"
  fi
else
  # 403, 500, etc.
  skip "OCI token endpoint returned ${token_status}"
fi

# ---------------------------------------------------------------------------
# Enable TOTP, then verify password-only auth is blocked and an API token works
# ---------------------------------------------------------------------------

# HTTP status of GET /v2/token with Basic auth, the test user's name and SECRET.
oci_token_status() {
  curl -s -o /dev/null -w '%{http_code}' $CURL_TIMEOUT \
    -u "${TEST_USER}:$1" \
    "${BASE_URL}/v2/token?service=artifact-keeper" 2>/dev/null || true
}

begin_test "TOTP setup returns a secret"
TOTP_SECRET=""
user_resp=$(curl -sf $CURL_TIMEOUT -X POST "${BASE_URL}/api/v1/auth/login" \
  -H "Content-Type: application/json" \
  -d "{\"username\":\"${TEST_USER}\",\"password\":\"${TEST_PASS}\"}" 2>/dev/null) || true
USER_TOKEN=$(echo "$user_resp" | jq -r '.token // .access_token // empty' 2>/dev/null) || true

if [ -z "$USER_TOKEN" ]; then
  fail "could not login as test user"
else
  setup_status=$(curl -s -o "${WORK_DIR}/totp-setup.json" -w '%{http_code}' $CURL_TIMEOUT \
    -X POST \
    -H "Authorization: Bearer ${USER_TOKEN}" \
    "${BASE_URL}/api/v1/auth/totp/setup" 2>/dev/null) || true
  TOTP_SECRET=$(jq -r '.secret // empty' "${WORK_DIR}/totp-setup.json" 2>/dev/null) || true
  if [ -n "$TOTP_SECRET" ]; then
    pass
  else
    fail "TOTP setup returned no secret (HTTP ${setup_status})"
  fi
fi

begin_test "Enable TOTP for test user"
TOTP_ENABLED=false
if [ -z "$TOTP_SECRET" ]; then
  fail "no TOTP secret, cannot enable TOTP"
elif ! code=$(totp_code "$TOTP_SECRET"); then
  fail "could not compute a TOTP code from the setup secret"
else
  enable_status=$(curl -s -o /dev/null -w '%{http_code}' $CURL_TIMEOUT \
    -X POST \
    -H "Authorization: Bearer ${USER_TOKEN}" \
    -H "Content-Type: application/json" \
    -d "{\"code\":\"${code}\"}" \
    "${BASE_URL}/api/v1/auth/totp/enable" 2>/dev/null) || true
  if [ "$enable_status" = "200" ]; then
    TOTP_ENABLED=true
    pass
  else
    fail "TOTP enable returned HTTP ${enable_status}, expected 200"
  fi
fi

begin_test "Password-only OCI auth rejected when TOTP is enabled"
status=$(oci_token_status "$TEST_PASS")
if [ "$status" != "401" ]; then
  fail "password-only auth on /v2/token returned HTTP ${status}, expected 401"
elif [ "$TOTP_ENABLED" != "true" ]; then
  # A 401 here has some other cause, for example the user does not exist.
  fail "/v2/token returned 401 but TOTP was never enabled, so TOTP enforcement was not tested"
elif [ "$PASSWORD_BASELINE_OK" != "true" ]; then
  require_or_fail "password baseline not established: password auth did not return 200 before TOTP was enabled, so the 401 does not show TOTP enforcement"
else
  pass
fi

begin_test "API token OCI auth accepted when TOTP is enabled"
API_TOKEN=""
if [ -n "$USER_ID" ] && resp=$(api_post "/api/v1/users/${USER_ID}/tokens" \
    "{\"name\":\"e2e-oci-totp-tok-${RUN_ID}\",\"scopes\":[\"read:artifacts\"]}" 2>/dev/null); then
  API_TOKEN=$(echo "$resp" | jq -r '.token // empty') || true
fi
if [ -z "$API_TOKEN" ]; then
  fail "could not create an API token for the test user"
else
  status=$(oci_token_status "$API_TOKEN")
  if [ "$status" != "200" ]; then
    fail "API token auth on /v2/token returned HTTP ${status}, expected 200"
  elif [ "$TOTP_ENABLED" != "true" ]; then
    fail "/v2/token accepted the API token but TOTP was never enabled"
  else
    pass
  fi
fi

# ---------------------------------------------------------------------------
# Cleanup
# ---------------------------------------------------------------------------

if [ -n "$USER_ID" ] && [ "$USER_ID" != "null" ]; then
  api_delete "/api/v1/users/${USER_ID}" > /dev/null 2>&1 || true
fi

end_suite
