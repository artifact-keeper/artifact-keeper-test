#!/usr/bin/env bash
# test-download-ticket-lifecycle.sh - Download ticket creation & shape (Epic 11.9, #76)
#
# POST /api/v1/auth/ticket mints a short-lived (30s), single-use token meant to
# be passed as ?ticket= on endpoints that cannot use Authorization headers
# (e.g. <a> downloads, EventSource SSE).
#
# auth_config_service::validate_download_ticket implements single-use via
# DELETE ... RETURNING (the second call gets nothing back), and expiry via
# `expires_at > NOW()`.
#
# Verifies:
#   1. Authenticated POST /auth/ticket returns 200 with a non-empty `ticket`
#      and a numeric `expires_in` of at most 60 seconds
#   2. Unauthenticated POST is rejected with 401
#   3. The ticket value differs across calls (uniqueness)
#   4. A ticket downloads a private artifact once, and only once
#   5. A ticket that was never used is refused after its lifetime
#
# The sections that redeem a ticket (4 and 5) are gated on the
# download_ticket_consumer feature: redemption does not work before 1.11.0, so
# an older backend skips them. From 1.11.0 on they pass or fail.
#
# Requires: curl, jq
source "$(dirname "$0")/../lib/common.sh"

begin_suite "auth-download-ticket"
auth_admin
setup_workdir

TICKET=""
TICKET_2=""

# -------------------------------------------------------------------------
# Create a ticket (authenticated)
# -------------------------------------------------------------------------

begin_test "POST /auth/ticket returns ticket + expires_in"
resp=$(curl -sf $CURL_TIMEOUT -X POST \
  -H "$(auth_header)" \
  -H "Content-Type: application/json" \
  -d '{"purpose":"download","resource_path":"/api/v1/repositories"}' \
  "${BASE_URL}/api/v1/auth/ticket" 2>/dev/null) || true

if [ -z "$resp" ]; then
  fail "ticket endpoint returned empty body"
else
  TICKET=$(echo "$resp" | jq -r '.ticket // empty')
  EXPIRES_IN=$(echo "$resp" | jq -r '.expires_in // empty')
  if [ -z "$TICKET" ] || [ "$TICKET" = "null" ]; then
    fail "response missing ticket field: ${resp:0:200}"
  elif ! [[ "$EXPIRES_IN" =~ ^[0-9]+$ ]]; then
    fail "response missing or non-numeric expires_in: '${EXPIRES_IN}'"
  elif [ "$EXPIRES_IN" -gt 60 ]; then
    # Documented in auth.rs:519 as 30s; allow up to 60 to absorb future bumps.
    fail "expires_in (${EXPIRES_IN}s) is unexpectedly large; download tickets are short-lived"
  else
    pass
  fi
fi

# -------------------------------------------------------------------------
# Ticket length sanity (auth_config_service builds it from two hex UUIDs)
# -------------------------------------------------------------------------

begin_test "Ticket value has expected entropy"
if [ -z "${TICKET:-}" ]; then
  skip "no ticket from previous step"
else
  ticket_len=${#TICKET}
  # Two stripped UUID hex strings concatenated -> 64 chars in v1.1.x. We
  # only assert >=32 to allow future format changes without breaking.
  if [ "$ticket_len" -ge 32 ]; then
    pass
  else
    fail "ticket too short (${ticket_len} chars); expected >= 32"
  fi
fi

# -------------------------------------------------------------------------
# Unauthenticated request must be rejected
# -------------------------------------------------------------------------

begin_test "POST /auth/ticket without auth returns 401"
status=$(curl -s -o /dev/null -w '%{http_code}' $CURL_TIMEOUT \
  -X POST \
  -H "Content-Type: application/json" \
  -d '{"purpose":"download"}' \
  "${BASE_URL}/api/v1/auth/ticket" 2>/dev/null) || true
status="${status:-000}"
if [ "$status" = "401" ]; then
  pass
else
  fail "expected 401 for unauthenticated ticket request, got HTTP ${status}"
fi

# -------------------------------------------------------------------------
# Two tickets are distinct (no replay of the same value)
# -------------------------------------------------------------------------

begin_test "Two tickets are distinct values"
resp2=$(curl -sf $CURL_TIMEOUT -X POST \
  -H "$(auth_header)" \
  -H "Content-Type: application/json" \
  -d '{"purpose":"download"}' \
  "${BASE_URL}/api/v1/auth/ticket" 2>/dev/null) || true
TICKET_2=$(echo "$resp2" | jq -r '.ticket // empty')
if [ -z "${TICKET:-}" ] || [ -z "${TICKET_2:-}" ]; then
  skip "missing one or both tickets"
elif [ "$TICKET" = "$TICKET_2" ]; then
  fail "two consecutive tickets returned the same value (no entropy)"
else
  pass
fi

# -------------------------------------------------------------------------
# Redemption: single use and expiry, against a private repository so that the
# ticket is the only thing that can authorize the download
# -------------------------------------------------------------------------

PRIVATE_REPO="auth-ticket-private-${RUN_ID}"
TICKET_BODY="ticket-canary-${RUN_ID}"
DOWNLOAD_URL="${BASE_URL}/api/v1/repositories/${PRIVATE_REPO}/download/ticket/file.txt"

cleanup_private_repo() {
  api_delete "/api/v1/repositories/${PRIVATE_REPO}" >/dev/null 2>&1 || true
}
add_exit_handler cleanup_private_repo

# mint_ticket: sets MINTED_TICKET, MINTED_TTL and MINTED_AT; non-zero on failure.
mint_ticket() {
  local mint_resp
  MINTED_TICKET=""
  mint_resp=$(api_post "/api/v1/auth/ticket" '{"purpose":"download"}' 2>/dev/null) || return 1
  MINTED_AT=$(date +%s)
  MINTED_TICKET=$(jq -r '.ticket // empty' <<<"$mint_resp")
  MINTED_TTL=$(jq -r '.expires_in // empty' <<<"$mint_resp")
  [ -n "$MINTED_TICKET" ] && [[ "$MINTED_TTL" =~ ^[0-9]+$ ]]
}

# anonymous_download [TICKET]: sets DOWNLOAD_STATUS; sends no other credential.
anonymous_download() {
  : > "${WORK_DIR}/ticket-download.out"
  DOWNLOAD_STATUS=$(curl -s -o "${WORK_DIR}/ticket-download.out" -w '%{http_code}' \
    "${CURL_TIMEOUT_ARGS[@]}" "${DOWNLOAD_URL}${1:+?ticket=$1}" 2>/dev/null) || true
}

served_private_bytes() {
  grep -qF "$TICKET_BODY" "${WORK_DIR}/ticket-download.out"
}

# A private repository answers a caller it does not recognise with 401, 403 or
# a 404 that hides it. Anything else, or the bytes under any status, fails.
assert_download_denied() {
  local what="$1"
  if served_private_bytes; then
    fail "${what} downloaded the private artifact (HTTP ${DOWNLOAD_STATUS})"
  elif [ "$DOWNLOAD_STATUS" = "401" ] || [ "$DOWNLOAD_STATUS" = "403" ] || [ "$DOWNLOAD_STATUS" = "404" ]; then
    pass
  else
    fail "expected 401/403/404 for ${what}, got HTTP ${DOWNLOAD_STATUS}" \
      "$(head -c 500 "${WORK_DIR}/ticket-download.out")"
  fi
}

ticket_lifetime_elapsed() {
  [ "$(date +%s)" -ge "$(( MINTED_AT + MINTED_TTL + 5 ))" ]
}

begin_test "Create a private repo with one artifact"
printf '%s' "$TICKET_BODY" > "${WORK_DIR}/ticket-file.txt"
if api_post "/api/v1/repositories" \
    "{\"key\":\"${PRIVATE_REPO}\",\"name\":\"${PRIVATE_REPO}\",\"format\":\"generic\",\"repo_type\":\"local\",\"is_public\":false}" >/dev/null \
  && api_upload "/api/v1/repositories/${PRIVATE_REPO}/artifacts/ticket/file.txt" "${WORK_DIR}/ticket-file.txt" >/dev/null; then
  pass
else
  fail "could not create the private repo and its artifact"
fi

begin_test "Private artifact is refused without a ticket"
anonymous_download
assert_download_denied "a request with no credential"

begin_test "Fresh ticket downloads the private artifact"
TICKET_REDEEMED=false
if ! require_feature "download_ticket_consumer"; then
  : # require_feature recorded the outcome
elif ! mint_ticket; then
  fail "could not mint a ticket"
else
  anonymous_download "$MINTED_TICKET"
  if [ "$DOWNLOAD_STATUS" = "200" ] && served_private_bytes; then
    TICKET_REDEEMED=true
    pass
  else
    fail "expected 200 with the artifact for a fresh ticket, got HTTP ${DOWNLOAD_STATUS}" \
      "$(head -c 500 "${WORK_DIR}/ticket-download.out")"
  fi
fi

begin_test "Single-use ticket consumption"
if ! require_feature "download_ticket_consumer"; then
  : # require_feature recorded the outcome
elif ! $TICKET_REDEEMED; then
  fail "the first use of the ticket did not succeed, so its second use proves nothing"
else
  anonymous_download "$MINTED_TICKET"
  assert_download_denied "the second use of a ticket"
fi

begin_test "Expired ticket rejection"
if ! require_feature "download_ticket_consumer"; then
  : # require_feature recorded the outcome
elif ! $TICKET_REDEEMED; then
  fail "a fresh ticket does not redeem, so refusing an expired one proves nothing"
elif ! mint_ticket; then
  fail "could not mint a ticket"
elif assert_eventually "the ticket lifetime of ${MINTED_TTL}s to elapse" "$(( MINTED_TTL + 15 ))" ticket_lifetime_elapsed; then
  anonymous_download "$MINTED_TICKET"
  assert_download_denied "an expired ticket"
fi

# EXPECT_FAILURE=1 inverts the suite's exit code so this script can be used
# as a fixture to validate the gate (a "broken" gate is a passing self-test).
enable_expect_failure_trap

end_suite
