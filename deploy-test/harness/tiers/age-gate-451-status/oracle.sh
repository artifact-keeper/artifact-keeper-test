#!/usr/bin/env bash
# =============================================================================
# tiers/age-gate-451-status/oracle.sh: the 451 body names the review state (#7393)
# =============================================================================
# run.sh has stood up the `filesystem` profile-set with RATE_LIMIT_ENABLED=false
# and exported BASE_URL, ADMIN_USER, ADMIN_PASS, RUN_ID, JUNIT_OUTPUT_DIR and
# COMMON_SH. See the manifest for the gates.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"

SUF="${RUN_ID##*-}-$$"
REPO="ag451-npm-${DTF_SLOT:-x}-${SUF}"
PKG="is-odd"
PENDING_MSG="Package version is younger than the configured age threshold and is pending review"
REJECTED_MSG="Package version was rejected by a reviewer"

begin_suite "age-gate-451-status-7393"

auth_admin

api_call() { # METHOD PATH [BODY] -> API_STATUS + API_BODY
  local method="$1" path="$2" body="${3:-}" tmp
  tmp=$(mktemp)
  if [ -n "$body" ]; then
    API_STATUS=$(curl -s -o "$tmp" -w '%{http_code}' -X "$method" \
      -H "$(auth_header)" -H 'Content-Type: application/json' \
      -d "$body" "${BASE_URL}${path}" 2>/dev/null) || API_STATUS=000
  else
    API_STATUS=$(curl -s -o "$tmp" -w '%{http_code}' -X "$method" \
      -H "$(auth_header)" "${BASE_URL}${path}" 2>/dev/null) || API_STATUS=000
  fi
  API_BODY="$(cat "$tmp")"; rm -f "$tmp"
}

tarball() { # VERSION -> API_STATUS + API_BODY
  api_call GET "/npm/${REPO}/${PKG}/-/${PKG}-$1.tgz"
}

field() { echo "$API_BODY" | jq -r --arg f "$1" '.[$f] // empty' 2>/dev/null || true; }

create_repo "$REPO" "npm" "remote" "https://registry.npmjs.org"
api_call PUT "/api/v1/repositories/${REPO}/age-gate" '{"enabled":true,"min_age_days":3650}'
api_call GET "/npm/${REPO}/${PKG}"

begin_test "SETUP: the gate holds a version of ${PKG}"
api_call GET "/api/v1/admin/age-gate/reviews?repository_key=${REPO}&status=pending&per_page=100"
VER="$(echo "$API_BODY" | jq -r '.items[0].package_version // empty' 2>/dev/null || true)"
if [ "$API_STATUS" = "200" ] && [ -n "$VER" ]; then
  pass
else
  fail "no pending review for ${PKG} (http=${API_STATUS}), check upstream egress" "reviews=$(echo "$API_BODY" | head -c 400)"
  end_suite
fi

begin_test "FIX #7393: the 451 of a held version says status pending"
tarball "$VER"
RID="$(field review_id)"
if [ "$API_STATUS" = "451" ] && [ "$(field status)" = "pending" ] && [ "$(field message)" = "$PENDING_MSG" ]; then
  pass
else
  fail "http=${API_STATUS} status='$(field status)' (main: no status field)" "body=$(echo "$API_BODY" | head -c 400)"
fi

begin_test "CONTROL: the 451 keeps its fields"
if [ "$(field error)" = "age_gate_blocked" ] && [ -n "$RID" ] && [ "$(field package)" = "$PKG" ] \
   && [ "$(field version)" = "$VER" ] && [ "$(field min_age_days)" = "3650" ]; then
  pass
else
  fail "the existing fields changed" "body=$(echo "$API_BODY" | head -c 400)"
fi

begin_test "FIX #7393: after a rejection the 451 says status rejected"
api_call POST "/api/v1/admin/age-gate/reviews/${RID}/reject" '{"reason":"ag451 refused"}'
REJECT_HTTP="$API_STATUS"
tarball "$VER"
if [ "$REJECT_HTTP" = "200" ] && [ "$API_STATUS" = "451" ] && [ "$(field status)" = "rejected" ] \
   && [ "$(field message)" = "$REJECTED_MSG" ] && [ "$(field review_id)" = "$RID" ]; then
  pass
else
  fail "reject=${REJECT_HTTP} http=${API_STATUS} status='$(field status)' message='$(field message)' (main: still pending review)" "body=$(echo "$API_BODY" | head -c 400)"
fi

begin_test "CONTROL: an approval lets the version download"
api_call POST "/api/v1/admin/age-gate/reviews/${RID}/approve" '{"reason":"ag451 fine"}'
APPROVE_HTTP="$API_STATUS"
tarball "$VER"
if [ "$APPROVE_HTTP" = "200" ] && [ "$API_STATUS" = "200" ]; then
  pass
else
  fail "approve=${APPROVE_HTTP} download=${API_STATUS}" "body=$(echo "$API_BODY" | head -c 200)"
fi

begin_test "FIX #7393: rejecting the approval again gives status rejected"
api_call POST "/api/v1/admin/age-gate/reviews/${RID}/reject" '{"reason":"ag451 refused again"}'
REJECT_HTTP="$API_STATUS"
tarball "$VER"
if [ "$REJECT_HTTP" = "200" ] && [ "$API_STATUS" = "451" ] && [ "$(field status)" = "rejected" ] \
   && [ "$(field message)" = "$REJECTED_MSG" ]; then
  pass
else
  fail "reject=${REJECT_HTTP} http=${API_STATUS} status='$(field status)' message='$(field message)'" "body=$(echo "$API_BODY" | head -c 400)"
fi

api_call DELETE "/api/v1/repositories/${REPO}" 2>/dev/null || true

end_suite
