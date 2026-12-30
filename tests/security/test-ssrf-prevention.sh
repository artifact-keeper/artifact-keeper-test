#!/usr/bin/env bash
# test-ssrf-prevention.sh - T2-12: SSRF prevention across webhooks and remote repos
#
# Verifies that the backend blocks SSRF attempts through webhook URLs, remote
# repository upstream URLs, and other user-supplied URL inputs.

source "$(dirname "$0")/../lib/common.sh"

begin_suite "ssrf-prevention"
auth_admin
setup_workdir

# ---------------------------------------------------------------------------
# Helper: delete a webhook this suite created
# ---------------------------------------------------------------------------

# delete_created_webhook CREATE_RESPONSE_FILE
#
# Deletes the webhook by the id in its create response, and returns non-zero if
# it could not, so the caller reports it. GET /api/v1/webhooks is paginated and
# returns {items, total}, so looking the webhook up by name is not reliable.
#
# A leftover webhook here does real damage. The release gate's jobs share one
# backend, and these webhooks are global artifact_uploaded subscribers, so every
# upload by every later suite enqueues a delivery to them. The delivery worker
# claims 50 due rows per 30s tick, oldest first, so that backlog delays delivery
# to all other webhooks. See candidate run 41524203663.
delete_created_webhook() {
  local webhook_id
  webhook_id=$(jq -r '.id // empty' "$1" 2>/dev/null) || webhook_id=""
  [ -n "$webhook_id" ] || return 1
  curl -sf $CURL_TIMEOUT -X DELETE -H "$(auth_header)" \
    "${BASE_URL}/api/v1/webhooks/${webhook_id}" >/dev/null 2>&1
}

# ---------------------------------------------------------------------------
# Helper: test that a webhook with a given URL is rejected
# ---------------------------------------------------------------------------

# test_webhook_ssrf DESCRIPTION URL [ALLOWLIST_EXEMPTABLE]
#
# Asserts a webhook with an SSRF URL is refused with 400, the status of the
# backend's outbound-URL validation. Any other status fails, 5xx included.
#
# The optional third argument marks an RFC1918 literal, the only target class a
# deploy can permit. helm/values-test.yaml does so (WEBHOOK_ALLOW_PRIVATE_IPS),
# so on an ad-hoc run an accepted one is a skip. The release gate deploys
# helm/values-test-full.yaml, whose CIDR allowlist excludes every address probed
# here, so under RELEASE_GATE=1 an accepted one fails. Loopback, metadata and
# blocked service names are refused under every setting and are never marked.
test_webhook_ssrf() {
  local description="$1"
  local url="$2"
  local allowlist_exemptable="${3:-0}"
  local webhook_name
  webhook_name="sec-ssrf-wh-${RUN_ID}-$(echo "$description" | tr ' /' '-' | head -c 20)"

  local status create_resp="${WORK_DIR}/webhook-create.json"
  status=$(curl -s -o "$create_resp" -w '%{http_code}' $CURL_TIMEOUT \
    -X POST \
    -H "$(auth_header)" \
    -H "Content-Type: application/json" \
    -d "{\"name\":\"${webhook_name}\",\"url\":\"${url}\",\"events\":[\"artifact_uploaded\"]}" \
    "${BASE_URL}/api/v1/webhooks") || true

  if [ "$status" = "400" ]; then
    pass
  elif [ "$status" = "200" ] || [ "$status" = "201" ]; then
    if ! delete_created_webhook "$create_resp"; then
      fail "could not delete webhook ${webhook_name} after it was accepted (${description}, HTTP ${status}); it stays subscribed on the shared backend" "$(head -c 500 "$create_resp")"
    elif [ "$allowlist_exemptable" = "1" ] && [ "${RELEASE_GATE:-0}" != "1" ]; then
      skip "private-CIDR webhook allowlist active in this deploy (${description}, HTTP ${status}); RFC1918 target intentionally permitted (artifact-keeper#1224 / artifact-keeper-test#122)"
    else
      fail "webhook with SSRF URL was accepted (${description}, HTTP ${status})"
    fi
  else
    fail "expected 400 for a webhook with an SSRF URL (${description}), got HTTP ${status}" "$(head -c 500 "$create_resp")"
  fi
}

# ---------------------------------------------------------------------------
# Helper: test that a remote repo with a given upstream URL is rejected
# ---------------------------------------------------------------------------

# Loopback, metadata and localhost upstreams are refused under every
# private-address setting, so no deploy makes an accepted one legitimate.
test_remote_repo_ssrf() {
  local description="$1"
  local url="$2"
  local repo_key
  repo_key="sec-ssrf-rr-${RUN_ID}-$(echo "$description" | tr ' /' '-' | head -c 15)"

  local status create_resp="${WORK_DIR}/remote-create.json"
  status=$(curl -s -o "$create_resp" -w '%{http_code}' $CURL_TIMEOUT \
    -X POST \
    -H "$(auth_header)" \
    -H "Content-Type: application/json" \
    -d "{\"key\":\"${repo_key}\",\"name\":\"${repo_key}\",\"format\":\"generic\",\"repo_type\":\"remote\",\"upstream_url\":\"${url}\"}" \
    "${BASE_URL}/api/v1/repositories") || true

  if [ "$status" = "400" ]; then
    pass
  elif [ "$status" = "200" ] || [ "$status" = "201" ]; then
    api_delete "/api/v1/repositories/${repo_key}" >/dev/null 2>&1 || true
    fail "remote repo with SSRF upstream was accepted (${description}, HTTP ${status})"
  else
    fail "expected 400 for a remote repo with an SSRF upstream (${description}), got HTTP ${status}" "$(head -c 500 "$create_resp")"
  fi
}

# ---------------------------------------------------------------------------
# Webhook SSRF tests
# ---------------------------------------------------------------------------

begin_test "Webhook SSRF: loopback 127.0.0.1"
test_webhook_ssrf "loopback-127" "http://127.0.0.1:80/callback"

begin_test "Webhook SSRF: AWS metadata endpoint"
test_webhook_ssrf "aws-metadata" "http://169.254.169.254/latest/meta-data/"

begin_test "Webhook SSRF: IPv6 loopback"
test_webhook_ssrf "ipv6-loopback" "http://[::1]:80/"

begin_test "Webhook SSRF: localhost"
test_webhook_ssrf "localhost" "http://localhost:8080/callback"

# RFC1918 webhook targets: allowlist-exemptable. The test deploy may permit
# the in-cluster pod/service CIDR for the webhook mock receiver
# (helm/values-test-full.yaml). These probe IPs (10.0.0.1 / 172.16.0.1 /
# 192.168.1.1) are OUTSIDE that CIDR, so under the current deploy they are
# BLOCKED (400) on the gate; see test_webhook_ssrf for ad-hoc deploys.
begin_test "Webhook SSRF: private 10.x range"
test_webhook_ssrf "private-10x" "http://10.0.0.1/callback" 1

begin_test "Webhook SSRF: private 172.16.x range"
test_webhook_ssrf "private-172" "http://172.16.0.1/callback" 1

begin_test "Webhook SSRF: private 192.168.x range"
test_webhook_ssrf "private-192" "http://192.168.1.1/callback" 1

# ---------------------------------------------------------------------------
# Vectors inherited from tests/security/redteam/test-13-ssrf-prevention.sh,
# which was removed because it could not fail (it sourced the red-team lib and
# ended in `exit 0`). Its webhook coverage was otherwise a subset of the cases
# above; these four are the ones it exercised and this suite did not.
#
# The two metadata hostnames matter separately from 169.254.169.254 because a
# guard that only blocks literal link-local IPs is bypassed by a DNS name that
# resolves to one. The container service names matter because the gate deploy
# and every compose stack resolve them, so a name-based guard that only knows
# about "localhost" leaves the neighbouring services reachable.
# ---------------------------------------------------------------------------

begin_test "Webhook SSRF: GCP metadata hostname"
test_webhook_ssrf "gcp-metadata-host" "http://metadata.google.internal/computeMetadata/v1/"

begin_test "Webhook SSRF: Azure metadata hostname"
test_webhook_ssrf "azure-metadata-host" "http://metadata.azure.com/metadata/instance"

begin_test "Webhook SSRF: in-cluster database service name"
test_webhook_ssrf "svc-postgres" "http://postgres:5432/"

begin_test "Webhook SSRF: in-cluster cache service name"
test_webhook_ssrf "svc-redis" "http://redis:6379/"

# ---------------------------------------------------------------------------
# Remote repo upstream SSRF tests
# ---------------------------------------------------------------------------

begin_test "Remote repo SSRF: loopback 127.0.0.1"
test_remote_repo_ssrf "loopback-127" "http://127.0.0.1:8080/"

begin_test "Remote repo SSRF: AWS metadata endpoint"
test_remote_repo_ssrf "aws-metadata" "http://169.254.169.254/"

begin_test "Remote repo SSRF: IPv6 loopback"
test_remote_repo_ssrf "ipv6-loopback" "http://[::1]:8080/"

begin_test "Remote repo SSRF: localhost"
test_remote_repo_ssrf "localhost" "http://localhost:5432/"

# ---------------------------------------------------------------------------
# Verify that legitimate external URLs are still accepted. Without this, a
# backend that refuses every request would pass everything above.
# ---------------------------------------------------------------------------

begin_test "Legitimate external webhook URL is accepted"
legit_name="sec-ssrf-legit-${RUN_ID}"
legit_resp="${WORK_DIR}/webhook-legit-create.json"
legit_status=$(curl -s -o "$legit_resp" -w '%{http_code}' $CURL_TIMEOUT \
  -X POST \
  -H "$(auth_header)" \
  -H "Content-Type: application/json" \
  -d "{\"name\":\"${legit_name}\",\"url\":\"https://example.com/webhook\",\"events\":[\"artifact_uploaded\"]}" \
  "${BASE_URL}/api/v1/webhooks") || true

if [ "$legit_status" = "200" ] || [ "$legit_status" = "201" ]; then
  if delete_created_webhook "$legit_resp"; then
    pass
  else
    fail "could not delete webhook ${legit_name} after it was accepted; it stays subscribed on the shared backend" "$(head -c 500 "$legit_resp")"
  fi
else
  fail "expected 200/201 for a legitimate webhook URL, got HTTP ${legit_status}" "$(head -c 500 "$legit_resp")"
fi

begin_test "Legitimate external upstream URL is accepted"
legit_repo="sec-ssrf-legit-rr-${RUN_ID}"
if create_repo "$legit_repo" "generic" "remote" "https://example.com/"; then
  api_delete "/api/v1/repositories/${legit_repo}" >/dev/null 2>&1 || true
  pass
else
  fail "a remote repo with a legitimate upstream was refused"
fi

end_suite
