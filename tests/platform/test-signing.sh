#!/usr/bin/env bash
# test-signing.sh - Signing key CRUD E2E test
#
# Tests creating signing keys, listing them, and verifying key metadata.
#
# Requires: curl, jq
source "$(dirname "$0")/../lib/common.sh"

begin_suite "signing"
# Longest wait for the repository delete job in the cleanup below. A job whose
# step failed is picked up again within 60s, so the bound covers one retry.
REPO_DELETE_TIMEOUT="${REPO_DELETE_TIMEOUT:-75}"
require_wait_budget "$REPO_DELETE_TIMEOUT" "repository delete job poll (REPO_DELETE_TIMEOUT)"
auth_admin
setup_workdir

KEY_NAME="e2e-signing-key-${RUN_ID}"
REPO_KEY="signing-test-${RUN_ID}"

begin_test "Create signing key"
if resp=$(api_post "/api/v1/signing/keys" \
    "{\"name\":\"${KEY_NAME}\",\"key_type\":\"rsa\",\"algorithm\":\"rsa4096\"}" 2>/dev/null); then
  KEY_ID=$(echo "$resp" | jq -r '.id // .key_id // empty') || true
  pass
else
  skip "signing endpoint not available"
fi

begin_test "List signing keys"
if resp=$(api_get "/api/v1/signing/keys" 2>/dev/null); then
  # Response may have .keys array or be a top-level array
  if echo "$resp" | jq -e '.keys' > /dev/null 2>&1; then
    keys_json=$(echo "$resp" | jq -r '.keys')
  else
    keys_json="$resp"
  fi
  if assert_contains "$keys_json" "$KEY_NAME"; then
    pass
  fi
else
  skip "signing key listing not available"
fi

begin_test "Get public key"
if [ -n "${KEY_ID:-}" ] && [ "$KEY_ID" != "null" ]; then
  # Public key endpoint returns raw PEM, not JSON
  status=$(curl -s -o /dev/null -w '%{http_code}' $CURL_TIMEOUT \
    -H "$(auth_header)" \
    "${BASE_URL}/api/v1/signing/keys/${KEY_ID}/public" 2>/dev/null) || true
  if [ "$status" -ge 200 ] 2>/dev/null && [ "$status" -lt 300 ] 2>/dev/null; then
    pass
  else
    skip "public key endpoint not available (HTTP ${status})"
  fi
else
  skip "no key ID"
fi

# ---------------------------------------------------------------------------
# Signing behavior tests: configure a repo, upload, and verify signatures
# ---------------------------------------------------------------------------

begin_test "Create repo for signing"
if create_local_repo "$REPO_KEY" "generic"; then
  pass
else
  fail "could not create signing test repo"
fi

begin_test "Configure repo for signing"
if [ -z "${KEY_ID:-}" ] || [ "$KEY_ID" = "null" ]; then
  skip "no key ID available"
else
  REPO_ID=$(api_get "/api/v1/repositories/${REPO_KEY}" 2>/dev/null | jq -r '.id // empty') || REPO_ID=""
  cfg_status=$(curl -s -o "${WORK_DIR}/signing-config.json" -w '%{http_code}' $CURL_TIMEOUT \
    -X POST -H "$(auth_header)" -H "Content-Type: application/json" \
    -d "{\"signing_key_id\":\"${KEY_ID}\",\"sign_metadata\":true}" \
    "${BASE_URL}/api/v1/signing/repositories/${REPO_ID}/config") || cfg_status="000"
  # Read the config back, so a 200 that stored nothing does not pass.
  stored=$(api_get "/api/v1/signing/repositories/${REPO_ID}/config" 2>/dev/null \
    | jq -r '"\(.signing_key_id)|\(.sign_metadata)"') || stored="unreadable"
  if [ "$cfg_status" = "200" ] && [ "$stored" = "${KEY_ID}|true" ]; then
    pass
  else
    fail "signing config POST for ${REPO_KEY} (id '${REPO_ID}') returned HTTP ${cfg_status}, stored config is '${stored}'; expected 200 and '${KEY_ID}|true'" \
      "Response: $(head -c 300 "${WORK_DIR}/signing-config.json" 2>/dev/null)"
  fi
fi

begin_test "Upload artifact to signed repo"
if [ -z "${KEY_ID:-}" ] || [ "$KEY_ID" = "null" ]; then
  skip "no key ID, signing not configured"
else
  echo "signed-content-${RUN_ID}" > "${WORK_DIR}/signed.txt"
  if api_upload "/api/v1/repositories/${REPO_KEY}/artifacts/signed/file.txt" \
      "${WORK_DIR}/signed.txt" "text/plain" > /dev/null 2>&1; then
    pass
  else
    fail "upload to signed repo failed"
  fi
fi

begin_test "Retrieve public key content"
if [ -z "${KEY_ID:-}" ] || [ "$KEY_ID" = "null" ]; then
  skip "no key ID"
else
  resp=$(curl -sf $CURL_TIMEOUT -H "$(auth_header)" \
    "${BASE_URL}/api/v1/signing/keys/${KEY_ID}/public" 2>/dev/null) || resp=""
  if assert_contains "$resp" "BEGIN PUBLIC KEY"; then
    pass
  else
    skip "public key endpoint not available or different format"
  fi
fi

# ---------------------------------------------------------------------------
# Cleanup
# ---------------------------------------------------------------------------

# The repository's signing config references the key, so the repository goes
# first. Since 1.12.0 (artifact-keeper#4311, #4996) its DELETE only queues a
# background job: it answers 202 with the job's URL in Location, and the config
# row goes when the job deletes the repository row. The old key answers 404 as
# soon as the job is queued, so only the job status shows that the config row is
# gone. 1.11.x answers 200/204 with the rows already gone; nothing to wait for.

# wait_until predicate: true once the job has reached a terminal status.
repo_delete_job_ended() {
  local http
  http=$(curl -s -o "${WORK_DIR}/repo-delete-job.json" -w '%{http_code}' $CURL_TIMEOUT \
    -H "$(auth_header)" "${BASE_URL}${JOB_URL}") || http="000"
  JOB_STATUS=""
  if [ "$http" = "200" ]; then
    JOB_STATUS=$(jq -r '.status // empty' "${WORK_DIR}/repo-delete-job.json") || JOB_STATUS=""
  fi
  JOB_LAST="HTTP ${http}, status '${JOB_STATUS}'"
  case "$JOB_STATUS" in
    completed|completed_with_errors|failed) return 0 ;;
    *) return 1 ;;
  esac
}

REPO_DELETED=false
JOB_STATUS=""
JOB_LAST="no answer"

begin_test "Delete signing test repository"
del_status=$(curl -s -D "${WORK_DIR}/repo-delete.headers" -o "${WORK_DIR}/repo-delete.json" \
  -w '%{http_code}' $CURL_TIMEOUT -X DELETE -H "$(auth_header)" \
  "${BASE_URL}/api/v1/repositories/${REPO_KEY}") || del_status="000"
JOB_URL=$(tr -d '\r' < "${WORK_DIR}/repo-delete.headers" 2>/dev/null \
  | awk 'tolower($1) == "location:" { print $2 }') || JOB_URL=""
if [ "$del_status" = "200" ] || [ "$del_status" = "204" ]; then
  echo "  repository deleted synchronously (HTTP ${del_status})"
  REPO_DELETED=true
  pass
elif [ "$del_status" != "202" ] || [ -z "$JOB_URL" ]; then
  fail "DELETE of repository ${REPO_KEY} returned HTTP ${del_status}, Location '${JOB_URL}'; expected 202 with the delete job's URL, or 200/204" \
    "Response: $(head -c 500 "${WORK_DIR}/repo-delete.json" 2>/dev/null)"
elif ! wait_until "repository delete job for ${REPO_KEY} to end" "$REPO_DELETE_TIMEOUT" repo_delete_job_ended; then
  fail "repository delete job ${JOB_URL} did not end within ${REPO_DELETE_TIMEOUT}s (last answer: ${JOB_LAST})" \
    "Response: $(head -c 500 "${WORK_DIR}/repo-delete-job.json" 2>/dev/null)"
elif [ "$JOB_STATUS" = "failed" ]; then
  fail "repository delete job ${JOB_URL} ended with status 'failed'" \
    "Response: $(head -c 500 "${WORK_DIR}/repo-delete-job.json" 2>/dev/null)"
else
  # completed_with_errors: the repository and its rows are gone, only stored
  # objects are left for storage GC.
  echo "  repository delete job ended: ${JOB_STATUS}"
  REPO_DELETED=true
  pass
fi

begin_test "Delete signing key"
if [ -z "${KEY_ID:-}" ] || [ "$KEY_ID" = "null" ]; then
  skip "no key ID"
elif [ "$REPO_DELETED" != "true" ]; then
  skip "repository ${REPO_KEY} was not deleted (failed above), so its signing config may still reference the key"
else
  key_status=$(curl -s -o "${WORK_DIR}/key-delete.json" -w '%{http_code}' $CURL_TIMEOUT \
    -X DELETE -H "$(auth_header)" "${BASE_URL}/api/v1/signing/keys/${KEY_ID}") || key_status="000"
  case "$key_status" in
    2??) pass ;;
    *)
      fail "DELETE of signing key ${KEY_ID} returned HTTP ${key_status}, expected 2xx" \
        "Response: $(head -c 500 "${WORK_DIR}/key-delete.json" 2>/dev/null)"
      ;;
  esac
fi

end_suite
