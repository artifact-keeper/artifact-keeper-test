#!/usr/bin/env bash
# test-peer-replication-token.sh - Replication-bound peer credential
# (artifact-keeper#5516).
#
# A token minted by POST /api/v1/peers/:id/replication-token may push to the
# repositories assigned to its peer only when the replication header is sent,
# cannot mint further tokens, and stops working when the peer is deleted.
# Needs one instance; the peer endpoint is never contacted.

source "$(dirname "$0")/../lib/common.sh"

begin_suite "mesh-peer-replication-token"
setup_workdir
auth_admin

LISTED_KEY="peer-tok-listed-${RUN_ID}"
OTHER_KEY="peer-tok-other-${RUN_ID}"
printf 'replicated' > "${WORK_DIR}/blob.bin"

# peer_put KEY [EXTRA_CURL_ARGS...]: prints the HTTP status of an upload made
# with the peer token.
peer_put() {
  local key="$1"; shift
  curl -s -o /dev/null -w '%{http_code}' $CURL_TIMEOUT -X PUT \
    -H "Authorization: Bearer ${PEER_TOKEN}" "$@" \
    --data-binary "@${WORK_DIR}/blob.bin" \
    "${BASE_URL}/api/v1/repositories/${key}/artifacts/${RUN_ID}/blob.bin" || true
}

begin_test "Mint a replication token for a peer repository"
create_local_repo "$LISTED_KEY" generic >/dev/null && create_local_repo "$OTHER_KEY" generic >/dev/null \
  || fail_fatal "could not create repositories"
LISTED_ID=$(api_get "/api/v1/repositories/${LISTED_KEY}" | jq -r '.id')
PEER_ID=$(api_post "/api/v1/peers" \
  "{\"name\":\"peer-tok-${RUN_ID}\",\"endpoint_url\":\"http://peer-tok.invalid\",\"api_key\":\"unused\"}" | jq -r '.id')
api_post "/api/v1/peers/${PEER_ID}/repositories" \
  "{\"repository_id\":\"${LISTED_ID}\",\"replication_mode\":\"push\"}" >/dev/null
if api_post_capture "/api/v1/peers/${PEER_ID}/replication-token" \
  "{\"name\":\"tok-${RUN_ID}\",\"repository_ids\":[\"${LISTED_ID}\"]}"; then
  PEER_TOKEN=$(echo "$API_BODY" | jq -r '.token')
  pass
elif [ "$API_STATUS" = "404" ]; then
  skip_suite "replication-token endpoint not available (artifact-keeper#5516)"
else
  fail_fatal "mint returned HTTP ${API_STATUS}: ${API_BODY}"
fi

begin_test "Marked push to the listed repository is accepted"
status=$(peer_put "$LISTED_KEY" -H "X-Artifact-Keeper-Replication: true")
case "$status" in 200|201) pass ;; *) fail "HTTP ${status}" ;; esac

begin_test "Unmarked push to the listed repository is refused"
status=$(peer_put "$LISTED_KEY")
if [ "$status" = "403" ]; then pass; else fail "HTTP ${status}"; fi

begin_test "Marked push to an unlisted repository is refused"
status=$(peer_put "$OTHER_KEY" -H "X-Artifact-Keeper-Replication: true")
if [ "$status" = "403" ]; then pass; else fail "HTTP ${status}"; fi

begin_test "The peer token cannot mint another token"
status=$(curl -s -o /dev/null -w '%{http_code}' $CURL_TIMEOUT -X POST \
  -H "Authorization: Bearer ${PEER_TOKEN}" -H "X-Artifact-Keeper-Replication: true" \
  -H "Content-Type: application/json" \
  -d "{\"name\":\"x-${RUN_ID}\",\"scopes\":[\"write:artifacts\"]}" \
  "${BASE_URL}/api/v1/auth/tokens" || true)
if [ "$status" = "403" ]; then pass; else fail "HTTP ${status}"; fi

begin_test "Deleting the peer revokes the token"
api_delete "/api/v1/peers/${PEER_ID}" >/dev/null
status=$(peer_put "$LISTED_KEY" -H "X-Artifact-Keeper-Replication: true")
if [ "$status" = "401" ]; then pass; else fail "HTTP ${status}"; fi

api_delete "/api/v1/repositories/${LISTED_KEY}" >/dev/null 2>&1 || true
api_delete "/api/v1/repositories/${OTHER_KEY}" >/dev/null 2>&1 || true
end_suite
