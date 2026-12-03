#!/usr/bin/env bash
# Protobuf / BSR format E2E test
# Tests proto module upload and retrieval via Connect RPC endpoints at /proto/{repo_key}/.
source "$(dirname "$0")/../lib/common.sh"

begin_suite "protobuf"
auth_admin
setup_workdir

REPO_KEY="test-protobuf-${RUN_ID}"

# ---------------------------------------------------------------------------
# Create repository
# ---------------------------------------------------------------------------

begin_test "Create protobuf local repository"
if create_local_repo "$REPO_KEY" "protobuf"; then
  pass
else
  fail "could not create protobuf repo"
fi

# ---------------------------------------------------------------------------
# Create proto file and encode as base64
# ---------------------------------------------------------------------------

begin_test "Create proto descriptor file"
cd "$WORK_DIR" || exit 1

cat > billing.proto <<'PROTOEOF'
syntax = "proto3";
package acme.billing.v1;

message Invoice {
  string invoice_id = 1;
  int64 amount_cents = 2;
  string currency = 3;
}

message InvoiceList {
  repeated Invoice invoices = 1;
}
PROTOEOF

PROTO_B64=$(base64 < billing.proto | tr -d '\n')
pass

# ---------------------------------------------------------------------------
# Upload proto module via Connect RPC UploadService
# ---------------------------------------------------------------------------

begin_test "Upload proto module via Connect RPC"
UPLOAD_URL="${BASE_URL}/proto/${REPO_KEY}/buf.registry.module.v1beta1.UploadService/Upload"
UPLOAD_BODY="{\"contents\":[{\"moduleRef\":{\"owner\":\"acme\",\"module\":\"billing\"},\"files\":[{\"path\":\"acme/billing/v1/billing.proto\",\"content\":\"${PROTO_B64}\"}]}]}"

if resp=$(curl -sf -X POST "$UPLOAD_URL" \
  -H "$(format_auth_header)" \
  -H "Content-Type: application/json" \
  -d "$UPLOAD_BODY" 2>&1); then
  pass
  # Upload commits the module's `artifacts` row inside the request; confirm
  # it is listed (modules/<owner>/<module>/commits/<digest>) before the
  # GetModules read instead of sleeping (#364).
  COMMIT1=$(echo "$resp" | jq -r '.commits[0].digest.value // empty' 2>/dev/null) || COMMIT1=""
  await_artifact_listed "$REPO_KEY" "modules/acme/billing/commits/" "$COMMIT1"
else
  fail "Connect RPC upload failed: ${resp}"
fi

# ---------------------------------------------------------------------------
# Query modules via GetModules
# ---------------------------------------------------------------------------

begin_test "Query modules via Connect RPC"
MODULES_URL="${BASE_URL}/proto/${REPO_KEY}/buf.registry.module.v1.ModuleService/GetModules"
if resp=$(curl -sf -X POST "$MODULES_URL" \
  -H "$(format_auth_header)" \
  -H "Content-Type: application/json" \
  -d "{\"moduleRefs\":[{\"owner\":\"acme\",\"module\":\"billing\"}]}" 2>&1); then
  if assert_contains "$resp" "billing" "modules response should contain billing"; then
    pass
  fi
else
  fail "GetModules returned error"
fi

# ---------------------------------------------------------------------------
# Verify artifacts via management API
# ---------------------------------------------------------------------------

begin_test "List artifacts via management API"
if resp=$(api_get "/api/v1/repositories/${REPO_KEY}/artifacts"); then
  if assert_contains "$resp" "billing" "artifact list should contain billing"; then
    pass
  fi
else
  fail "GET /api/v1/repositories/${REPO_KEY}/artifacts returned error"
fi

# ---------------------------------------------------------------------------
# A label stops naming a deleted commit (artifact-keeper#6606).
#
# The upload above labelled its commit `main` in the module's `_labels`
# document. Deleting the commit used to leave that label in place, so
# GetLabels kept advertising a commit whose fetch answered 404.
# ---------------------------------------------------------------------------

LABELS_URL="${BASE_URL}/proto/${REPO_KEY}/buf.registry.module.v1.LabelService/GetLabels"
LABELS_BODY='{"labelRefs":[{"owner":"acme","module":"billing","label":"main"}]}'

main_label_commit() {
  curl -sf $CURL_TIMEOUT -X POST "$LABELS_URL" \
    -H "$(format_auth_header)" \
    -H "Content-Type: application/json" \
    -d "$LABELS_BODY" 2>/dev/null \
    | jq -r '[.labels[]? | select(.name == "main") | .commitId] | first // empty' 2>/dev/null
}

begin_test "Label main names the uploaded commit"
LABEL_BEFORE=$(main_label_commit) || LABEL_BEFORE=""
if [ -z "${COMMIT1:-}" ]; then
  infra_fail "the upload returned no commit digest"
elif [ "$LABEL_BEFORE" = "$COMMIT1" ]; then
  pass
else
  infra_fail "GetLabels main=${LABEL_BEFORE:-<none>} before the delete, expected ${COMMIT1}"
fi

begin_test "Delete the labelled commit"
if [ -n "${COMMIT1:-}" ] && api_delete "/api/v1/repositories/${REPO_KEY}/artifacts/modules/acme/billing/commits/${COMMIT1}" > /dev/null 2>&1; then
  pass
else
  fail "DELETE of commit ${COMMIT1:-<none>} failed"
fi

begin_test "GetLabels no longer names the deleted commit (artifact-keeper#6606)"
LABEL_AFTER=$(main_label_commit) || LABEL_AFTER=""
if [ -z "$LABEL_AFTER" ]; then
  pass
else
  fail "label main still names deleted commit ${LABEL_AFTER} (artifact-keeper#6606)"
fi

# ---------------------------------------------------------------------------
# The same through a lifecycle sweep (artifact-keeper#6606).
#
# A second module gets two commits, labelled `old` and `new`. A max_versions
# policy keeping one version per module sweeps the older commit. `_labels`
# rows share the module's name with version `_labels`, so the policy
# excludes that version: the test is about the label pointing at a swept
# commit, not about the index row itself.
# ---------------------------------------------------------------------------

push_sweep_commit() {
  local label="$1" body b64
  b64=$(printf 'syntax = "proto3";\npackage acme.sweep.v1;\nmessage %s {}\n' "M${label}" | base64 | tr -d '\n')
  body="{\"contents\":[{\"moduleRef\":{\"owner\":\"acme\",\"module\":\"sweep\"},\"labelRefs\":[{\"name\":\"${label}\"}],\"files\":[{\"path\":\"acme/sweep/v1/sweep.proto\",\"content\":\"${b64}\"}]}]}"
  curl -sf $CURL_TIMEOUT -X POST "$UPLOAD_URL" \
    -H "$(format_auth_header)" \
    -H "Content-Type: application/json" \
    -d "$body" 2>/dev/null | jq -r '.commits[0].digest.value // empty' 2>/dev/null
}

sweep_label_commit() {
  curl -sf $CURL_TIMEOUT -X POST "$LABELS_URL" \
    -H "$(format_auth_header)" \
    -H "Content-Type: application/json" \
    -d "{\"labelRefs\":[{\"owner\":\"acme\",\"module\":\"sweep\",\"label\":\"$1\"}]}" 2>/dev/null \
    | jq -r --arg l "$1" '[.labels[]? | select(.name == $l) | .commitId] | first // empty' 2>/dev/null
}

begin_test "Push two labelled commits for the sweep"
SWEEP_OLD=$(push_sweep_commit old) || SWEEP_OLD=""
SWEEP_NEW=$(push_sweep_commit new) || SWEEP_NEW=""
if [ -n "$SWEEP_OLD" ] && [ -n "$SWEEP_NEW" ] && [ "$SWEEP_OLD" != "$SWEEP_NEW" ] \
    && [ "$(sweep_label_commit old)" = "$SWEEP_OLD" ]; then
  pass
else
  infra_fail "could not push two distinct labelled commits (old=${SWEEP_OLD:-<none>} new=${SWEEP_NEW:-<none>})"
fi

begin_test "Sweep the older commit with a max_versions policy"
REPO_ID=$(api_get "/api/v1/repositories/${REPO_KEY}" 2>/dev/null | jq -r '.id // empty' 2>/dev/null) || REPO_ID=""
SWEEP_POLICY_ID=""
if [ -n "$REPO_ID" ]; then
  SWEEP_POLICY_ID=$(api_post "/api/v1/admin/lifecycle" \
    "{\"name\":\"proto-label-sweep-${RUN_ID}\",\"repository_id\":\"${REPO_ID}\",\"policy_type\":\"max_versions\",\"config\":{\"keep\":1,\"exclude\":{\"versions\":[\"_labels\"]}},\"priority\":10}" \
    2>/dev/null | jq -r '.id // empty' 2>/dev/null) || SWEEP_POLICY_ID=""
fi
old_commit_swept() {
  local status
  status=$(curl -s -o /dev/null -w '%{http_code}' $CURL_TIMEOUT -H "$(auth_header)" \
    "${BASE_URL}/api/v1/repositories/${REPO_KEY}/artifacts/modules/acme/sweep/commits/${SWEEP_OLD}" 2>/dev/null) || status=""
  [ "$status" = "404" ]
}
if [ -z "$SWEEP_POLICY_ID" ]; then
  infra_fail "could not create the max_versions policy"
elif ! api_post "/api/v1/admin/lifecycle/${SWEEP_POLICY_ID}/execute" '{}' > /dev/null 2>&1; then
  infra_fail "executing the max_versions policy failed"
elif wait_until "older sweep commit removed" 30 old_commit_swept; then
  pass
else
  infra_fail "the sweep did not remove commit ${SWEEP_OLD}"
fi
[ -n "$SWEEP_POLICY_ID" ] && api_delete "/api/v1/admin/lifecycle/${SWEEP_POLICY_ID}" > /dev/null 2>&1 || true

begin_test "GetLabels no longer names the swept commit (artifact-keeper#6606)"
SWEPT_LABEL=$(sweep_label_commit old) || SWEPT_LABEL=""
KEPT_LABEL=$(sweep_label_commit new) || KEPT_LABEL=""
if [ -n "$SWEPT_LABEL" ]; then
  fail "label old still names swept commit ${SWEPT_LABEL} (artifact-keeper#6606)"
elif [ "$KEPT_LABEL" != "$SWEEP_NEW" ]; then
  fail "label new should still name ${SWEEP_NEW}, got ${KEPT_LABEL:-<none>}"
else
  pass
fi

end_suite
