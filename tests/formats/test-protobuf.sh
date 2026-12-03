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

end_suite
