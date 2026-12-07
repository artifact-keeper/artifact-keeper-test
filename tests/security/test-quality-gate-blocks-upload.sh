#!/usr/bin/env bash
# test-quality-gate-blocks-upload.sh -- a blocking quality gate refuses the
# promotion of an artifact that fails it, and allows it once the gate passes.
#
# Covers Epic 2 sub-task 2.16 (artifact-keeper-test#67): the gate must actually
# BLOCK the downstream operation, not only report a violation. The operation a
# quality gate guards is promotion (enforce_on_promotion); a gate-blocked
# promotion is HTTP 409 (artifact-keeper#1376, #1382).
#
# Flow:
#   1. Upload a plain generic file to a local staging repo and wait for its
#      quality check to record a health row (the gate is only evaluated for an
#      artifact that has one; without it promotion skips the gate by design,
#      artifact-keeper#4156).
#   2. Create a gate with action:block whose only condition is
#      required_checks:["helm_lint"]. The Helm lint check runs only for Helm
#      charts, so it never completes for a generic file and the gate fails on
#      every supported line, for the reason the gate itself reports.
#   3. POST /quality/gates/evaluate/{id}: passed=false with a required_checks
#      violation naming helm_lint.
#   4. Promote to a release repo: refused with 403/409/422. A 2xx, even one
#      that reports promoted=false for some other policy, is a failure: the
#      gate must refuse it on its own.
#   5. PUT required_checks:[] (the same gate, loosened), re-evaluate:
#      passed=true. Promote again: 2xx with promoted=true, and the artifact is
#      in the release repo.
#
# Why this condition (#1020, artifact-keeper#6485):
#   The earlier version uploaded a lodash 4.17.4 tarball and expected
#   max_critical_issues:0 / max_high_issues:0 to fail on its CVE. The gate's
#   issue counts are quality-check issues, never scan findings, so it only
#   failed because the metadata check graded every generic file F with high
#   issues. 1.13.0 stopped scoring generic files on metadata (#5656), the gate
#   passed, and the CVE then made the default CVE policy answer the promotion
#   with 200 promoted=false, which also hid that the "promotion succeeds after
#   the gate is loosened" step never promoted anything. A required check that
#   cannot run for the format is part of the gate's contract on 1.11, 1.12 and
#   1.13 alike, does not depend on scoring, scans or timing, and can be
#   loosened by PUT (a min_* threshold cannot be cleared that way: PUT keeps a
#   null field's old value). The file carries no CVE, so no other policy can
#   refuse the promotion and the 409 is the gate's.

set -euo pipefail
source "$(dirname "$0")/../lib/common.sh"

begin_suite "quality-gate-blocks-upload"
auth_admin
setup_workdir

STAGING_KEY="qgb-stage-${RUN_ID}"
RELEASE_KEY="qgb-release-${RUN_ID}"
GATE_NAME="qgate-strict-${RUN_ID}"
ARTIFACT_PATH="qgate-fixture/1.0.0/qgate-fixture-${RUN_ID}.txt"
# The check the gate requires: Helm lint, which the backend runs only for
# repositories of format helm.
REQUIRED_CHECK="helm_lint"
HEALTH_TIMEOUT="${HEALTH_TIMEOUT:-90}"
GATE_ID=""
STAGING_ID=""
ARTIFACT_ID=""
HEALTH_READY=false
require_wait_budget "$HEALTH_TIMEOUT" "health row wait"

cleanup() {
  if [ -n "$GATE_ID" ]; then
    # shellcheck disable=SC2086
    curl -sf $CURL_TIMEOUT -X DELETE -H "$(auth_header)" \
      "${BASE_URL}/api/v1/quality/gates/${GATE_ID}" >/dev/null 2>&1 || true
  fi
  # shellcheck disable=SC2086
  curl -sf $CURL_TIMEOUT -X DELETE -H "$(auth_header)" \
    "${BASE_URL}/api/v1/repositories/${STAGING_KEY}" >/dev/null 2>&1 || true
  # shellcheck disable=SC2086
  curl -sf $CURL_TIMEOUT -X DELETE -H "$(auth_header)" \
    "${BASE_URL}/api/v1/repositories/${RELEASE_KEY}" >/dev/null 2>&1 || true
}
add_exit_handler 'cleanup'

# evaluate_gate OUTFILE -> prints the HTTP status ("000" if no response)
evaluate_gate() {
  local code
  # shellcheck disable=SC2086
  code=$(curl -s -o "$1" -w '%{http_code}' $CURL_TIMEOUT \
    -X POST -H "$(auth_header)" -H "Content-Type: application/json" -d '{}' \
    "${BASE_URL}/api/v1/quality/gates/evaluate/${ARTIFACT_ID}") || code="000"
  echo "$code"
}

# health_row_present: the artifact's health row exists (GET answers 200).
health_row_present() {
  local code
  # shellcheck disable=SC2086
  code=$(curl -s -o "${WORK_DIR}/health.json" -w '%{http_code}' $CURL_TIMEOUT \
    -H "$(auth_header)" \
    "${BASE_URL}/api/v1/quality/health/artifacts/${ARTIFACT_ID}") || code="000"
  [ "$code" = "200" ]
}

# promote OUTFILE -> prints the HTTP status ("000" if no response)
promote() {
  local payload code
  payload=$(jq -n --arg t "$RELEASE_KEY" '{target_repository:$t}')
  # shellcheck disable=SC2086
  code=$(curl -s -o "$1" -w '%{http_code}' $CURL_TIMEOUT \
    -X POST -H "$(auth_header)" -H "Content-Type: application/json" -d "$payload" \
    "${BASE_URL}/api/v1/promotion/repositories/${STAGING_KEY}/artifacts/${ARTIFACT_ID}/promote") \
    || code="000"
  echo "$code"
}

# ---------------------------------------------------------------------------
# Repositories and the artifact.
# ---------------------------------------------------------------------------

begin_test "Create staging repo"
if ! create_local_repo "$STAGING_KEY" "generic"; then
  fail "could not create staging repo"
else
  staging_resp=$(api_get "/api/v1/repositories/${STAGING_KEY}" 2>/dev/null) || staging_resp=""
  STAGING_ID=$(echo "$staging_resp" | jq -r '.id // empty')
  if [ -n "$STAGING_ID" ]; then pass; else fail "could not resolve staging repo id"; fi
fi

begin_test "Create release repo"
if create_local_repo "$RELEASE_KEY" "generic"; then pass
else fail "could not create release repo"; fi

begin_test "Upload a generic file to the staging repo"
printf 'quality gate fixture %s\n' "$RUN_ID" > "${WORK_DIR}/fixture.txt"
# shellcheck disable=SC2086
upload_status=$(curl -s -o "${WORK_DIR}/upload.json" -w '%{http_code}' $CURL_TIMEOUT \
  -X PUT -H "$(auth_header)" -H "Content-Type: text/plain" \
  --data-binary "@${WORK_DIR}/fixture.txt" \
  "${BASE_URL}/api/v1/repositories/${STAGING_KEY}/artifacts/${ARTIFACT_PATH}") || upload_status="000"
if [ "$upload_status" = "200" ] || [ "$upload_status" = "201" ]; then pass
else fail "upload returned ${upload_status}" "body: $(head -c 400 "${WORK_DIR}/upload.json")"; fi

begin_test "Resolve artifact_id"
# shellcheck disable=SC2086
lookup_status=$(curl -s -o "${WORK_DIR}/art.json" -w '%{http_code}' $CURL_TIMEOUT \
  -H "$(auth_header)" \
  "${BASE_URL}/api/v1/repositories/${STAGING_KEY}/artifacts/${ARTIFACT_PATH}") || lookup_status="000"
if [ "$lookup_status" = "200" ]; then
  ARTIFACT_ID=$(jq -er '.id // .artifact_id // empty' < "${WORK_DIR}/art.json" 2>/dev/null || true)
fi
if [ -n "$ARTIFACT_ID" ]; then pass; else fail "could not resolve artifact_id (HTTP ${lookup_status})"; fi

# The upload queues the artifact's quality check, which writes its health row.
# Wait for it; if it has not landed after a third of the budget, queue the
# check again once (it is idempotent) and keep waiting.
begin_test "Artifact has a health row (quality check ran)"
if [ -z "$ARTIFACT_ID" ]; then
  skip "no artifact_id"
else
  first_wait=$(( HEALTH_TIMEOUT / 3 ))
  if wait_until "health row for ${ARTIFACT_ID}" "$first_wait" health_row_present; then
    HEALTH_READY=true
  else
    api_post "/api/v1/quality/checks/trigger" \
      "$(jq -n --arg a "$ARTIFACT_ID" '{artifact_id:$a}')" >/dev/null 2>&1 || true
    if wait_until "health row for ${ARTIFACT_ID} (check re-queued)" \
        "$(( HEALTH_TIMEOUT - first_wait ))" health_row_present; then
      HEALTH_READY=true
    fi
  fi
  if $HEALTH_READY; then
    pass
  else
    fail "no health row for the artifact after ${HEALTH_TIMEOUT}s; a gate cannot be evaluated without it" \
      "last answer: $(head -c 400 "${WORK_DIR}/health.json" 2>/dev/null)"
  fi
fi

# ---------------------------------------------------------------------------
# The strict gate: action block, one required check that cannot run for a
# generic file.
# ---------------------------------------------------------------------------

begin_test "Create blocking gate requiring the ${REQUIRED_CHECK} check"
if [ -z "$STAGING_ID" ]; then
  skip "no staging repo id"
else
  gate_payload=$(jq -n \
    --arg name "$GATE_NAME" \
    --arg desc "Strict E2E gate ${RUN_ID}" \
    --arg rid "$STAGING_ID" \
    --arg chk "$REQUIRED_CHECK" \
    '{name:$name, description:$desc,
      required_checks:[$chk],
      repository_id:$rid,
      enforce_on_promotion:true,
      is_enabled:true,
      action:"block"}')
  # shellcheck disable=SC2086
  gpost_status=$(curl -s -o "${WORK_DIR}/gate.json" -w '%{http_code}' $CURL_TIMEOUT \
    -X POST -H "$(auth_header)" -H "Content-Type: application/json" \
    -d "$gate_payload" \
    "${BASE_URL}/api/v1/quality/gates") || gpost_status="000"
  if [[ ! "$gpost_status" =~ ^2[0-9][0-9]$ ]]; then
    fail "POST /quality/gates returned HTTP ${gpost_status}" "body: $(head -c 400 "${WORK_DIR}/gate.json")"
  else
    GATE_ID=$(jq -er '.id // empty' < "${WORK_DIR}/gate.json" 2>/dev/null || true)
    gate_action=$(jq -r '.action // empty' < "${WORK_DIR}/gate.json")
    if [ -z "$GATE_ID" ]; then
      fail "gate POST returned no id"
    elif [ "$gate_action" != "block" ]; then
      fail "gate stored action='${gate_action}', expected block" "body: $(head -c 400 "${WORK_DIR}/gate.json")"
    else
      pass
    fi
  fi
fi

READY=false
if [ -n "$GATE_ID" ] && [ -n "$ARTIFACT_ID" ] && $HEALTH_READY; then READY=true; fi

begin_test "Strict gate evaluates as VIOLATED on the missing required check"
if ! $READY; then
  skip "missing gate, artifact or health row (failed above)"
else
  eval_status=$(evaluate_gate "${WORK_DIR}/eval.json")
  body=$(cat "${WORK_DIR}/eval.json")
  if [[ ! "$eval_status" =~ ^2[0-9][0-9]$ ]]; then
    fail "evaluate returned HTTP ${eval_status}" "body: $(echo "$body" | head -c 400)"
  else
    is_passed=$(echo "$body" | jq -r 'if .passed == null then "" else (.passed|tostring) end')
    # Load-bearing: the violation is the one this gate's condition produces,
    # not any passed=false.
    req_viol=$(echo "$body" | jq -r --arg c "$REQUIRED_CHECK" '
      [ (.violations // [])[]?
        | select(.rule == "required_checks"
                 and ((.expected // "") + " " + (.message // "") | contains($c))) ]
      | length' 2>/dev/null || echo "0")
    if [ "$is_passed" != "false" ]; then
      fail "strict gate reported passed='${is_passed}', expected false" "body: $(echo "$body" | head -c 600)"
    elif [ "${req_viol:-0}" -lt 1 ]; then
      fail "strict gate passed=false but no required_checks violation naming ${REQUIRED_CHECK}" \
        "body: $(echo "$body" | head -c 600)"
    else
      pass
    fi
  fi
fi

begin_test "Promotion of the violating artifact is refused (403/409/422)"
if ! $READY; then
  skip "missing gate, artifact or health row (failed above)"
else
  promo_status=$(promote "${WORK_DIR}/promo.json")
  case "$promo_status" in
    403|409|422) pass ;;
    *)
      fail "promotion returned HTTP ${promo_status}; a blocking gate that fails must refuse it with 403/409/422" \
        "body: $(head -c 400 "${WORK_DIR}/promo.json")"
      ;;
  esac
fi

# ---------------------------------------------------------------------------
# Loosen the same gate; the same promotion now goes through.
# ---------------------------------------------------------------------------

begin_test "PUT loosens the gate (required_checks:[])"
if [ -z "$GATE_ID" ]; then
  skip "no gate id"
else
  loose_payload=$(jq -n \
    --arg name "$GATE_NAME" \
    --arg rid "$STAGING_ID" \
    '{name:$name, description:"loosened",
      required_checks:[],
      repository_id:$rid,
      enforce_on_promotion:true,
      is_enabled:true,
      action:"block"}')
  # shellcheck disable=SC2086
  put_status=$(curl -s -o "${WORK_DIR}/gate-put.json" -w '%{http_code}' $CURL_TIMEOUT \
    -X PUT -H "$(auth_header)" -H "Content-Type: application/json" \
    -d "$loose_payload" \
    "${BASE_URL}/api/v1/quality/gates/${GATE_ID}") || put_status="000"
  if [[ ! "$put_status" =~ ^2[0-9][0-9]$ ]]; then
    fail "PUT returned HTTP ${put_status}" "body: $(head -c 400 "${WORK_DIR}/gate-put.json")"
  elif [ "$(jq -r '(.required_checks // ["?"]) | length' < "${WORK_DIR}/gate-put.json")" != "0" ]; then
    fail "PUT did not clear required_checks" "body: $(head -c 400 "${WORK_DIR}/gate-put.json")"
  else
    pass
  fi
fi

begin_test "Loosened gate evaluates as PASSED (passed=true)"
if ! $READY; then
  skip "missing gate, artifact or health row (failed above)"
else
  eval2_status=$(evaluate_gate "${WORK_DIR}/eval2.json")
  body2=$(cat "${WORK_DIR}/eval2.json")
  is_passed=$(echo "$body2" | jq -r 'if .passed == null then "" else (.passed|tostring) end')
  if [[ ! "$eval2_status" =~ ^2[0-9][0-9]$ ]]; then
    fail "re-evaluate returned HTTP ${eval2_status}" "body: $(echo "$body2" | head -c 400)"
  elif [ "$is_passed" != "true" ]; then
    fail "loosened gate reported passed='${is_passed}', expected true" "body: $(echo "$body2" | head -c 400)"
  else
    pass
  fi
fi

begin_test "Promotion succeeds after the gate is loosened (promoted=true)"
if ! $READY; then
  skip "missing gate, artifact or health row (failed above)"
else
  promo2_status=$(promote "${WORK_DIR}/promo2.json")
  promoted=$(jq -r 'if .promoted == null then "" else (.promoted|tostring) end' \
    < "${WORK_DIR}/promo2.json" 2>/dev/null || echo "")
  # shellcheck disable=SC2086
  landed_status=$(curl -s -o /dev/null -w '%{http_code}' $CURL_TIMEOUT -H "$(auth_header)" \
    "${BASE_URL}/api/v1/repositories/${RELEASE_KEY}/artifacts/${ARTIFACT_PATH}") || landed_status="000"
  if [[ ! "$promo2_status" =~ ^2[0-9][0-9]$ ]]; then
    fail "promotion after the gate was loosened returned HTTP ${promo2_status}; expected 2xx" \
      "body: $(head -c 400 "${WORK_DIR}/promo2.json")"
  elif [ "$promoted" != "true" ]; then
    fail "promotion returned ${promo2_status} but promoted='${promoted}'" \
      "body: $(head -c 400 "${WORK_DIR}/promo2.json")"
  elif [ "$landed_status" != "200" ]; then
    fail "promotion reported promoted=true but the artifact is not in ${RELEASE_KEY} (HTTP ${landed_status})"
  else
    pass
  fi
fi

end_suite
