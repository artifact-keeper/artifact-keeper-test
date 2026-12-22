#!/usr/bin/env bash
# test-dependencytrack-integration.sh -- DependencyTrack integration E2E
#
# Covers Epic 2 sub-task 2.11 (artifact-keeper-test#67). The backend is wired
# to DependencyTrack by its own environment (DEPENDENCY_TRACK_ENABLED / _URL /
# _API_KEY); there is no API to register an integration. When a scan of an
# artifact finishes, the backend submits a CycloneDX SBOM of the scanned
# packages to a DTrack project named after the artifact, and serves DTrack's
# data back under /api/v1/dependency-track/*. The contract this script pins:
#
#   1. GET /status reports the integration enabled and healthy.
#   2. Scanning an artifact creates its project in DTrack (GET /projects).
#   3. The SBOM's components reach that project
#      (GET /projects/{uuid}/components).
#   4. DTrack's findings for a component with known CVEs come back through
#      AK (GET /projects/{uuid}/findings). When AK returns none, DTrack is
#      asked directly: a finding AK does not return is a failure; a DTrack
#      with no vulnerability data for the component is a skip; a DTrack that
#      cannot be asked is an infra failure under RELEASE_GATE=1, else a skip.
#
# Gating
# ------
# SKIPs when DEPENDENCY_TRACK_API_KEY or DEPENDENCY_TRACK_URL is unset: the
# gate exports both only after DTrack has been provisioned. Once they are set,
# a 404, a disabled integration or a 5xx from AK is a failure.
#
# Requires: curl, jq, tar
set -euo pipefail
source "$(dirname "$0")/../lib/common.sh"

begin_suite "dependencytrack-integration"

DTRACK_URL="${DEPENDENCY_TRACK_URL:-}"
DTRACK_KEY="${DEPENDENCY_TRACK_API_KEY:-}"

if [ -z "$DTRACK_KEY" ] || [ -z "$DTRACK_URL" ]; then
  skip_suite "DEPENDENCY_TRACK_API_KEY and/or DEPENDENCY_TRACK_URL not set; DTrack integration not exercised"
fi

SCAN_WAIT=120
# Status 10 s, scan, project 30 s, components 30 s, findings 60 s, DTrack 10 s.
require_wait_budget $(( SCAN_WAIT + 140 )) "scan and DTrack polls"

auth_admin
setup_workdir

DT_API="/api/v1/dependency-track"
REPO_KEY="dtrack-int-${RUN_ID}"
PACKAGE_NAME="dtrack-fixture-${RUN_ID}"
TARBALL_NAME="${PACKAGE_NAME}-1.0.0.tgz"
ARTIFACT_PATH="${PACKAGE_NAME}/1.0.0/${TARBALL_NAME}"
ARTIFACT_ID=""
ARTIFACT_NAME=""
PROJECT_UUID=""

cleanup() {
  api_delete "/api/v1/repositories/${REPO_KEY}" >/dev/null 2>&1 || true
}
add_exit_handler 'cleanup'

# dt_get PATH FILE: GET an AK DependencyTrack route, body to FILE, echo status.
dt_get() {
  curl -s -o "$2" -w '%{http_code}' $CURL_TIMEOUT \
    -H "$(auth_header)" "${BASE_URL}${DT_API}$1" || true
}

# wait_until predicates. Each leaves the last answer in DT_STATUS and its file
# for the failure message.
DT_STATUS="000"
dt_healthy() {
  DT_STATUS=$(dt_get "/status" "${WORK_DIR}/status.json")
  [ "$DT_STATUS" = "200" ] && jq -e '.enabled == true and .healthy == true' "${WORK_DIR}/status.json"
}
dt_project_listed() {
  DT_STATUS=$(dt_get "/projects" "${WORK_DIR}/projects.json")
  [ "$DT_STATUS" = "200" ] || return 1
  PROJECT_UUID=$(jq -r --arg n "$ARTIFACT_NAME" 'first(.[] | select(.name == $n) | .uuid) // empty' "${WORK_DIR}/projects.json")
  [ -n "$PROJECT_UUID" ]
}
dt_has_lodash() {
  DT_STATUS=$(dt_get "/projects/${PROJECT_UUID}/components" "${WORK_DIR}/components.json")
  [ "$DT_STATUS" = "200" ] &&
    jq -e 'any(.[]; .name == "lodash" and .version == "4.17.4")' "${WORK_DIR}/components.json"
}
# AK relays DTrack's finding objects, so one filter reads both answers.
has_lodash_finding() {
  jq -e 'any(.[]; .component.name == "lodash" and (.vulnerability.vulnId | length > 0))' "$1" >/dev/null 2>&1
}
dt_has_findings() {
  DT_STATUS=$(dt_get "/projects/${PROJECT_UUID}/findings" "${WORK_DIR}/findings.json")
  [ "$DT_STATUS" = "200" ] && has_lodash_finding "${WORK_DIR}/findings.json"
}

# dtrack_not_askable MSG: Dependency-Track gave no usable answer to the direct
# request, so nothing was evaluated. In the release gate that is an infra
# failure, because a lane that evaluated nothing must not go green. Elsewhere it
# is a visible skip.
dtrack_not_askable() {
  local msg="$1; findings passthrough not evaluated"
  if [ "${RELEASE_GATE:-0}" = "1" ]; then
    infra_fail "$msg"
  else
    skip "$msg"
  fi
}

# judge_missing_findings: AK returned no lodash finding. Ask DTrack itself for
# the same project, with the request the backend's client makes, to tell a
# broken passthrough from a DTrack that has no vulnerability data.
judge_missing_findings() {
  local direct="${WORK_DIR}/dtrack-direct.json" status rc=0
  if [ "$DT_STATUS" != "200" ]; then
    fail "GET ${DT_API}/projects/${PROJECT_UUID}/findings returned HTTP ${DT_STATUS}, expected 200" \
      "body: $(head -c 400 "${WORK_DIR}/findings.json" 2>/dev/null)"
    return 0
  fi
  status=$(curl -s -o "$direct" -w '%{http_code}' --connect-timeout 5 --max-time 10 \
    -H "X-Api-Key: ${DTRACK_KEY}" \
    "${DTRACK_URL%/}/api/v1/finding/project/${PROJECT_UUID}?pageSize=500&pageNumber=1") || rc=$?
  if [ "$rc" != "0" ]; then
    dtrack_not_askable "could not ask Dependency-Track directly (connection failed, curl exit ${rc})"
  elif [ "$status" != "200" ]; then
    dtrack_not_askable "Dependency-Track answered HTTP ${status} to a direct findings request"
  elif ! jq -e 'type == "array"' "$direct" >/dev/null 2>&1; then
    dtrack_not_askable "Dependency-Track answered HTTP 200 without a JSON findings list"
  elif ! has_lodash_finding "$direct"; then
    skip "Dependency-Track has no vulnerability data for lodash 4.17.4 in this deploy; findings passthrough not evaluated"
  elif dt_has_findings; then
    # DTrack finished its analysis between the last poll and the direct request.
    pass
  else
    fail "Dependency-Track has a finding for lodash 4.17.4 that GET ${DT_API}/projects/${PROJECT_UUID}/findings does not return" \
      "AK (HTTP ${DT_STATUS}): $(head -c 400 "${WORK_DIR}/findings.json" 2>/dev/null)
Dependency-Track (HTTP ${status}): $(head -c 400 "$direct" 2>/dev/null)"
  fi
}

begin_test "DependencyTrack integration is enabled and healthy"
if wait_until "GET ${DT_API}/status reports healthy" 10 dt_healthy; then
  pass
else
  fail "GET ${DT_API}/status returned HTTP ${DT_STATUS}; expected 200 with enabled=true and healthy=true" \
    "body: $(head -c 400 "${WORK_DIR}/status.json" 2>/dev/null)"
fi

# lodash 4.17.4 carries known CVEs (CVE-2019-10744 among them).
begin_test "Build lodash 4.17.4 fixture"
mkdir -p "${WORK_DIR}/pkg"
cat > "${WORK_DIR}/pkg/package.json" <<JSON
{ "name": "${PACKAGE_NAME}", "version": "1.0.0",
  "dependencies": { "lodash": "4.17.4" } }
JSON
cat > "${WORK_DIR}/pkg/package-lock.json" <<JSON
{ "name": "${PACKAGE_NAME}", "version": "1.0.0",
  "lockfileVersion": 2, "requires": true,
  "packages": {
    "": { "name": "${PACKAGE_NAME}", "version": "1.0.0",
          "dependencies": { "lodash": "4.17.4" } },
    "node_modules/lodash": { "version": "4.17.4",
      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.4.tgz",
      "integrity": "sha1-eCA6TRwyLuHBHJgwGu1myF0sR4U=" } } }
JSON
if tar -czf "${WORK_DIR}/${TARBALL_NAME}" -C "${WORK_DIR}" pkg 2>/dev/null; then
  pass
else
  fail "could not build fixture tarball"
fi

begin_test "Create repo and upload fixture"
if create_local_repo "$REPO_KEY" "generic"; then
  up_status=$(curl -s -o /dev/null -w '%{http_code}' $CURL_TIMEOUT \
    -X PUT -H "$(auth_header)" -H "Content-Type: application/gzip" \
    --data-binary "@${WORK_DIR}/${TARBALL_NAME}" \
    "${BASE_URL}/api/v1/repositories/${REPO_KEY}/artifacts/${ARTIFACT_PATH}") || up_status="000"
  case "$up_status" in
    200|201) pass ;;
    *)       fail "fixture upload returned HTTP ${up_status}" ;;
  esac
else
  fail "could not create repo ${REPO_KEY}"
fi

begin_test "Resolve artifact id and name"
art_resp=$(api_get "/api/v1/repositories/${REPO_KEY}/artifacts/${ARTIFACT_PATH}" 2>/dev/null || true)
ARTIFACT_ID=$(echo "$art_resp" | jq -r '.id // empty' 2>/dev/null || echo "")
ARTIFACT_NAME=$(echo "$art_resp" | jq -r '.name // empty' 2>/dev/null || echo "")
# The project is looked up by artifact name, so the name must be this run's.
if [ -n "$ARTIFACT_ID" ] && [[ "$ARTIFACT_NAME" == *"$RUN_ID"* ]]; then
  pass
else
  fail "could not resolve this run's artifact (id='${ARTIFACT_ID}' name='${ARTIFACT_NAME}')"
  ARTIFACT_ID=""
fi

begin_test "Scan the artifact"
if [ -z "$ARTIFACT_ID" ]; then
  skip "no artifact id"
else
  rc=0
  trigger_and_wait_scan "$ARTIFACT_ID" "$SCAN_WAIT" >/dev/null || rc=$?
  if [ "$rc" = "0" ]; then
    pass
  else
    fail "scan did not finish (rc=${rc}: 1 trigger refused, 2 no scanner or no scan row, 3 still running after ${SCAN_WAIT}s); the backend submits to DTrack only after a scan"
  fi
fi

begin_test "Scan creates the artifact's DTrack project"
if [ -z "$ARTIFACT_ID" ]; then
  skip "no artifact id"
elif wait_until "DTrack project ${ARTIFACT_NAME}" 30 dt_project_listed; then
  pass
else
  fail "GET ${DT_API}/projects (HTTP ${DT_STATUS}) lists no project named '${ARTIFACT_NAME}'" \
    "body: $(head -c 400 "${WORK_DIR}/projects.json" 2>/dev/null)"
fi

begin_test "DTrack project holds the scanned component"
if [ -z "$PROJECT_UUID" ]; then
  skip "no DTrack project"
elif wait_until "lodash 4.17.4 in DTrack project ${PROJECT_UUID}" 30 dt_has_lodash; then
  pass
else
  fail "GET ${DT_API}/projects/${PROJECT_UUID}/components (HTTP ${DT_STATUS}) does not hold lodash 4.17.4" \
    "body: $(head -c 400 "${WORK_DIR}/components.json" 2>/dev/null)"
fi

begin_test "DTrack findings for lodash 4.17.4 come back through AK"
if [ -z "$PROJECT_UUID" ]; then
  skip "no DTrack project"
elif wait_until "findings in DTrack project ${PROJECT_UUID}" 60 dt_has_findings; then
  pass
else
  judge_missing_findings
fi

end_suite
