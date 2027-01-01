#!/usr/bin/env bash
# Migrate the same Artifactory file into two fresh destinations, comparing
# requested and disabled identity phases and retained history (#7617/#7618).
set -uo pipefail
TIER_DIR="$(cd "$(dirname "$0")" && pwd)"
TEST_ROOT="$(cd "${TIER_DIR}/../../../.." && pwd)"
# shellcheck source=/dev/null
source "${COMMON_SH:-${TEST_ROOT}/tests/lib/common.sh}"
set +e

MIGRATIONS=/api/v1/migrations
SOURCE_REPO=dtfcat-mvn
SOURCE_URL="${MIGRATION_MOCK_URL:-http://mock-artifactory}"
SUFFIX="$(date +%s)-${RANDOM}-${RANDOM}"
ARTIFACT_PATH="dtf/migration/report/1.0/report-1.0.pom"
DEST_REQUESTED="dtf-report-identity-${SUFFIX}"
DEST_DISABLED="dtf-report-content-${SUFFIX}"
MOCK_CONTAINER="ak-dtf${DTF_SLOT:-0}-mock-artifactory"
WORK="$(mktemp -d -t dtf-migration-report-XXXXXX)" || exit 1
STAGED_PATH=""
CONN_ID=""
JOB_IDS=()

api() {
  local method="$1" path="$2"
  shift 2
  curl --silent --show-error --fail-with-body --max-time 10 \
    --request "$method" "${BASE_URL%/}${path}" \
    --header "Authorization: Bearer ${ADMIN_TOKEN}" "$@"
}

cleanup() {
  local job key
  if [[ -n "$CONN_ID" ]]; then
    for job in "${JOB_IDS[@]}"; do
      api POST "${MIGRATIONS}/${job}/cancel" >/dev/null 2>&1 || true
    done
    api DELETE "${MIGRATIONS}/connections/${CONN_ID}" >/dev/null 2>&1 || true
    for key in "$DEST_REQUESTED" "$DEST_DISABLED"; do
      api DELETE "/api/v1/repositories/${key}" >/dev/null 2>&1 || true
    done
  fi
  if [[ -n "$STAGED_PATH" ]]; then
    if [[ -n "${MIGRATION_MOCK_URL:-}" ]]; then
      rm -f -- "$STAGED_PATH"
    else
      docker exec "$MOCK_CONTAINER" rm -f -- "$STAGED_PATH" >/dev/null 2>&1 || true
    fi
  fi
  rm -rf -- "$WORK"
}
trap cleanup EXIT

stage_source() {
  local relative="${SOURCE_REPO}/${ARTIFACT_PATH}"
  local fixture="${TIER_DIR}/fixtures/report-1.0.pom"
  if [[ -n "${MIGRATION_MOCK_URL:-}" ]]; then
    local catalog="${MIGRATION_MOCK_CATALOG_DIR:-}"
    [[ -n "$catalog" ]] || return 1
    local destination="${catalog}/${relative}"
    [[ ! -e "$destination" ]] || return 1
    mkdir -p -- "$(dirname "$destination")" && cp -- "$fixture" "$destination" || return 1
    STAGED_PATH="$destination"
  else
    mkdir -p -- "${WORK}/source/$(dirname "$relative")" &&
      cp -- "$fixture" "${WORK}/source/${relative}" || return 1
    docker cp "${WORK}/source/." "${MOCK_CONTAINER}:/srv/catalog/" || return 1
    STAGED_PATH="/srv/catalog/${relative}"
  fi
}

run_job() {
  local case_name="$1" destination="$2" identities="$3" body job status
  body="$(jq -nc --arg connection "$CONN_ID" --arg source "$SOURCE_REPO" \
    --arg destination "$destination" --argjson identities "$identities" '{
      source_connection_id: $connection,
      job_type: "full",
      config: {
        include_repos: [$source], repo_mappings: {($source): $destination},
        include_users: $identities, include_groups: $identities,
        include_permissions: $identities, import_source_timestamps: true,
        dry_run: false, conflict_resolution: "skip", verify_checksums: true
      }
    }')" || return 1
  api POST "$MIGRATIONS" -H 'Content-Type: application/json' --data "$body" \
    >"${WORK}/${case_name}.job" || return 1
  job="$(jq -er '.id | select(type == "string" and length > 0)' "${WORK}/${case_name}.job")" || return 1
  JOB_IDS+=("$job")
  api POST "${MIGRATIONS}/${job}/start" >"${WORK}/${case_name}.job" || return 1
  for _ in $(seq 1 "${MIGRATION_POLL_ATTEMPTS:-60}"); do
    api GET "${MIGRATIONS}/${job}" --retry 2 --retry-connrefused --retry-max-time 10 \
      --output "${WORK}/${case_name}.job" || return 1
    status="$(jq -er '.status' "${WORK}/${case_name}.job")" || return 1
    case "$status" in
      completed|completed_with_errors|failed|cancelled)
        api GET "${MIGRATIONS}/${job}/report" >"${WORK}/${case_name}.report"
        return $? ;;
    esac
    sleep 1
  done
  return 1
}

report_evidence() {
  local report
  for report in "$WORK"/requested.report "$WORK"/disabled.report; do
    [[ -s "$report" ]] || continue
    printf '%s: ' "${report##*/}"
    jq -c '.summary | {artifacts, identity_phases, history_coverage}' "$report"
  done
}

begin_suite "migration-report-coverage"
begin_test "setup: an Artifactory fixture with one Maven file and no identity or history APIs"
if [[ -z "${ADMIN_TOKEN:-}" ]]; then auth_admin; fi
connection="$(jq -nc --arg name "dtf-report-${SUFFIX}" --arg source_url "$SOURCE_URL" '{
  name: $name, url: $source_url, source_type: "artifactory", auth_type: "basic_auth",
  credentials: {username: "dtf", password: "dtf"}
}')"
if stage_source && api POST "${MIGRATIONS}/connections" -H 'Content-Type: application/json' \
    --data "$connection" >"${WORK}/connection" &&
    CONN_ID="$(jq -er '.id | select(type == "string" and length > 0)' "${WORK}/connection")"; then
  pass
else
  infra_fail "Could not set up the disposable migration source or connection"
  end_suite
  exit $?
fi

begin_test "CONTROL: both jobs transfer exactly one artifact into distinct new destinations"
setup_ok=true
run_job requested "$DEST_REQUESTED" true || setup_ok=false
run_job disabled "$DEST_DISABLED" false || setup_ok=false
if $setup_ok && jq -e '.completed_items == 1 and .failed_items == 0' \
    "${WORK}/requested.job" >/dev/null && jq -e '.completed_items == 1 and .failed_items == 0' \
    "${WORK}/disabled.job" >/dev/null && jq -e '.summary.artifacts.migrated == 1' \
    "${WORK}/requested.report" >/dev/null && jq -e '.summary.artifacts.migrated == 1' \
    "${WORK}/disabled.report" >/dev/null; then
  pass
else
  fail "Expected both live transfers and reports to contain one completed artifact" "$(report_evidence)"
fi

begin_test "FIX #7617: requested identity imports are unsupported while disabled phases are shown explicitly"
if jq -e '.status == "completed_with_errors"' "${WORK}/requested.job" >/dev/null &&
    jq -e '.status == "completed"' "${WORK}/disabled.job" >/dev/null &&
    jq -e '
      .summary.identity_phases | [.users, .groups, .permissions]
      | all(.execution == "unsupported" and .assessment.status == "unassessed"
            and (.assessment | has("source_count") and .source_count == null))
    ' "${WORK}/requested.report" >/dev/null &&
    jq -e '
      .summary.identity_phases | [.users, .groups, .permissions]
      | all(.execution == "disabled" and .assessment.status == "disabled"
            and (.assessment | has("source_count") and .source_count == null))
    ' "${WORK}/disabled.report" >/dev/null; then
  pass
else
  fail "Expected completed_with_errors with unsupported phases versus completed with disabled phases" "$(report_evidence)"
fi

begin_test "FIX #7618: neither report presents missing Artifactory history as a verified empty history"
if jq -se 'length == 2 and all(.[]; .summary.history_coverage |
      .source_type == "artifactory" and .download_events == "not_imported" and
      .security_history == "not_imported" and has("earliest_reliable_at") and
      .earliest_reliable_at == null)' \
    "${WORK}/requested.report" "${WORK}/disabled.report" >/dev/null; then
  pass
else
  fail "Expected download and security history to be marked not_imported, with unknown earliest coverage" "$(report_evidence)"
fi

end_suite
