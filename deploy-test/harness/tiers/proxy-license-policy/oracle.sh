#!/usr/bin/env bash
# A Remote must apply today's license policy to yesterday's clean verdict.
set -uo pipefail
: "${BASE_URL:?}" "${COMMON_SH:?}" "${DB_CONTAINER:?}" "${TRIVY_PORT:?}" "${DTF_SLOT:?}" "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
begin_suite "proxy-license-policy"
auth_admin
setup_workdir

MOCK="http://127.0.0.1:${TRIVY_PORT}"
JAR="com/example/dtfscan/dtf-clean/1.0.0/dtf-clean-1.0.0.jar"
REPO="lic-${DTF_SLOT}x${RUN_ID##*-}"
POLICIES="/api/v1/sbom/license-policies"
BODY="${WORK_DIR}/body"
HDR="${WORK_DIR}/headers"

setup_failed() { infra_fail "$1"; end_suite; }
sql() {
  docker exec -i "$DB_CONTAINER" psql -X -qAt -U registry -d artifact_registry \
    -v ON_ERROR_STOP=1 -v digest="$DIGEST" -v repo="$REPO_ID"
}
cleanup() {
  # The repository owns the policy. Only remove the verdict seeded by this tier.
  if [ -n "${SEEDED_AT:-}" ]; then
    sql <<<"DELETE FROM proxy_scan_results WHERE checksum_sha256=:'digest'
      AND scan_type='grype' AND repository_id=:'repo';" >/dev/null || true
  fi
  api_delete "/api/v1/repositories/${REPO}" >/dev/null || true
}
set_policy() {
  local data
  data=$(jq -nc --arg repo "$REPO_ID" --arg name "$REPO" --arg denied "$1" --arg allowed "$2" \
    '{repository_id:$repo,name:$name,action:"block",is_enabled:true,allow_unknown:false,
      allowed_licenses:[$allowed],denied_licenses:[$denied]}') || return 1
  api_post "$POLICIES" "$data" | jq -er --arg denied "$1" --arg allowed "$2" --arg repo "$REPO_ID" \
    'select(.is_enabled and .action == "block" and .repository_id == $repo
            and .allow_unknown == false and .allowed_licenses == [$allowed] and .denied_licenses == [$denied]) | .id // empty'
}
pull() {
  STATUS=$(curl -sS --max-time 30 -D "$HDR" -o "$BODY" -w '%{http_code}' \
    "${BASE_URL}/maven/${REPO}/${JAR}") || STATUS=000
  SCAN=$(tr -d '\r' < "$HDR" | awk 'tolower($1)=="x-ak-scan:" {print $2}')
}
expect_clean() {
  pull
  if [ "$STATUS" = 200 ] && [ "$SCAN" = clean ] && [ "$(sha256sum "$BODY" | cut -d' ' -f1)" = "$DIGEST" ]; then
    pass
  else
    fail "expected the mock JAR with a clean verdict, got HTTP ${STATUS}, X-AK-Scan='${SCAN}'"
  fi
}
hits() { curl -fsS --max-time 10 "${MOCK}/__hits?prefix=/maven2/${JAR}" | jq -er '.count'; }

begin_test "Setup: enable scan-on-proxy on a Maven Remote and seed a clean verdict"
DIGEST=$(curl -fsS --max-time 10 "${MOCK}/__sha256/maven2/${JAR}") || setup_failed "mock unreachable"
[[ "$DIGEST" =~ ^[0-9a-f]{64}$ ]] || setup_failed "mock digest unavailable"
create_repo "$REPO" maven remote "http://172.16.${DTF_SLOT}.72/maven2" || setup_failed "create Maven Remote"
add_exit_handler cleanup
REPO_ID=$(api_get "/api/v1/repositories/${REPO}" | jq -er '.id // empty') || setup_failed "read repository ID"
api_put "/api/v1/repositories/${REPO}/security" \
  '{"scan_enabled":true,"scan_on_proxy":true,"proxy_scan_action":"fail_open"}' |
  jq -e '.scan_on_proxy and .proxy_scan_action == "fail_open"' >/dev/null || setup_failed "enable scan-on-proxy"

# fail_open reuses a fresh pinned verdict with NULL scanner_version by TTL.
# On a backend before migration 522, seed just the verdict so the RED run
# reaches the HTTP assertion instead of failing setup on a missing column.
SEEDED_AT=$(sql <<'SQL'
BEGIN;
INSERT INTO proxy_scan_results (checksum_sha256, scan_type, verdict, repository_id,
                                components_cataloged, pin_identity)
VALUES (:'digest','grype','clean',:'repo',1,'maven|dtf-clean|1.0.0')
RETURNING scanned_at;
SELECT EXISTS (SELECT FROM information_schema.columns
               WHERE table_name='proxy_scan_results' AND column_name='license_snapshot') AS has_snapshot \gset
\if :has_snapshot
UPDATE proxy_scan_results SET license_snapshot=ARRAY['GPL-3.0-only'], license_snapshot_at=scanned_at
WHERE checksum_sha256=:'digest' AND scan_type='grype';
\endif
COMMIT;
SQL
) || setup_failed "seed the clean verdict"
[ -n "$SEEDED_AT" ] || setup_failed "missing scan timestamp"
pass

begin_test "CONTROL: the first pull serves the clean JAR"
expect_clean
FIRST_HITS=$(hits) || FIRST_HITS=""

begin_test "FIX #6783: a repository policy denies the cached JAR even with a clean verdict"
POLICY_ID=$(set_policy GPL-3.0-only MIT) || setup_failed "create the blocking license policy"
pull
if [ "$STATUS" = 403 ] && jq -e '.error == "license_blocked" and (.reason | contains("prohibited"))' "$BODY" >/dev/null; then
  pass
else
  fail "expected HTTP 403 license_blocked for a prohibited license, got HTTP ${STATUS}, X-AK-Scan='${SCAN}'"
fi

begin_test "FIX #6783: changing the same blocking policy allows the next pull"
UPDATED_ID=$(set_policy MIT GPL-3.0-only) || setup_failed "update the license policy"
[ "$UPDATED_ID" = "$POLICY_ID" ] || setup_failed "policy update changed its ID"
expect_clean

begin_test "CONTROL: the license decisions reused the original scan and cached bytes"
SCANNED_AT=$(sql <<<"SELECT scanned_at FROM proxy_scan_results
  WHERE checksum_sha256=:'digest' AND scan_type='grype' AND verdict='clean';") || setup_failed "read the stored verdict"
FINAL_HITS=$(hits) || setup_failed "read upstream GET count"
if [ "$SEEDED_AT" = "$SCANNED_AT" ] && [[ "$FIRST_HITS" =~ ^[1-9][0-9]*$ ]] && [ "$FINAL_HITS" = "$FIRST_HITS" ]; then
  pass
else
  fail "scan timestamp '${SEEDED_AT}' -> '${SCANNED_AT}', upstream GETs '${FIRST_HITS}' -> '${FINAL_HITS}'"
fi
end_suite
