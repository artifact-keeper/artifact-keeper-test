#!/usr/bin/env bash
# =============================================================================
# tiers/artifact-content-updated-at/oracle.sh  (artifact-keeper-web#1042)
# =============================================================================
# run.sh has stood up `storage.filesystem` with RATE_LIMIT_ENABLED=false and
# exported BASE_URL, ADMIN_USER, ADMIN_PASS, RUN_ID, DTF_SLOT, RELEASE_GATE=1,
# JUNIT_OUTPUT_DIR and COMMON_SH.
#
# A replacement of an artifact's bytes in place is reported as
# `content_updated_at`. See the manifest for the bug.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${DTF_SLOT:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
set +e

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

SUF="${RUN_ID##*-}-$$"
SLUG="${DTF_SLOT}${SUF//[^0-9a-z]/}"
REPO="acua-${SLUG}"

# code OUT CURL_ARGS... -> HTTP status, body in OUT
code() {
  local out="$1"; shift
  curl -s $CURL_TIMEOUT --path-as-is -o "$out" -w '%{http_code}' "$@" 2>/dev/null || echo 000
}
admin() { code "$@" -H "Authorization: Bearer ${ADMIN_TOKEN}"; }
ART="${BASE_URL}/api/v1/repositories/${REPO}/artifacts"

begin_suite "artifact-content-updated-at"
auth_admin

admin "${WORK}/repo" -X POST -H 'Content-Type: application/json' \
  -d "{\"key\":\"${REPO}\",\"name\":\"${REPO}\",\"format\":\"generic\",\"repo_type\":\"local\",\"is_public\":false}" \
  "${BASE_URL}/api/v1/repositories" >/dev/null
if [ -z "$(jq -r '.id // empty' "${WORK}/repo" 2>/dev/null)" ]; then
  begin_test "setup: create the repository"
  infra_fail "$(head -c 300 "${WORK}/repo")"
  end_suite
fi

STEPS=""
put() { # PATH CONTENT OUT
  local c
  c="$(admin "$3" -X PUT -H 'Content-Type: application/octet-stream' --data-binary "$2" "${ART}/$1")"
  [[ "$c" == 2?? ]] || STEPS="${STEPS} PUT $1=${c}"
}
del() { # PATH
  local c
  c="$(admin "${WORK}/del" -X DELETE "${ART}/$1")"
  [[ "$c" == 2?? ]] || STEPS="${STEPS} DELETE $1=${c}"
}
meta() { # PATH OUT
  local c
  c="$(admin "$2" "${ART}/$1")"
  [ "$c" = 200 ] || STEPS="${STEPS} GET $1=${c}"
}
# value FILE -> content_updated_at as JSON text, `missing` when absent
value() { jq -r 'if has("content_updated_at") then (.content_updated_at | tostring) else "missing" end' "$1" 2>/dev/null; }

put replaced.sh "dtf first bytes ${SLUG}" "${WORK}/first"
put same.sh "dtf same bytes ${SLUG}" "${WORK}/same-first"
del replaced.sh
del same.sh
put replaced.sh "dtf OTHER bytes ${SLUG}" "${WORK}/second"
put same.sh "dtf same bytes ${SLUG}" "${WORK}/same-second"
meta replaced.sh "${WORK}/meta"
meta same.sh "${WORK}/same-meta"
ID="$(jq -r '.id // empty' "${WORK}/meta" 2>/dev/null)"
c="$(admin "${WORK}/byid" "${BASE_URL}/api/v1/artifacts/${ID}")"
[ "$c" = 200 ] || STEPS="${STEPS} by-id=${c}"
c="$(admin "${WORK}/list" "${ART}?per_page=100")"
[ "$c" = 200 ] || STEPS="${STEPS} listing=${c}"
if [ -n "$STEPS" ]; then
  begin_test "setup: upload, delete and re-upload"
  infra_fail "failed:${STEPS} $(head -c 300 "${WORK}/second")"
  end_suite
fi
jq '.items[] | select(.path == "replaced.sh")' "${WORK}/list" > "${WORK}/row" 2>/dev/null

begin_test "CONTROL: the re-upload after the delete revives the same artifact"
if [ "$ID" = "$(jq -r .id "${WORK}/first")" ] && [ "$(jq -r .created_at "${WORK}/meta")" = "$(jq -r .created_at "${WORK}/first")" ]; then pass
else fail "id ${ID} vs $(jq -r .id "${WORK}/first"), created_at $(jq -r .created_at "${WORK}/meta") vs $(jq -r .created_at "${WORK}/first")"; fi

begin_test "FIX #7540: a first upload reports content_updated_at null"
got="$(value "${WORK}/first")"
if [ "$got" = null ]; then pass; else fail "content_updated_at '${got}' (want null)" "$(head -c 400 "${WORK}/first")"; fi

begin_test "FIX #7540: other bytes after a delete set content_updated_at after created_at"
got="$(value "${WORK}/meta")"
if [ "$got" != missing ] && [ "$got" != null ] && \
   jq -e '(.content_updated_at | sub("\\.[0-9]+"; "") | fromdateiso8601) >= (.created_at | sub("\\.[0-9]+"; "") | fromdateiso8601)' "${WORK}/meta" >/dev/null 2>&1; then pass
else fail "content_updated_at '${got}', created_at $(jq -r .created_at "${WORK}/meta")" "$(head -c 400 "${WORK}/meta")"; fi

begin_test "FIX #7540: the by-id read, the listing and the upload response agree"
if [ "$got" != missing ] && [ "$got" != null ] && [ "$(value "${WORK}/byid")" = "$got" ] && [ "$(value "${WORK}/row")" = "$got" ] && [ "$(value "${WORK}/second")" = "$got" ]; then pass
else fail "path '${got}', by id '$(value "${WORK}/byid")', listing '$(value "${WORK}/row")', PUT '$(value "${WORK}/second")'"; fi

begin_test "FIX #7540: the same bytes after a delete leave content_updated_at null"
got="$(value "${WORK}/same-meta")"
if [ "$got" = null ]; then pass; else fail "content_updated_at '${got}' (want null)" "$(head -c 400 "${WORK}/same-meta")"; fi

end_suite
