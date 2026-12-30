#!/usr/bin/env bash
# =============================================================================
# tiers/promotion-uncarried-copy-scanned/oracle.sh  (artifact-keeper#7403)
# =============================================================================
# run.sh has stood up `storage.filesystem` with RATE_LIMIT_ENABLED=false and
# exported BASE_URL, ADMIN_USER, ADMIN_PASS, RUN_ID, DTF_SLOT, DB_CONTAINER,
# RELEASE_GATE=1, JUNIT_OUTPUT_DIR and COMMON_SH. The backend scans with its
# bundled Grype, in process (the scan queue is off by default).
#
# A promoted copy whose source has no scan verdict to carry is scanned in a
# target that scans uploads, so the target's `block_unscanned` policy serves
# it once scanned. See the manifest for the bug.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${DTF_SLOT:?}"; : "${DB_CONTAINER:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
set +e

begin_suite "promotion-uncarried-copy-scanned"
auth_admin
require_cmd python3

WORK="$(mktemp -d)"
SUF="${RUN_ID##*-}-$$"
SLUG="${DTF_SLOT}${SUF//[^0-9a-z]/}"
STG="pucs-stg-${SLUG}"
REL="pucs-rel-${SLUG}"
GROUP="com/example/pucs"
POLICY_ID=""
SCAN_WAIT=150

cleanup() {
  [ -n "$POLICY_ID" ] && api_delete "/api/v1/security/policies/${POLICY_ID}" >/dev/null 2>&1
  api_delete "/api/v1/repositories/${REL}" >/dev/null 2>&1
  api_delete "/api/v1/repositories/${STG}" >/dev/null 2>&1
  rm -rf "$WORK"
}
add_exit_handler "cleanup"

# code OUT CURL_ARGS... -> HTTP status, body in OUT
code() {
  local out="$1"; shift
  curl -s $CURL_TIMEOUT -o "$out" -w '%{http_code}' "$@" 2>/dev/null || echo 000
}
admin() { code "$@" -H "Authorization: Bearer ${ADMIN_TOKEN}"; }
psql_q() { docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tAc "$1" 2>/dev/null | tr -d '[:space:]'; }
jar_path() { echo "${GROUP}/$1/1.0/$1-1.0.jar"; }

# make_jar NAME -> a real jar (zip) with a manifest and Maven pom.properties
make_jar() {
  python3 - "$WORK/$1.jar" "$1" "$SLUG" <<'PY'
import sys, zipfile
out, name, slug = sys.argv[1:4]
with zipfile.ZipFile(out, "w") as z:
    z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nCreated-By: dtf\n")
    z.writestr(f"META-INF/maven/com.example.pucs/{name}/pom.properties",
               f"groupId=com.example.pucs\nartifactId={name}\nversion=1.0\n")
    z.writestr(f"com/example/pucs/{name}.txt", f"{name} {slug}\n")
PY
}

deploy() { # REPO NAME -> HTTP status of the Maven PUT
  admin "$WORK/put" -X PUT --data-binary "@$WORK/$2.jar" "${BASE_URL}/maven/$1/$(jar_path "$2")"
}
artifact_id() { # REPO NAME
  psql_q "SELECT a.id FROM artifacts a JOIN repositories r ON r.id = a.repository_id \
          WHERE r.key = '$1' AND a.path = '$(jar_path "$2")' AND NOT a.is_deleted"
}
download() { # NAME -> HTTP status of an anonymous GET from the release repository
  code "$WORK/get" "${BASE_URL}/maven/${REL}/$(jar_path "$1")"
}
served() { [ "$(download "$1")" = "200" ]; }
scan_rows() { # NAME -> "<status>,..." of the release copy's scans
  local id; id="$(artifact_id "$REL" "$1")"
  [ -n "$id" ] || { echo "no-copy"; return; }
  admin "$WORK/scans" "${BASE_URL}/api/v1/security/artifacts/${id}/scans" >/dev/null
  jq -r '[(.items // [])[].status] | join(",")' "$WORK/scans" 2>/dev/null
}

# Wait for NAME to be served from the release repository, then say what the
# copy's scans and the last download were
await_served() {
  local name="$1" got
  if wait_until "${name} served from ${REL}" "$SCAN_WAIT" served "$name"; then
    pass
  else
    got="$(download "$name")"
    fail "after ${SCAN_WAIT} s the copy still answers ${got} ($(head -c 160 "$WORK/get" | tr -c '[:print:]' '.')), its scans: [$(scan_rows "$name")]"
  fi
}

begin_test "setup: an unscanned staging repository, a release repository that scans uploads under a block_unscanned policy"
ok=1; err=""
create_repo "$STG" maven local || { ok=0; err="${err} create:${STG}"; }
create_repo "$REL" maven local || { ok=0; err="${err} create:${REL}"; }
st="$(admin "$WORK/sec" -X PUT -H 'Content-Type: application/json' \
  -d '{"scan_enabled":true,"scan_on_upload":true,"block_on_policy_violation":true,"severity_threshold":"high"}' \
  "${BASE_URL}/api/v1/repositories/${REL}/security")"
[ "$st" = "200" ] || { ok=0; err="${err} security:${st}"; }
REL_ID="$(psql_q "SELECT id FROM repositories WHERE key = '${REL}'")"
st="$(admin "$WORK/pol" -X POST -H 'Content-Type: application/json' \
  -d "{\"name\":\"pucs-${SLUG}\",\"repository_id\":\"${REL_ID}\",\"max_severity\":\"high\",\"block_unscanned\":true,\"block_on_fail\":true}" \
  "${BASE_URL}/api/v1/security/policies")"
POLICY_ID="$(jq -r '.id // empty' "$WORK/pol" 2>/dev/null)"
[ -n "$POLICY_ID" ] || { ok=0; err="${err} policy:${st}"; }
for n in ctl single bulk; do
  make_jar "$n" || { ok=0; err="${err} jar:${n}"; }
done
for n in single bulk; do
  st="$(deploy "$STG" "$n")"
  case "$st" in 200|201) ;; *) ok=0; err="${err} deploy:${n}:${st}";; esac
done
if [ "$ok" = 1 ]; then pass; else infra_fail "setup failed:${err}"; end_suite; fi

begin_test "CONTROL: the staging jars have no scan, a jar deployed straight to the release repository is scanned and served"
st="$(deploy "$REL" ctl)"
case "$st" in
  200|201) await_served ctl ;;
  *) fail "deploy to ${REL} answered ${st}" ;;
esac
SRC_SCANS="$(psql_q "SELECT COUNT(*) FROM scan_results s JOIN artifacts a ON a.id = s.artifact_id JOIN repositories r ON r.id = a.repository_id WHERE r.key = '${STG}'")"
[ "$SRC_SCANS" = "0" ] || echo "   staging scans: ${SRC_SCANS}"

begin_test "FIX #7403: a single promotion of a never scanned jar answers no verdict carried and a scan queued"
SRC="$(artifact_id "$STG" single)"
st="$(admin "$WORK/promo" -X POST -H 'Content-Type: application/json' \
  -d "{\"target_repository\":\"${REL}\"}" \
  "${BASE_URL}/api/v1/promotion/repositories/${STG}/artifacts/${SRC}/promote")"
state="$(jq -c '{promoted, carried: .scan_state.verdict_carried, queued: .scan_state.scan_queued}' "$WORK/promo" 2>/dev/null)"
if [ "$st" = "200" ] && [ "$state" = '{"promoted":true,"carried":false,"queued":true}' ]; then
  pass
else
  fail "promote answered ${st} ${state} ($(head -c 300 "$WORK/promo"))"
fi

begin_test "FIX #7403: the single promotion's copy is scanned in the release repository and served"
await_served single

begin_test "FIX #7403: a bulk promotion's copy is scanned in the release repository and served"
SRC="$(artifact_id "$STG" bulk)"
st="$(admin "$WORK/promo" -X POST -H 'Content-Type: application/json' \
  -d "{\"target_repository\":\"${REL}\",\"artifact_ids\":[\"${SRC}\"]}" \
  "${BASE_URL}/api/v1/promotion/repositories/${STG}/promote")"
if [ "$st" = "200" ] && [ "$(jq -r '.promoted' "$WORK/promo" 2>/dev/null)" = "1" ]; then
  await_served bulk
else
  fail "bulk promote answered ${st} ($(head -c 300 "$WORK/promo"))"
fi

end_suite
