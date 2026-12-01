#!/usr/bin/env bash
# =============================================================================
# tiers/builds-api/oracle.sh - the /api/v1/builds routes added for web#618:
#   delete (artifact-keeper#6096), list filters (#6097)
# =============================================================================
# run.sh has stood up `storage.filesystem` with RATE_LIMIT_ENABLED=false and
# exported BASE_URL, DB_CONTAINER, ADMIN_USER, ADMIN_PASS, RUN_ID, DTF_SLOT,
# RELEASE_GATE=1, JUNIT_OUTPUT_DIR, COMMON_SH.
#
# Principals:
#   O   signed-in user, creates its builds (sessions pass every scope check)
#   OW  O's API token with write:artifacts only
#   X   another signed-in user
#   AT  admin session, ATS an admin token restricted to repository P
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${DB_CONTAINER:?}"; : "${COMMON_SH:?}"
: "${DTF_SLOT:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"

SUF="${RUN_ID##*-}-$$"
SLOT="$DTF_SLOT"
PRE="bapi-${SLOT}-${SUF}"
P="${PRE}-repo"
PW="Bapi_${SUF}_Aa1!"
O_USER="${PRE}-o"
X_USER="${PRE}-x"

WORK="$(mktemp -d -t dtf-bapi-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

# req METHOD PATH TOKEN [JSON] -> HTTP code; body in $WORK/body.
req() {
  local method="$1" path="$2" tok="$3" data="${4:-}"
  local -a args=(-s "${CURL_TIMEOUT_ARGS[@]}" -X "$method" -o "$WORK/body" -w '%{http_code}')
  [ -n "$tok" ] && args+=(-H "Authorization: Bearer ${tok}")
  [ -n "$data" ] && args+=(-H 'Content-Type: application/json' --data "$data")
  : > "$WORK/body"
  curl "${args[@]}" "${BASE_URL}${path}" 2>/dev/null || echo 000
}
body() { head -c 300 "$WORK/body" 2>/dev/null || true; }
jb() { jq -r "$1" "$WORK/body" 2>/dev/null || true; }
jbc() { jq -c "$1" "$WORK/body" 2>/dev/null || true; }
db() { docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -Atc "$1" 2>/dev/null | tr -d '[:space:]' || echo "?"; }

setup_ok() { # WHAT CODE
  if [ "${2:0:1}" != "2" ]; then
    begin_test "setup: ${1}"
    infra_fail "${1}: HTTP ${2}" "$(body)"
    end_suite
  fi
}

# mkbuild TOKEN NAME NUMBER -> build id on stdout
mkbuild() {
  local c
  c="$(req POST /api/v1/builds "$1" "$(jq -nc --arg n "$2" --argjson b "$3" '{name:$n,build_number:$b}')")"
  setup_ok "create build ${2} #${3}" "$c"
  jb '.id // empty'
}
exists() { db "SELECT count(*) FROM builds WHERE id='${1}';"; }
build_status() { db "SELECT status FROM builds WHERE id='${1}';"; }
build_arts() { db "SELECT count(*) FROM build_artifacts WHERE build_id='${1}';"; }
# audit_rows BUILD_ID BULK -> BUILD_DELETED rows for that build with that
# `bulk` flag and the expected actor, polled: the audit write is best effort
# and lands after the response
audit_rows() {
  local n=0 _
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    n="$(db "SELECT count(*) FROM audit_log WHERE action='BUILD_DELETED' AND resource_type='build'
      AND resource_id='${1}' AND (details->>'bulk')::boolean = ${2} AND user_id='${3}';")"
    [ "$n" = "1" ] && break
    sleep 1
  done
  echo "$n"
}
art_json() { jq -nc --arg p "${PRE}/dist/a.jar" '{artifacts:[{name:"a.jar",path:$p,checksum_sha256:("a"*64),size_bytes:1}]}'; }

begin_suite "builds-api"

# =============================================================================
# SETUP
# =============================================================================
auth_admin
AT="$ADMIN_TOKEN"

for u in "$O_USER" "$X_USER"; do
  if ! create_test_user_with_retry "$u" "$PW" "${u}@t.test" >/dev/null; then
    begin_test "setup: create user ${u}"; infra_fail "could not create user ${u}"; end_suite
  fi
done
OT="$(login_as "$O_USER" "$PW")" || true
XT="$(login_as "$X_USER" "$PW")" || true
if [ -z "$OT" ] || [ -z "$XT" ]; then
  begin_test "setup: log in the test users"; infra_fail "a login returned no token"; end_suite
fi
O_ID="$(db "SELECT id FROM users WHERE username='${O_USER}';")"

c="$(req POST /api/v1/repositories "$AT" "$(jq -nc --arg k "$P" '{key:$k,name:$k,format:"generic",repo_type:"local",is_public:true}')")"
setup_ok "create repo ${P}" "$c"
P_ID="$(db "SELECT id FROM repositories WHERE key='${P}';")"

c="$(req POST /api/v1/auth/tokens "$OT" "$(jq -nc --arg n "${PRE}-ow" '{name:$n,scopes:["write:artifacts"],expires_in_days:1}')")"
setup_ok "mint ${O_USER} a write:artifacts token" "$c"
OW="$(jb '.token // empty')"
c="$(req POST /api/v1/auth/tokens "$AT" "$(jq -nc --arg n "${PRE}-ats" --arg r "$P_ID" '{name:$n,scopes:["*"],expires_in_days:1,repo_selector:{match_repos:[$r]}}')")"
setup_ok "mint the admin a token restricted to ${P}" "$c"
ATS="$(jb '.token // empty')"
SCOPED_ROWS="$(db "SELECT count(*) FROM api_tokens WHERE name='${PRE}-ats' AND repo_selector IS NOT NULL;")"
if [ -z "$OW" ] || [ -z "$ATS" ] || [ "$SCOPED_ROWS" != "1" ]; then
  begin_test "setup: mint API tokens"; infra_fail "OW='${OW:0:6}' ATS='${ATS:0:6}' scoped rows=${SCOPED_ROWS}" "$(body)"; end_suite
fi

B1="$(mkbuild "$OT" "${PRE}-a" 1)"
B2="$(mkbuild "$OT" "${PRE}-a" 2)"
B3="$(mkbuild "$OT" "${PRE}-a" 3)"
BX="$(mkbuild "$XT" "${PRE}-x" 1)"
BS="$(mkbuild "$ATS" "${PRE}-s" 1)"
for b in "$B1" "$B2" "$B3" "$BX" "$BS"; do
  [ "${#b}" = "36" ] || { begin_test "setup: build ids"; infra_fail "a build id is missing: '${b}'"; end_suite; }
done
c="$(req POST "/api/v1/builds/${B1}/artifacts" "$OT" "$(art_json)")"
setup_ok "attach an artifact to ${B1}" "$c"
UNKNOWN="$(db "SELECT gen_random_uuid();")"

# =============================================================================
# FIX artifact-keeper#6096 - delete build records
# =============================================================================
begin_test "FIX #6096: another user DELETE /builds/{id} -> 403, build kept"
c="$(req DELETE "/api/v1/builds/${B1}" "$XT")"
if [ "$c" = "403" ] && [ "$(exists "$B1")" = "1" ]; then pass
else fail "non-owner delete: HTTP ${c} (want 403), rows=$(exists "$B1")" "$(body)"; fi

begin_test "FIX #6096: the creator's write:artifacts token -> 403 on DELETE and on bulk, build kept"
c1="$(req DELETE "/api/v1/builds/${B1}" "$OW")"
c2="$(req POST /api/v1/builds/delete "$OW" "$(jq -nc --arg a "$B1" '{ids:[$a]}')")"
if [ "$c1" = "403" ] && [ "$c2" = "403" ] && [ "$(exists "$B1")" = "1" ]; then pass
else fail "write-only token: DELETE ${c1}, bulk ${c2} (want 403, 403), rows=$(exists "$B1")" "$(body)"; fi

begin_test "FIX #6096: the creator DELETE /builds/{id} -> 204, then GET and DELETE 404, artifact list gone"
c1="$(req DELETE "/api/v1/builds/${B1}" "$OT")"
c2="$(req GET "/api/v1/builds/${B1}" "$OT")"
c3="$(req DELETE "/api/v1/builds/${B1}" "$OT")"
if [ "$c1" = "204" ] && [ "$c2" = "404" ] && [ "$c3" = "404" ] && [ "$(exists "$B1")" = "0" ] && [ "$(build_arts "$B1")" = "0" ]; then pass
else fail "owner delete: DELETE ${c1} (want 204), GET ${c2} (want 404), second DELETE ${c3} (want 404), rows=$(exists "$B1"), artifacts=$(build_arts "$B1")" "$(body)"; fi

begin_test "FIX #6096: a single delete writes one BUILD_DELETED audit row (bulk false, the creator as actor)"
n="$(audit_rows "$B1" false "$O_ID")"
if [ "$n" = "1" ]; then pass; else fail "BUILD_DELETED rows for ${B1}: ${n} (want 1)"; fi

begin_test "FIX #6096: bulk own, foreign, unknown and a duplicate -> 200, a result per id in request order"
c="$(req POST /api/v1/builds/delete "$OT" "$(jq -nc --arg a "$B2" --arg x "$BX" --arg u "$UNKNOWN" '{ids:[$a,$x,$u,$a]}')")"
got_del="$(jbc '.deleted')"
got_fail="$(jbc '[.failed[] | [.id, .reason]]')"
want_del="$(jq -nc --arg a "$B2" '[$a]')"
want_fail="$(jq -nc --arg x "$BX" --arg u "$UNKNOWN" '[[$x,"forbidden"],[$u,"not_found"]]')"
if [ "$c" = "200" ] && [ "$got_del" = "$want_del" ] && [ "$got_fail" = "$want_fail" ] \
   && [ "$(exists "$B2")" = "0" ] && [ "$(exists "$BX")" = "1" ]; then pass
else fail "bulk: HTTP ${c}, deleted ${got_del} (want ${want_del}), failed ${got_fail} (want ${want_fail}), own rows=$(exists "$B2"), foreign rows=$(exists "$BX")" "$(body)"; fi

begin_test "FIX #6096: a bulk delete writes BUILD_DELETED with bulk true"
n="$(audit_rows "$B2" true "$O_ID")"
if [ "$n" = "1" ]; then pass; else fail "BUILD_DELETED rows for ${B2}: ${n} (want 1)"; fi

begin_test "FIX #6096: bulk with 0 ids and with 101 distinct ids -> 400, nothing deleted"
c1="$(req POST /api/v1/builds/delete "$OT" '{"ids":[]}')"
IDS101="$(db "SELECT json_agg(id) FROM (SELECT '${B3}'::uuid AS id UNION ALL SELECT gen_random_uuid() FROM generate_series(1,100)) t;")"
c2="$(req POST /api/v1/builds/delete "$OT" "{\"ids\":${IDS101}}")"
if [ "$c1" = "400" ] && [ "$c2" = "400" ] && [ "$(exists "$B3")" = "1" ]; then pass
else fail "bulk size: 0 ids ${c1}, 101 ids ${c2} (want 400, 400), rows=$(exists "$B3")" "$(body)"; fi

begin_test "FIX #6096: a repository-scoped admin token gets 403 on another user's build for DELETE, PUT and POST artifacts, nothing changes"
before_status="$(build_status "$BX")"
c1="$(req DELETE "/api/v1/builds/${BX}" "$ATS")"
c2="$(req PUT "/api/v1/builds/${BX}" "$ATS" '{"status":"failed"}')"
c3="$(req POST "/api/v1/builds/${BX}/artifacts" "$ATS" "$(art_json)")"
c4="$(req POST /api/v1/builds/delete "$ATS" "$(jq -nc --arg x "$BX" '{ids:[$x]}')")"
f4="$(jb '.failed[0].reason // empty')"
if [ "$c1" = "403" ] && [ "$c2" = "403" ] && [ "$c3" = "403" ] && [ "$c4" = "200" ] && [ "$f4" = "forbidden" ] \
   && [ "$(exists "$BX")" = "1" ] && [ "$(build_status "$BX")" = "$before_status" ] && [ "$(build_arts "$BX")" = "0" ]; then pass
else fail "scoped admin on a foreign build: DELETE ${c1}, PUT ${c2}, attach ${c3} (want 403 each), bulk ${c4}/${f4} (want 200/forbidden), rows=$(exists "$BX"), status ${before_status} -> $(build_status "$BX"), artifacts=$(build_arts "$BX")" "$(body)"; fi

begin_test "FIX #6096: a repository-scoped admin token updates, attaches to and deletes its own build"
c1="$(req PUT "/api/v1/builds/${BS}" "$ATS" '{"status":"success"}')"
c2="$(req POST "/api/v1/builds/${BS}/artifacts" "$ATS" "$(art_json)")"
c3="$(req DELETE "/api/v1/builds/${BS}" "$ATS")"
if [ "$c1" = "200" ] && [ "$c2" = "200" ] && [ "$c3" = "204" ] && [ "$(exists "$BS")" = "0" ]; then pass
else fail "scoped admin on its own build: PUT ${c1}, attach ${c2} (want 200), DELETE ${c3} (want 204), rows=$(exists "$BS")" "$(body)"; fi

begin_test "CONTROL: 150 copies of one id count as one id, an unrestricted admin deletes a foreign build"
IDS150="$(jq -nc --arg b "$B3" '[range(150)] | map($b)')"
c1="$(req POST /api/v1/builds/delete "$OT" "{\"ids\":${IDS150}}")"
d1="$(jbc '.deleted')"
c2="$(req POST /api/v1/builds/delete "$AT" "$(jq -nc --arg x "$BX" '{ids:[$x]}')")"
d2="$(jbc '.deleted')"
if [ "$c1" = "200" ] && [ "$d1" = "$(jq -nc --arg b "$B3" '[$b]')" ] && [ "$c2" = "200" ] \
   && [ "$d2" = "$(jq -nc --arg x "$BX" '[$x]')" ] && [ "$(exists "$B3")" = "0" ] && [ "$(exists "$BX")" = "0" ]; then pass
else fail "dedup: HTTP ${c1} deleted ${d1}; admin bulk: HTTP ${c2} deleted ${d2}; rows B3=$(exists "$B3") BX=$(exists "$BX")" "$(body)"; fi

# =============================================================================
# FIX artifact-keeper#6097 - list filters: name, branch, agent, time range
# =============================================================================
F="${PRE}-f"
FA="${F}-app"
FL="${F}-app-lib"
# number creator name branch agent created_at
for row in "1 O ${FA} main ra 2020-01-01T00:00:00Z" "2 O ${FA} feat/x rb 2020-01-01T12:00:00Z" \
           "3 O ${FA} main rb 2020-01-02T00:00:00Z" "4 O ${FL} main ra 2020-01-03T00:00:00Z" \
           "5 X ${FA} main rb 2020-01-03T00:00:00Z"; do
  # shellcheck disable=SC2086 # split the row into its fields
  set -- $row
  tok="$OT"; [ "$2" = "X" ] && tok="$XT"
  c="$(req POST /api/v1/builds "$tok" "$(jq -nc --arg n "$3" --argjson b "$1" --arg br "$4" --arg ag "$5" \
    '{name:$n,build_number:$b,vcs_branch:$br,agent:$ag}')")"
  setup_ok "create filter build ${3} #${1}" "$c"
  bid="$(jb '.id // empty')"
  [ "${#bid}" = "36" ] || { begin_test "setup: filter build id"; infra_fail "no id for #${1}" "$(body)"; end_suite; }
  db "UPDATE builds SET created_at = '${6}' WHERE id = '${bid}';" >/dev/null
done
set --

# numbers TOKEN QUERY -> "n,n,..|total|HTTP" for the builds under ${F}, by number
numbers() {
  local c
  c="$(req GET "/api/v1/builds?search=${F}&sort_by=build_number&sort_order=asc&per_page=100&${2}" "$1")"
  echo "$(jq -r '[.items[].number] | map(tostring) | join(",")' "$WORK/body" 2>/dev/null)|$(jb '.pagination.total // empty')|${c}"
}
# expect_numbers WHAT TOKEN QUERY WANT -> pass when the page is WANT and the
# total counts the same rows
expect_numbers() {
  local got want_total
  got="$(numbers "$2" "$3")"
  if [ -z "$4" ]; then want_total=0; else want_total="$(echo "$4" | tr ',' '\n' | wc -l | tr -d ' ')"; fi
  if [ "$got" = "${4}|${want_total}|200" ]; then return 0; fi
  echo "${1}: got '${got}' (numbers|total|HTTP), want '${4}|${want_total}|200'"
  return 1
}

begin_test "FIX #6097: each filter alone narrows the list and the total counts the same rows"
bad=""
m="$(expect_numbers "no filter" "$OT" "" "1,2,3,4,5")" || bad="${bad} ${m}"
m="$(expect_numbers "name" "$OT" "name=${FA}" "1,2,3,5")" || bad="${bad} ${m}"
m="$(expect_numbers "agent" "$OT" "agent=rb" "2,3,5")" || bad="${bad} ${m}"
m="$(expect_numbers "branch (own builds)" "$OT" "branch=main" "1,3,4")" || bad="${bad} ${m}"
m="$(expect_numbers "branch with a slash" "$OT" "branch=feat%2Fx" "2")" || bad="${bad} ${m}"
m="$(expect_numbers "unknown name" "$OT" "name=${F}-nope" "")" || bad="${bad} ${m}"
if [ -z "$bad" ]; then pass; else fail "filters:${bad}"; fi

begin_test "FIX #6097: filters combine, and the total is the combined count"
bad=""
m="$(expect_numbers "name+branch+after" "$OT" "name=${FA}&branch=main&created_after=2020-01-01T12:00:00Z" "3")" || bad="${bad} ${m}"
m="$(expect_numbers "name+agent" "$AT" "name=${FA}&agent=rb" "2,3,5")" || bad="${bad} ${m}"
m="$(expect_numbers "after+before" "$OT" "created_after=2020-01-01T12:00:00Z&created_before=2020-01-03T00:00:00Z" "2,3")" || bad="${bad} ${m}"
if [ -z "$bad" ]; then pass; else fail "combined:${bad}"; fi

begin_test "FIX #6097: created_after is inclusive and created_before exclusive at the same instant, a %2B offset names it"
bad=""
m="$(expect_numbers "after cutoff" "$OT" "created_after=2020-01-01T12:00:00Z" "2,3,4,5")" || bad="${bad} ${m}"
m="$(expect_numbers "before cutoff" "$OT" "created_before=2020-01-01T12:00:00Z" "1")" || bad="${bad} ${m}"
m="$(expect_numbers "before cutoff+1s, +02:00" "$OT" "created_before=2020-01-01T14:00:01%2B02:00" "1,2")" || bad="${bad} ${m}"
if [ -z "$bad" ]; then pass; else fail "time split:${bad}"; fi

begin_test "FIX #6097: an unparsable created_after or created_before is a 400"
c1="$(req GET "/api/v1/builds?search=${F}&created_after=not-a-date" "$OT")"
c2="$(req GET "/api/v1/builds?search=${F}&created_before=2020-13-45" "$OT")"
c3="$(req GET "/api/v1/builds?search=${F}&created_after=2020-01-01T14:00:00+02:00" "$OT")"
if [ "$c1" = "400" ] && [ "$c2" = "400" ] && [ "$c3" = "400" ]; then pass
else fail "bad dates: not-a-date ${c1}, 2020-13-45 ${c2}, unencoded + ${c3} (want 400 each)" "$(body)"; fi

begin_test "FIX #6097: branch matches only the caller's own builds unless it is an unrestricted admin"
bad=""
m="$(expect_numbers "other user" "$XT" "branch=main" "5")" || bad="${bad} ${m}"
m="$(expect_numbers "other user, owner's branch" "$XT" "branch=feat%2Fx" "")" || bad="${bad} ${m}"
m="$(expect_numbers "admin" "$AT" "branch=main" "1,3,4,5")" || bad="${bad} ${m}"
m="$(expect_numbers "repository-scoped admin token" "$ATS" "branch=main" "")" || bad="${bad} ${m}"
if [ -z "$bad" ]; then pass; else fail "branch gate:${bad}"; fi

db "DELETE FROM builds WHERE name LIKE '${PRE}-%';" >/dev/null
end_suite
