#!/usr/bin/env bash
# =============================================================================
# tiers/npm-gated-packument-cache/oracle.sh
#   #7400 an npm Virtual with an age-gated member serves its packument from
#         the computed-packument cache, and still lists exactly what the gate
#         releases (maturity, approval, rejection, the gate turned off)
# See the manifest for the bug, the primitives and the gates.
#
# run.sh exported BASE_URL, ADMIN_PASS, RUN_ID, DTF_SLOT, TRIVY_PORT (the
# mock's published control port), JUNIT_OUTPUT_DIR, COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"
: "${DTF_SLOT:?}"; : "${TRIVY_PORT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"

BASE="$BASE_URL"
MOCK="http://127.0.0.1:${TRIVY_PORT}"
UP="http://172.16.${DTF_SLOT}.76"   # where the BACKEND reaches the mock
TTL_SECS=2
# past the proxy's 45 s negative entry for the forced 404, so main's
# CONTROL reads are not refused by it
MATURES_IN=75

setup_workdir
W="$WORK_DIR"

jqr(){ jq -r "$1" 2>/dev/null || true; }
# RFC 3339 of now + <seconds> (may be negative): GNU date on the runners, python3 on macOS
iso_in(){
  date -u -d "@$(( $(date +%s) + $1 ))" +%Y-%m-%dT%H:%M:%S.000Z 2>/dev/null \
    || python3 -c 'import sys, datetime; print((datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=int(sys.argv[1]))).strftime("%Y-%m-%dT%H:%M:%S.000Z"))' "$1"
}

FAILS=0
DETAIL=""
fail_g(){ echo "   !!! GATE-FAIL: $1"; FAILS=$((FAILS+1)); DETAIL="${DETAIL}GATE-FAIL: $1
"; }
note(){ echo "   $1"; DETAIL="${DETAIL}$1
"; }
reset_case(){ FAILS=0; DETAIL=""; }
finish_case(){ if [ "$FAILS" -eq 0 ]; then pass; else fail "$1" "$DETAIL"; fi; }

# --- mock upstream control (profiles/upstreams.mock-files.yml) ---------------
mock_put(){ # <path> <file> [content-type]
  curl -s --max-time 10 -X PUT --data-binary @"$2" \
    "${MOCK}/__file?path=$1&ctype=${3:-application/octet-stream}" | jqr '.bytes // empty'
}
mock_status(){ curl -s --max-time 5 -X POST "${MOCK}/__status?path=$1&code=$2" | jqr '.code // empty'; }

api(){ # <method> <path> [body] -> sets ST, body in $W/api
  local body=()
  [ -n "${3:-}" ] && body=(-H 'Content-Type: application/json' -d "$3")
  ST="$(curl -s --max-time 30 -o "$W/api" -w '%{http_code}' -X "$1" \
    -H "Authorization: Bearer $TOK" ${body[@]+"${body[@]}"} "${BASE}$2" || true)"
}
snip(){ head -c 220 "$1" 2>/dev/null | tr '\n' ' ' || true; }

mk(){ # <key> <type> [upstream]
  local body
  body="$(jq -n --arg k "$1" --arg t "$2" --arg u "${3:-}" \
    '{key:$k,name:$k,format:"npm",repo_type:$t,is_public:false}
     + (if $u == "" then {} else {upstream_url:$u} end)')"
  [ "$(curl -s -X POST "$BASE/api/v1/repositories" -H "Authorization: Bearer $TOK" \
    -H 'Content-Type: application/json' -d "$body" | jqr '.key // empty')" = "$1" ] \
    || SETUP_ERR="${SETUP_ERR} create:$1"
}

# listed <label> <expected versions, space separated>: the Virtual's packument
# answers 200 and lists exactly those versions
listed(){
  local got
  ST="$(curl -s --max-time 60 -o "$W/pk" -w '%{http_code}' \
    -H "Authorization: Bearer $TOK" "${BASE}/npm/${V}/${PKG}" || true)"
  if [ "$ST" != "200" ]; then
    fail_g "$1: the packument answered ${ST}, expected 200: $(snip "$W/pk")"
    return
  fi
  got="$(jq -r '.versions | keys | sort | join(" ")' "$W/pk" 2>/dev/null || true)"
  note "$1: lists [${got}]"
  [ "$got" = "$2" ] || fail_g "$1: lists [${got}], expected [$2]"
}

review_id(){ # <version>: the pending review the listing requested
  api GET "/api/v1/admin/age-gate/reviews?repository_key=${R}&status=pending&per_page=100"
  jq -r --arg v "$1" --arg p "$PKG" \
    '.items[] | select(.package_name == $p and .package_version == $v) | .id' "$W/api" 2>/dev/null | head -n1
}

# =============================================================================
begin_suite "npm-gated-packument-cache"

begin_test "setup: admin login, a gated npm Remote with a 2 s TTL, a plain Remote, a Virtual over both"
TOK="$(curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"${ADMIN_PASS}\"}" | jqr '.access_token // .token // empty')"
if [ -z "$TOK" ]; then infra_fail "admin login failed at $BASE"; end_suite; fi
if [ "$(curl -s --max-time 5 "${MOCK}/__readyz" || true)" != "ok" ]; then
  infra_fail "mock upstream not reachable on ${MOCK} (profiles/upstreams.mock-files.yml)"; end_suite
fi
SUF="${DTF_SLOT}x${RUN_ID##*-}"
P="ngc${SUF}"   # every mock path prefix carries the run, so reruns never share state
PKG="dtfgated${SUF}"
SETUP_ERR=""
R="ngc-r-${SUF}"; PLAIN="ngc-p-${SUF}"; V="ngc-v-${SUF}"
mk "$R" remote "${UP}/${P}/n"
mk "$PLAIN" remote "${UP}/${P}/empty"
api PUT "/api/v1/repositories/${R}/cache-ttl" "{\"cache_ttl_seconds\":${TTL_SECS}}"
[ "$ST" = "200" ] || SETUP_ERR="${SETUP_ERR} cache-ttl:${ST}"
api PUT "/api/v1/repositories/${R}/age-gate" '{"enabled":true,"min_age_days":7,"mode":"upstream_publish_time"}'
[ "$ST" = "200" ] || SETUP_ERR="${SETUP_ERR} age-gate:${ST}"
mk "$V" virtual
prio=1
for m in "$R" "$PLAIN"; do
  api POST "/api/v1/repositories/${V}/members" "{\"member_key\":\"${m}\",\"priority\":${prio}}"
  case "$ST" in 200|201) ;; *) SETUP_ERR="${SETUP_ERR} member:${m}:${ST}";; esac
  prio=$((prio+1))
done
if [ -n "$SETUP_ERR" ]; then infra_fail "setup failed:${SETUP_ERR}"; end_suite; fi
pass

begin_test "CONTROL: the gate withholds the versions younger than 7 days"
reset_case
jq -n --arg n "$PKG" --arg u "${UP}/${P}/n" \
  --arg mid "$(iso_in $(( MATURES_IN - 7*86400 )))" --arg young "$(iso_in 0)" \
  '{name:$n,"dist-tags":{latest:"2.0.0"},
    versions:({} | ."1.0.0" = {name:$n,version:"1.0.0",dist:{tarball:($u+"/"+$n+"/-/"+$n+"-1.0.0.tgz")}}
                 | ."1.5.0" = {name:$n,version:"1.5.0",dist:{tarball:($u+"/"+$n+"/-/"+$n+"-1.5.0.tgz")}}
                 | ."2.0.0" = {name:$n,version:"2.0.0",dist:{tarball:($u+"/"+$n+"/-/"+$n+"-2.0.0.tgz")}}),
    time:{"1.0.0":"2020-01-01T00:00:00.000Z","1.5.0":$mid,"2.0.0":$young}}' \
  > "$W/packument.json"
MATURES_AT=$(( $(date +%s) + MATURES_IN ))
[ -n "$(mock_put "/${P}/n/${PKG}" "$W/packument.json" application/json)" ] || fail_g "could not store the upstream packument"
listed "the first packument" "1.0.0"
finish_case "the gate did not withhold 1.5.0 and 2.0.0"

begin_test "setup: let the proxied packument expire, make the upstream answer 404"
sleep $(( TTL_SECS + 2 ))
if [ "$(mock_status "/${P}/n/${PKG}" 404)" = "404" ]; then pass; else infra_fail "could not force the upstream to 404"; fi

begin_test "FIX #7400: the gated Virtual's packument is served from the computed-packument cache"
reset_case
listed "with the upstream at 404" "1.0.0"
finish_case "the gated Virtual recomputed its packument instead of serving the cached one"

begin_test "CONTROL: 1.5.0 is listed once it is 7 days old"
reset_case
mock_status "/${P}/n/${PKG}" 0 >/dev/null
left=$(( MATURES_AT - $(date +%s) + 3 ))
[ "$left" -gt 0 ] && sleep "$left"
listed "after 1.5.0 matured" "1.0.0 1.5.0"
finish_case "a matured version stayed withheld"

begin_test "CONTROL: approving 2.0.0 lists it, rejecting it withholds it again"
reset_case
RID="$(review_id 2.0.0)"
if [ -z "$RID" ]; then
  fail_g "no pending review for ${PKG}@2.0.0: $(snip "$W/api")"
else
  api POST "/api/v1/admin/age-gate/reviews/${RID}/approve" '{"reason":"dtf 7400"}'
  [ "$ST" = "200" ] || fail_g "approve answered ${ST}: $(snip "$W/api")"
  listed "after the approval" "1.0.0 1.5.0 2.0.0"
  api POST "/api/v1/admin/age-gate/reviews/${RID}/reject" '{"reason":"dtf 7400"}'
  [ "$ST" = "200" ] || fail_g "reject answered ${ST}: $(snip "$W/api")"
  listed "after the rejection" "1.0.0 1.5.0"
fi
finish_case "a review decision did not reach the packument"

begin_test "CONTROL: with the gate off every version is listed"
reset_case
api PUT "/api/v1/repositories/${R}/age-gate" '{"enabled":false,"min_age_days":7,"mode":"upstream_publish_time"}'
[ "$ST" = "200" ] || fail_g "turning the gate off answered ${ST}: $(snip "$W/api")"
listed "with the gate off" "1.0.0 1.5.0 2.0.0"
finish_case "turning the gate off did not reach the packument"

end_suite
