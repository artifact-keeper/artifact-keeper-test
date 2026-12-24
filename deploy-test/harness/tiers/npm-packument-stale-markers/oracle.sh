#!/usr/bin/env bash
# =============================================================================
# tiers/npm-packument-stale-markers/oracle.sh
#   #7399 an npm packument served under the stale-if-error grace carries
#         Warning: 110 and X-AK-Stale-Since, on a Remote (packument, version
#         document, dist-tags) and through a Virtual over it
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
ABBREVIATED="application/vnd.npm.install-v1+json"

setup_workdir
W="$WORK_DIR"

jqr(){ jq -r "$1" 2>/dev/null || true; }
# GNU date on the runners, python3 where date has no -d (macOS)
epoch_of(){
  date -d "$1" +%s 2>/dev/null \
    || python3 -c 'import sys, datetime; print(int(datetime.datetime.fromisoformat(sys.argv[1]).timestamp()))' "$1" 2>/dev/null \
    || true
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

# get <path> <out> [accept] -> sets ST; headers in <out>.h
get(){
  ST="$(curl -s --max-time 60 -D "$2.h" -o "$2" -w '%{http_code}' \
    -H "Authorization: Bearer $TOK" ${3:+-H "Accept: $3"} "${BASE}$1" || true)"
}
hdr(){ grep -i "^$2:" "$1.h" 2>/dev/null | head -n1 | cut -d: -f2- | tr -d '\r' | sed 's/^ *//' || true; }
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

# no_stale <file> <label>: neither marker
no_stale(){
  local wv sv
  wv="$(hdr "$1" warning)"; sv="$(hdr "$1" x-ak-stale-since)"
  [ -z "$wv" ] || fail_g "$2 carries 'Warning: ${wv}'"
  [ -z "$sv" ] || fail_g "$2 carries 'X-AK-Stale-Since: ${sv}'"
}
# check_stale <file> <label>: both markers, X-AK-Stale-Since between the prime and now
check_stale(){
  local wv sv se now
  wv="$(hdr "$1" warning)"; sv="$(hdr "$1" x-ak-stale-since)"
  note "$2: Warning='${wv}' X-AK-Stale-Since='${sv}'"
  case "$wv" in 110*"Response is stale"*) ;; *) fail_g "$2: no 'Warning: 110 - \"Response is stale\"' (got '${wv}')";; esac
  if [ -z "$sv" ]; then
    fail_g "$2: no X-AK-Stale-Since"
  else
    se="$(epoch_of "$sv")"; now="$(date +%s)"
    if [ -z "$se" ]; then fail_g "$2: X-AK-Stale-Since '${sv}' is not a timestamp"
    elif [ "$se" -lt $(( PRIMED - 2 )) ] || [ "$se" -gt "$now" ]; then
      fail_g "$2: X-AK-Stale-Since ${sv} is not the entry's expiry (expected between epoch ${PRIMED} and now)"
    fi
  fi
}
# stale_read <path> <out> <label> <jq check> [accept]: 200, the cached document, both markers
stale_read(){
  get "$1" "$2" "${5:-}"
  if [ "$ST" != "200" ]; then
    fail_g "$3 answered ${ST}, expected 200 (stale): $(snip "$2")"
    return
  fi
  [ "$(jq -r "$4" "$2" 2>/dev/null || true)" = "true" ] || fail_g "$3: not the cached document: $(snip "$2")"
  check_stale "$2" "$3"
}

# =============================================================================
begin_suite "npm-packument-stale-markers"

begin_test "setup: admin login, the upstream packument, an npm Remote with a 2 s TTL and a Virtual over it"
TOK="$(curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"${ADMIN_PASS}\"}" | jqr '.access_token // .token // empty')"
if [ -z "$TOK" ]; then infra_fail "admin login failed at $BASE"; end_suite; fi
if [ "$(curl -s --max-time 5 "${MOCK}/__readyz" || true)" != "ok" ]; then
  infra_fail "mock upstream not reachable on ${MOCK} (profiles/upstreams.mock-files.yml)"; end_suite
fi
SUF="${DTF_SLOT}x${RUN_ID##*-}"
P="nsm${SUF}"   # every mock path prefix carries the run, so reruns never share state
PKG="dtfstale${SUF}"
SETUP_ERR=""
jq -n --arg n "$PKG" --arg u "${UP}/${P}/n" \
  '{name:$n,"dist-tags":{latest:"1.0.0"},
    versions:{"1.0.0":{name:$n,version:"1.0.0",dist:{tarball:($u+"/"+$n+"/-/"+$n+"-1.0.0.tgz")}}}}' \
  > "$W/packument.json"
[ -n "$(mock_put "/${P}/n/${PKG}" "$W/packument.json" application/json)" ] || SETUP_ERR="${SETUP_ERR} mock:packument"
R="nsm-r-${SUF}"; V="nsm-v-${SUF}"
mk "$R" remote "${UP}/${P}/n"
c="$(curl -s -o /dev/null -w '%{http_code}' -X PUT "$BASE/api/v1/repositories/${R}/cache-ttl" \
  -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' \
  -d "{\"cache_ttl_seconds\":${TTL_SECS}}" || true)"
[ "$c" = "200" ] || SETUP_ERR="${SETUP_ERR} cache-ttl:${c}"
mk "$V" virtual
c="$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/api/v1/repositories/${V}/members" \
  -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' \
  -d "{\"member_key\":\"${R}\",\"priority\":1}" || true)"
case "$c" in 200|201) ;; *) SETUP_ERR="${SETUP_ERR} member:${c}";; esac
if [ -n "$SETUP_ERR" ]; then infra_fail "setup failed:${SETUP_ERR}"; end_suite; fi
pass

begin_test "CONTROL: the cold packument fetch answers 200 with neither stale marker"
reset_case
PRIMED="$(date +%s)"
get "/npm/${R}/${PKG}" "$W/prime"
[ "$ST" = "200" ] || fail_g "the cold packument answered ${ST}: $(snip "$W/prime")"
[ "$(jqr '.versions["1.0.0"].version' < "$W/prime")" = "1.0.0" ] || fail_g "the cold packument lacks 1.0.0: $(snip "$W/prime")"
no_stale "$W/prime" "the cold packument"
finish_case "the cold packument fetch did not answer a fresh 200"

begin_test "setup: let the cached packument expire, make the upstream answer 500"
sleep $(( TTL_SECS + 2 ))
if [ "$(mock_status "/${P}/n/${PKG}" 500)" = "500" ]; then pass; else infra_fail "could not force the upstream to 500"; fi

begin_test "FIX #7399: the abbreviated Remote packument served stale carries Warning: 110 and X-AK-Stale-Since"
reset_case
stale_read "/npm/${R}/${PKG}" "$W/s-abbr" "abbreviated packument" '.versions["1.0.0"].version == "1.0.0"' "$ABBREVIATED"
finish_case "the stale abbreviated packument was not marked"

begin_test "FIX #7399: a packument cache hit on that stale packument still carries both markers"
reset_case
stale_read "/npm/${R}/${PKG}" "$W/s-abbr2" "abbreviated packument, cache hit" '.versions["1.0.0"].version == "1.0.0"' "$ABBREVIATED"
finish_case "the packument cache hit on a stale packument was not marked"

begin_test "FIX #7399: the Remote version document and dist-tags served stale carry both markers"
reset_case
stale_read "/npm/${R}/${PKG}/1.0.0" "$W/s-ver" "version document" '.version == "1.0.0"'
stale_read "/npm/${R}/-/package/${PKG}/dist-tags" "$W/s-tags" "dist-tags" '.latest == "1.0.0"'
finish_case "the stale version document or dist-tags were not marked"

begin_test "FIX #7399: a Virtual's packument and version document over the stale Remote carry both markers"
reset_case
stale_read "/npm/${V}/${PKG}" "$W/s-vpk" "virtual packument" '.versions["1.0.0"].version == "1.0.0"'
stale_read "/npm/${V}/${PKG}/1.0.0" "$W/s-vver" "virtual version document" '.version == "1.0.0"'
finish_case "the Virtual's stale packument was not marked"

end_suite
