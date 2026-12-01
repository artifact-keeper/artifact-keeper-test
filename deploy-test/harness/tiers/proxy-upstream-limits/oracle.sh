#!/usr/bin/env bash
# =============================================================================
# tiers/proxy-upstream-limits/oracle.sh  (artifact-keeper#6400)
#   per-Remote largest upstream object and daily upstream byte budget, and
#   ak_proxy_upstream_bytes_total, with the default fill settings (fills whose
#   client went away finish). See the manifest for the gates; the opt-out
#   settings are proxy-upstream-limits-opt-out.
#
# run.sh exported BASE_URL, DB_CONTAINER, ADMIN_PASS, RUN_ID, DTF_SLOT,
# TRIVY_PORT (the mock's published control port), RELEASE_GATE=1,
# JUNIT_OUTPUT_DIR, COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"
: "${DTF_SLOT:?}"; : "${TRIVY_PORT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"

BASE="$BASE_URL"
MOCK="http://127.0.0.1:${TRIVY_PORT}"
UP="http://172.16.${DTF_SLOT}.76"
MIB=1048576

setup_workdir
W="$WORK_DIR"

jqr(){ jq -r "$1" 2>/dev/null || true; }
sha_of(){ sha256sum "$1" 2>/dev/null | awk '{print $1}' || true; }
size_of(){ wc -c < "$1" 2>/dev/null | tr -d ' ' || echo 0; }

FAILS=0
DETAIL=""
fail_g(){ echo "   !!! GATE-FAIL: $1"; FAILS=$((FAILS+1)); DETAIL="${DETAIL}GATE-FAIL: $1
"; }
note(){ echo "   $1"; DETAIL="${DETAIL}$1
"; }
reset_case(){ FAILS=0; DETAIL=""; }
finish_case(){ if [ "$FAILS" -eq 0 ]; then pass; else fail "$1" "$DETAIL"; fi; }

mock_put(){ # <path> <file> [query]
  curl -s --max-time 60 -X PUT --data-binary @"$2" "${MOCK}/__file?path=$1${3:+&$3}" | jqr '.bytes // empty'
}
mock_stat(){ # <path> <field>
  curl -s --max-time 10 "${MOCK}/__stats?path=$1" | jqr ".$2 // empty"
}
# get <url> <out> [max-time] -> "<http_code>"
get(){ curl -s --max-time "${3:-60}" -o "$2" -w '%{http_code}' -H "Authorization: Bearer $TOK" "$1" || true; }
api(){ # <method> <path> [json] -> body
  if [ -n "${3:-}" ]; then
    curl -s --max-time 30 -X "$1" -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' -d "$3" "$BASE$2" || true
  else
    curl -s --max-time 30 -X "$1" -H "Authorization: Bearer $TOK" "$BASE$2" || true
  fi
}
api_code(){ # <method> <path> <json> -> http code
  curl -s --max-time 30 -o /dev/null -w '%{http_code}' -X "$1" -H "Authorization: Bearer $TOK" \
    -H 'Content-Type: application/json' -d "$3" "$BASE$2" || true
}
# metric <name> <repository> -> value (empty when the series is absent)
metric(){
  curl -s --max-time 10 -H "Authorization: Bearer $TOK" "$BASE/api/v1/admin/metrics" 2>/dev/null \
    | grep "^$1{" | grep "repository=\"$2\"" | grep -oE '[0-9.e+]+$' | head -1 || true
}
num(){ printf '%.0f' "${1:-0}" 2>/dev/null || echo 0; }

# =============================================================================
begin_suite "proxy-upstream-limits"

begin_test "setup: admin login, upstream files on the mock, Remote and virtual repositories"
TOK="$(curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"${ADMIN_PASS}\"}" | jqr '.access_token // .token // empty')"
if [ -z "$TOK" ]; then infra_fail "admin login failed at $BASE"; end_suite; fi
if [ "$(curl -s --max-time 5 "${MOCK}/__readyz" || true)" != "ok" ]; then
  infra_fail "mock upstream not reachable on ${MOCK}"; end_suite
fi
SUF="${RUN_ID##*-}-$$"
R_MAX="pul-max-${SUF}"   # largest object 1 MiB
R_BUD="pul-bud-${SUF}"   # 1 MiB a day
R_DET="pul-det-${SUF}"   # detached fill
V_BUD="pul-vbud-${SUF}"  # virtual over R_BUD
mk(){ # <key> <upstream>
  curl -s -X POST "$BASE/api/v1/repositories" -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' \
    -d "{\"key\":\"$1\",\"name\":\"$1\",\"format\":\"generic\",\"repo_type\":\"remote\",\"is_public\":false,\"upstream_url\":\"$2\"}" \
    | jqr '.key // empty'
}
SETUP_ERR=""
head -c $((16 * MIB)) /dev/urandom > "$W/huge.bin"
head -c $((4 * MIB)) /dev/urandom > "$W/chunky.bin"
head -c $((512 * 1024)) /dev/urandom > "$W/small.bin"
head -c "$MIB" /dev/urandom > "$W/a.bin"
head -c "$MIB" /dev/urandom > "$W/b.bin"
head -c $((2 * MIB)) /dev/urandom > "$W/det.bin"
[ "$(mock_put /m/huge.bin "$W/huge.bin")" = "$((16 * MIB))" ] || SETUP_ERR="${SETUP_ERR} mock:huge"
[ "$(mock_put /m/chunky.bin "$W/chunky.bin" 'chunked=1')" = "$((4 * MIB))" ] || SETUP_ERR="${SETUP_ERR} mock:chunky"
[ "$(mock_put /m/small.bin "$W/small.bin")" = "$((512 * 1024))" ] || SETUP_ERR="${SETUP_ERR} mock:small"
[ "$(mock_put /b/a.bin "$W/a.bin")" = "$MIB" ] || SETUP_ERR="${SETUP_ERR} mock:a"
[ "$(mock_put /b/b.bin "$W/b.bin")" = "$MIB" ] || SETUP_ERR="${SETUP_ERR} mock:b"
# 2 MiB in 64 KiB pieces 200 ms apart: about 6.4 s to send.
[ "$(mock_put /x/det.bin "$W/det.bin" 'chunked=1&chunk=65536&trickle_ms=200')" = "$((2 * MIB))" ] || SETUP_ERR="${SETUP_ERR} mock:det"
[ "$(mk "$R_MAX" "${UP}/m/")" = "$R_MAX" ] || SETUP_ERR="${SETUP_ERR} ${R_MAX}"
[ "$(mk "$R_BUD" "${UP}/b/")" = "$R_BUD" ] || SETUP_ERR="${SETUP_ERR} ${R_BUD}"
[ "$(mk "$R_DET" "${UP}/x/")" = "$R_DET" ] || SETUP_ERR="${SETUP_ERR} ${R_DET}"
v="$(curl -s -X POST "$BASE/api/v1/repositories" -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' \
  -d "{\"key\":\"${V_BUD}\",\"name\":\"${V_BUD}\",\"format\":\"generic\",\"repo_type\":\"virtual\",\"is_public\":false}" | jqr '.key // empty')"
[ "$v" = "$V_BUD" ] || SETUP_ERR="${SETUP_ERR} ${V_BUD}"
c="$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/api/v1/repositories/${V_BUD}/members" -H "Authorization: Bearer $TOK" \
  -H 'Content-Type: application/json' -d "{\"member_key\":\"${R_BUD}\",\"priority\":1}" || true)"
case "$c" in 200|201|204) ;; *) SETUP_ERR="${SETUP_ERR} member:${c}";; esac
if [ -n "$SETUP_ERR" ]; then infra_fail "setup failed:${SETUP_ERR}"; end_suite; fi
pass

begin_test "CONTROL: an object under every limit is served intact"
code="$(get "$BASE/api/v1/repositories/${R_MAX}/download/small.bin" "$W/small.out")"
if [ "$code" = "200" ] && [ "$(sha_of "$W/small.out")" = "$(sha_of "$W/small.bin")" ]; then pass
else fail "a 512 KiB object answered ${code} or the wrong bytes" ""; fi

# =============================================================================
begin_test "FIX #6400: an upstream object over max_object_bytes is refused without reading its body"
reset_case
code="$(api_code PUT "/api/v1/repositories/${R_MAX}/upstream-limits" "{\"max_object_bytes\":${MIB}}")"
[ "$code" = "200" ] || fail_g "PUT upstream-limits answered ${code}, expected 200 (no per-Remote upstream limits)"
got="$(api GET "/api/v1/repositories/${R_MAX}/upstream-limits" | jqr '.max_object_bytes // empty')"
[ "$got" = "$MIB" ] || fail_g "GET upstream-limits reports max_object_bytes='${got}', expected ${MIB}"
sleep 1
base_max="$(metric ak_proxy_upstream_bytes_total "$R_MAX")"
curl -s --max-time 60 -o "$W/huge.out" -D "$W/huge.h" -H "Authorization: Bearer $TOK" \
  "$BASE/api/v1/repositories/${R_MAX}/download/huge.bin" >/dev/null 2>&1 || true
hcode="$(head -1 "$W/huge.h" 2>/dev/null | awk '{print $2}')"
hbody_code="$(jqr '.code // empty' < "$W/huge.out")"
note "16 MiB Content-Length object: ${hcode:-?} code=${hbody_code:-none} body=$(size_of "$W/huge.out") bytes"
[ "$hcode" = "502" ] && [ "$hbody_code" = "UPSTREAM_OBJECT_TOO_LARGE" ] \
  || fail_g "the 16 MiB object answered ${hcode:-?} ${hbody_code:-}, expected 502 UPSTREAM_OBJECT_TOO_LARGE"
# The repeat is refused from the remembered verdict, without an upstream GET.
curl -s --max-time 60 -o /dev/null -H "Authorization: Bearer $TOK" "$BASE/api/v1/repositories/${R_MAX}/download/huge.bin" >/dev/null 2>&1 || true
sleep 2
after_max="$(metric ak_proxy_upstream_bytes_total "$R_MAX")"
note "ak_proxy_upstream_bytes_total{repository=${R_MAX}}: ${base_max:-absent} before, ${after_max:-absent} after the refusals (mock GETs of huge.bin: $(mock_stat /m/huge.bin get), bytes it wrote before the connection closed: $(mock_stat /m/huge.bin bytes_sent))"
if [ -z "$base_max" ] || [ -z "$after_max" ]; then
  fail_g "no ak_proxy_upstream_bytes_total series for ${R_MAX} (the 512 KiB control pull should have created it)"
elif [ $(( $(num "$after_max") - $(num "$base_max") )) -ge "$MIB" ]; then
  fail_g "the Remote read $(( $(num "$after_max") - $(num "$base_max") )) bytes of a refused object"
fi
[ "$(mock_stat /m/huge.bin get)" = "1" ] || fail_g "the refused object was requested $(mock_stat /m/huge.bin get) times upstream, expected 1"
# Chunked: cut off at the limit, not cached, the repeat refused without a fetch.
curl -s --max-time 60 -o "$W/chunky.out" -H "Authorization: Bearer $TOK" \
  "$BASE/api/v1/repositories/${R_MAX}/download/chunky.bin" >/dev/null 2>&1 || true
csize="$(size_of "$W/chunky.out")"
note "4 MiB chunked object: client received ${csize} bytes"
[ "$csize" -lt $((2 * MIB)) ] || fail_g "the client received ${csize} bytes of a 4 MiB chunked object over a 1 MiB limit"
sleep 2
ccode="$(get "$BASE/api/v1/repositories/${R_MAX}/download/chunky.bin" "$W/chunky2.out")"
cgets="$(mock_stat /m/chunky.bin get)"
note "repeat of the chunked object: ${ccode}, upstream GETs ${cgets:-?}"
[ "$ccode" = "502" ] || fail_g "the repeat of a cut-off object answered ${ccode}, expected 502"
[ "$cgets" = "1" ] || fail_g "the chunked object was fetched ${cgets:-?} times in two requests"
finish_case "a Remote has no largest upstream object"

# =============================================================================
begin_test "FIX #6400: ak_proxy_upstream_bytes_total counts what a Remote reads from upstream"
reset_case
code="$(api_code PUT "/api/v1/repositories/${R_BUD}/upstream-limits" "{\"bytes_per_day\":${MIB}}")"
[ "$code" = "200" ] || fail_g "PUT upstream-limits {bytes_per_day} answered ${code}, expected 200"
before="$(num "$(metric ak_proxy_upstream_bytes_total "$R_BUD")")"
code="$(get "$BASE/api/v1/repositories/${R_BUD}/download/a.bin" "$W/a.out")"
[ "$code" = "200" ] && [ "$(sha_of "$W/a.out")" = "$(sha_of "$W/a.bin")" ] || fail_g "cold a.bin answered ${code} or the wrong bytes"
sleep 2
cold="$(num "$(metric ak_proxy_upstream_bytes_total "$R_BUD")")"
code="$(get "$BASE/api/v1/repositories/${R_BUD}/download/a.bin" "$W/a2.out")"
[ "$code" = "200" ] || fail_g "warm a.bin answered ${code}"
warm="$(num "$(metric ak_proxy_upstream_bytes_total "$R_BUD")")"
note "ak_proxy_upstream_bytes_total{repository=${R_BUD}}: ${before} -> ${cold} (cold 1 MiB) -> ${warm} (warm)"
[ $((cold - before)) -ge "$MIB" ] || fail_g "a cold 1 MiB pull added $((cold - before)) bytes, expected at least ${MIB}"
[ "$warm" = "$cold" ] || fail_g "a cache hit added $((warm - cold)) upstream bytes"
finish_case "no metric of the bytes a Remote reads from upstream"

begin_test "FIX #6400: the bytes a detached fill reads after its client left are counted"
reset_case
code="$(get "$BASE/api/v1/repositories/${R_DET}/download/det.bin" "$W/det.out" 1)"
note "client hung up after 1 s with $(size_of "$W/det.out") bytes"
done_n=""
for _i in $(seq 1 30); do
  done_n="$(mock_stat /x/det.bin completed)"; [ "$done_n" = "1" ] && break; sleep 0.5
done
sleep 1
det="$(num "$(metric ak_proxy_upstream_bytes_total "$R_DET")")"
note "the fill read det.bin to its end (completed=${done_n:-?}); ak_proxy_upstream_bytes_total{repository=${R_DET}}=${det}"
[ "$done_n" = "1" ] || fail_g "the detached fill did not read det.bin to its end (default settings)"
[ "$det" -ge $((2 * MIB)) ] || fail_g "the Remote counted ${det} bytes for a 2 MiB object its detached fill read in full"
code="$(get "$BASE/api/v1/repositories/${R_DET}/download/det.bin" "$W/det2.out")"
[ "$code" = "200" ] && [ "$(sha_of "$W/det2.out")" = "$(sha_of "$W/det.bin")" ] || fail_g "the filled object answered ${code} or the wrong bytes"
[ "$(mock_stat /x/det.bin get)" = "1" ] || fail_g "the filled object was fetched again (not cached)"
finish_case "detached fill bytes are not counted"

begin_test "FIX #6400: a Remote that spent bytes_per_day refuses cold paths with 429 and keeps serving its cache"
reset_case
sleep 2
curl -s --max-time 30 -o "$W/b.out" -D "$W/b.h" -H "Authorization: Bearer $TOK" \
  "$BASE/api/v1/repositories/${R_BUD}/download/b.bin" >/dev/null 2>&1 || true
bcode="$(head -1 "$W/b.h" 2>/dev/null | awk '{print $2}')"
bbody="$(jqr '.code // empty' < "$W/b.out")"
retry="$(tr -d '\r' < "$W/b.h" | awk -F': ' 'tolower($1)=="retry-after"{print $2}')"
note "cold b.bin after 1 MiB of a 1 MiB budget: ${bcode:-?} code=${bbody:-none} Retry-After=${retry:-absent}; upstream GETs of b.bin: $(mock_stat /b/b.bin get)"
[ "$bcode" = "429" ] && [ "$bbody" = "UPSTREAM_BUDGET_EXCEEDED" ] || fail_g "cold b.bin answered ${bcode:-?} ${bbody}, expected 429 UPSTREAM_BUDGET_EXCEEDED"
[ -n "$retry" ] && [ "$retry" -ge 1 ] 2>/dev/null || fail_g "the refusal carries no Retry-After"
code="$(get "$BASE/api/v1/repositories/${R_BUD}/download/a.bin" "$W/a3.out")"
[ "$code" = "200" ] && [ "$(sha_of "$W/a3.out")" = "$(sha_of "$W/a.bin")" ] || fail_g "the cached a.bin answered ${code} under a spent budget"
# Through a virtual: the member's refusal, not a generic 503, and repeatable
# (the member breaker does not open on it).
for n in 1 2 3 4; do
  curl -s --max-time 30 -o "$W/v.out" -D "$W/v.h" -H "Authorization: Bearer $TOK" \
    "$BASE/api/v1/repositories/${V_BUD}/download/b.bin" >/dev/null 2>&1 || true
  vcode="$(head -1 "$W/v.h" 2>/dev/null | awk '{print $2}')"
  vretry="$(tr -d '\r' < "$W/v.h" | awk -F': ' 'tolower($1)=="retry-after"{print $2}')"
  [ "$vcode" = "429" ] && [ -n "$vretry" ] || { fail_g "virtual request ${n} for b.bin answered ${vcode:-?} (Retry-After ${vretry:-absent}), expected the member's 429"; break; }
done
note "virtual over the spent Remote: ${vcode:-?} Retry-After=${vretry:-absent} on 4 requests"
[ "$(mock_stat /b/b.bin get)" = "0" ] || fail_g "the refused path still contacted the upstream"
today="$(api GET "/api/v1/repositories/${R_BUD}/upstream-limits" | jqr '.bytes_today // empty')"
note "GET upstream-limits bytes_today=${today:-none}"
[ -n "$today" ] && [ "$today" -ge "$MIB" ] 2>/dev/null || fail_g "bytes_today is '${today}', expected at least ${MIB}"
finish_case "a Remote has no upstream byte budget"

end_suite
