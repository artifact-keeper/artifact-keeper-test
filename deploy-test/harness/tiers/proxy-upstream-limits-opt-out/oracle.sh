#!/usr/bin/env bash
# =============================================================================
# tiers/proxy-upstream-limits-opt-out/oracle.sh  (artifact-keeper#6400)
#   PROXY_UPSTREAM_FINISH_FILL_ON_DISCONNECT=false and
#   PROXY_UPSTREAM_STREAM_DEADLINE_SECS=8 (the manifest exports both). See the
#   manifest for the gates.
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
begin_suite "proxy-upstream-limits-opt-out"

begin_test "setup: admin login, trickled upstream files on the mock, Remote repositories"
TOK="$(curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"${ADMIN_PASS}\"}" | jqr '.access_token // .token // empty')"
if [ -z "$TOK" ]; then infra_fail "admin login failed at $BASE"; end_suite; fi
if [ "$(curl -s --max-time 5 "${MOCK}/__readyz" || true)" != "ok" ]; then
  infra_fail "mock upstream not reachable on ${MOCK}"; end_suite
fi
SUF="${RUN_ID##*-}-$$"
R_DIS="pul-dis-${SUF}"   # disconnect
R_DL="pul-dl-${SUF}"     # stream deadline
mk(){ # <key> <upstream>
  curl -s -X POST "$BASE/api/v1/repositories" -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' \
    -d "{\"key\":\"$1\",\"name\":\"$1\",\"format\":\"generic\",\"repo_type\":\"remote\",\"is_public\":false,\"upstream_url\":\"$2\"}" \
    | jqr '.key // empty'
}
SETUP_ERR=""
head -c $((2 * MIB)) /dev/urandom > "$W/slow.bin"
head -c $((2 * MIB)) /dev/urandom > "$W/shared.bin"
head -c $((4 * MIB)) /dev/urandom > "$W/trickle.bin"
# 2 MiB in 64 KiB pieces 200 ms apart: about 6.4 s to send.
[ "$(mock_put /d/slow.bin "$W/slow.bin" 'chunked=1&chunk=65536&trickle_ms=200')" = "$((2 * MIB))" ] || SETUP_ERR="${SETUP_ERR} mock:slow"
[ "$(mock_put /d/shared.bin "$W/shared.bin" 'chunked=1&chunk=65536&trickle_ms=200')" = "$((2 * MIB))" ] || SETUP_ERR="${SETUP_ERR} mock:shared"
# 4 MiB in 64 KiB pieces 500 ms apart: about 32 s to send.
[ "$(mock_put /t/trickle.bin "$W/trickle.bin" 'chunked=1&chunk=65536&trickle_ms=500')" = "$((4 * MIB))" ] || SETUP_ERR="${SETUP_ERR} mock:trickle"
[ "$(mk "$R_DIS" "${UP}/d/")" = "$R_DIS" ] || SETUP_ERR="${SETUP_ERR} ${R_DIS}"
[ "$(mk "$R_DL" "${UP}/t/")" = "$R_DL" ] || SETUP_ERR="${SETUP_ERR} ${R_DL}"
if [ -n "$SETUP_ERR" ]; then infra_fail "setup failed:${SETUP_ERR}"; end_suite; fi
pass

# =============================================================================
begin_test "FIX #6400: with PROXY_UPSTREAM_FINISH_FILL_ON_DISCONNECT=false a client that hangs up stops the upstream read"
reset_case
code="$(get "$BASE/api/v1/repositories/${R_DIS}/download/slow.bin" "$W/slow.out" 1)"
note "client hung up after 1 s with $(size_of "$W/slow.out") bytes"
sleep 3
inflight="$(mock_stat /d/slow.bin in_flight)"; sent="$(mock_stat /d/slow.bin bytes_sent)"
note "3 s later: upstream GETs still writing=${inflight:-?}, bytes written=${sent:-?} of $((2 * MIB))"
[ "$inflight" = "0" ] || fail_g "the upstream read of slow.bin is still running after its client went away"
sleep 6
sent="$(mock_stat /d/slow.bin bytes_sent)"; done_n="$(mock_stat /d/slow.bin completed)"
note "9 s later: bytes written=${sent:-?}, GETs written to the end=${done_n:-?}"
[ "$done_n" = "0" ] || fail_g "the fill read slow.bin to its end after the client disconnected"
finish_case "a fill whose client disconnected always runs to completion"

begin_test "FIX #6400: a request following the cancelled client's fill is served in full from the one upstream fetch"
reset_case
# A starts the fill; B joins it half a second later and reads to the end; A
# hangs up after 1 s.
get "$BASE/api/v1/repositories/${R_DIS}/download/shared.bin" "$W/shared-a.out" 1 >/dev/null &
pa=$!
sleep 0.5
bcode="$(get "$BASE/api/v1/repositories/${R_DIS}/download/shared.bin" "$W/shared-b.out" 30)"
wait "$pa" 2>/dev/null || true
note "follower: ${bcode} with $(size_of "$W/shared-b.out") bytes; upstream GETs of shared.bin: $(mock_stat /d/shared.bin get)"
[ "$bcode" = "200" ] && [ "$(sha_of "$W/shared-b.out")" = "$(sha_of "$W/shared.bin")" ] \
  || fail_g "the follower got ${bcode} with $(size_of "$W/shared-b.out") bytes, not the whole object"
# The fill the follower joined is finished for it, not cancelled and fetched
# again from the start.
[ "$(mock_stat /d/shared.bin get)" = "1" ] \
  || fail_g "shared.bin was fetched $(mock_stat /d/shared.bin get) times upstream for two overlapping requests, expected 1"
finish_case "a request following a cancelled fill is cut off or fetches the object again"

# =============================================================================
begin_test "FIX #6400: PROXY_UPSTREAM_STREAM_DEADLINE_SECS=8 cuts off a trickling download"
reset_case
t0="$(date +%s)"
get "$BASE/api/v1/repositories/${R_DL}/download/trickle.bin" "$W/trickle.out" 25 >/dev/null
el=$(( $(date +%s) - t0 ))
tsize="$(size_of "$W/trickle.out")"
note "a 32-second trickled download ended after ${el} s with ${tsize} bytes"
[ "$el" -le 16 ] || fail_g "the download ran ${el} s, past the 8-second stream deadline"
[ "$tsize" -lt $((4 * MIB)) ] || fail_g "the trickled download completed (${tsize} bytes)"
sleep 2
[ "$(mock_stat /t/trickle.bin in_flight)" = "0" ] || fail_g "the upstream read is still running after the deadline"
dl="$(curl -s --max-time 10 -H "Authorization: Bearer $TOK" "$BASE/api/v1/admin/metrics" 2>/dev/null \
  | grep '^ak_proxy_upstream_refusals_total{' | grep "repository=\"${R_DL}\"" | grep 'reason="stream_deadline"' | grep -oE '[0-9.]+$' | head -1 || true)"
note "ak_proxy_upstream_refusals_total{reason=stream_deadline,repository=${R_DL}}=${dl:-absent}"
[ -n "$dl" ] || fail_g "the abort is not counted"
finish_case "a streamed upstream fetch has no overall deadline"

end_suite
