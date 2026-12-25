#!/usr/bin/env bash
# =============================================================================
# tiers/proxy-placeholder-cleanup/oracle.sh  (artifact-keeper#6648, #6580)
#   A proxy fill that never commits leaves no catalog placeholder. See the
#   manifest for the gates.
#
# run.sh exported BASE_URL, ADMIN_PASS, RUN_ID, DTF_SLOT, TRIVY_PORT (the
# mock's published control port), COMMON_SH.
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

jqr(){ jq -r "$@" 2>/dev/null || true; }
size_of(){ wc -c < "$1" 2>/dev/null | tr -d ' ' || echo 0; }

mock_put(){ # <path> <file> [query]
  curl -s --max-time 60 -X PUT --data-binary @"$2" "${MOCK}/__file?path=$1${3:+&$3}" | jqr '.bytes // empty'
}
mock_stat(){ # <path> <field>
  curl -s --max-time 10 "${MOCK}/__stats?path=$1" | jqr ".$2 // empty"
}
# get <url> <out> [max-time] -> "<http_code>"
get(){ curl -s --max-time "${3:-60}" -o "$2" -w '%{http_code}' -H "Authorization: Bearer $TOK" "$1" || true; }
# breakdown <field> -> the Remote's field in the analytics storage breakdown
breakdown(){
  curl -s --max-time 30 -H "Authorization: Bearer $TOK" "$BASE/api/v1/admin/analytics/storage/breakdown" \
    | jqr --arg k "$R" ".[] | select(.repository_key == \$k) | .$1"
}
admin_proxy_count(){
  curl -s --max-time 30 -H "Authorization: Bearer $TOK" "$BASE/api/v1/admin/stats" | jqr '.proxy_artifact_count // empty'
}
# wait_count <want> -> polls the Remote's proxy_artifact_count for up to 15 s,
# echoes the last value read
wait_count(){
  local v=""
  for _ in $(seq 1 15); do
    v="$(breakdown proxy_artifact_count)"
    [ "$v" = "$1" ] && break
    sleep 1
  done
  echo "$v"
}

# =============================================================================
begin_suite "proxy-placeholder-cleanup"

begin_test "setup: admin login, trickled upstream files on the mock, a Generic Remote"
TOK="$(curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"${ADMIN_PASS}\"}" | jqr '.access_token // .token // empty')"
if [ -z "$TOK" ]; then infra_fail "admin login failed at $BASE"; end_suite; fi
if [ "$(curl -s --max-time 5 "${MOCK}/__readyz" || true)" != "ok" ]; then
  infra_fail "mock upstream not reachable on ${MOCK}"; end_suite
fi
R="ppc-${RUN_ID##*-}-$$"
SETUP_ERR=""
head -c 65536 /dev/urandom > "$W/whole.bin"
head -c $((2 * MIB)) /dev/urandom > "$W/slow.bin"
head -c $((4 * MIB)) /dev/urandom > "$W/trickle.bin"
[ "$(mock_put /p/whole.bin "$W/whole.bin")" = "65536" ] || SETUP_ERR="${SETUP_ERR} mock:whole"
# Honest Content-Length, 64 KiB pieces 200 ms apart: about 6.4 s to send.
[ "$(mock_put /p/slow.bin "$W/slow.bin" 'chunk=65536&trickle_ms=200')" = "$((2 * MIB))" ] || SETUP_ERR="${SETUP_ERR} mock:slow"
# 64 KiB pieces 500 ms apart: about 32 s to send, past the 8-second deadline.
[ "$(mock_put /p/trickle.bin "$W/trickle.bin" 'chunk=65536&trickle_ms=500')" = "$((4 * MIB))" ] || SETUP_ERR="${SETUP_ERR} mock:trickle"
made="$(curl -s -X POST "$BASE/api/v1/repositories" -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' \
  -d "{\"key\":\"$R\",\"name\":\"$R\",\"format\":\"generic\",\"repo_type\":\"remote\",\"is_public\":false,\"upstream_url\":\"${UP}/p/\"}" \
  | jqr '.key // empty')"
[ "$made" = "$R" ] || SETUP_ERR="${SETUP_ERR} remote"
STATS_BEFORE="$(admin_proxy_count)"
[ -n "$STATS_BEFORE" ] || SETUP_ERR="${SETUP_ERR} admin-stats"
if [ -n "$SETUP_ERR" ]; then infra_fail "setup failed:${SETUP_ERR}"; end_suite; fi
pass

# =============================================================================
begin_test "CONTROL: a whole download commits one catalog row"
code="$(get "$BASE/api/v1/repositories/${R}/download/whole.bin" "$W/whole.out" 30)"
n="$(wait_count 1)"
if [ "$code" = "200" ] && cmp -s "$W/whole.bin" "$W/whole.out" && [ "$n" = "1" ]; then pass
else fail "whole.bin: HTTP ${code}, $(size_of "$W/whole.out") bytes, proxy_artifact_count=${n:-?}"; fi

begin_test "FIX #6648: a client that hangs up mid-body (fill cancelled) leaves no catalog placeholder"
get "$BASE/api/v1/repositories/${R}/download/slow.bin" "$W/slow.out" 1 >/dev/null
n="$(wait_count 1)"
inflight="$(mock_stat /p/slow.bin in_flight)"
if [ "$n" = "1" ]; then pass
else fail "proxy_artifact_count=${n:-?} after the cancelled fill, want 1 (the whole.bin row only)" \
  "client got $(size_of "$W/slow.out") bytes; upstream GETs still writing=${inflight:-?}"; fi

begin_test "FIX #6648: a download cut off at the stream deadline leaves no catalog placeholder"
t0="$(date +%s)"
get "$BASE/api/v1/repositories/${R}/download/trickle.bin" "$W/trickle.out" 25 >/dev/null
el=$(( $(date +%s) - t0 ))
n="$(wait_count 1)"
if [ "$n" = "1" ] && [ "$(size_of "$W/trickle.out")" -lt $((4 * MIB)) ]; then pass
else fail "proxy_artifact_count=${n:-?} after the cut-off fill, want 1" \
  "the download ended after ${el} s with $(size_of "$W/trickle.out") bytes"; fi

begin_test "FIX #6648: admin stats proxy_artifact_count moves by the committed object only"
after="$(admin_proxy_count)"
if [ -n "$after" ] && [ "$((after - STATS_BEFORE))" = "1" ]; then pass
else fail "admin stats proxy_artifact_count ${STATS_BEFORE} -> ${after:-?}, want +1"; fi

begin_test "CONTROL: all three serves stay in the download history"
d="$(breakdown proxy_download_count)"
if [ "$d" = "3" ]; then pass; else fail "proxy_download_count=${d:-?}, want 3"; fi

end_suite
