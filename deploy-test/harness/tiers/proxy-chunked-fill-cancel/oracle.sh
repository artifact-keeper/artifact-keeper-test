#!/usr/bin/env bash
# =============================================================================
# tiers/proxy-chunked-fill-cancel/oracle.sh  (artifact-keeper#7212)
#   A cancelled fill over a chunked upstream body caches nothing. See the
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

# =============================================================================
begin_suite "proxy-chunked-fill-cancel"

begin_test "setup: admin login, chunked upstream files on the mock, a Generic Remote"
TOK="$(curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"${ADMIN_PASS}\"}" | jqr '.access_token // .token // empty')"
if [ -z "$TOK" ]; then infra_fail "admin login failed at $BASE"; end_suite; fi
if [ "$(curl -s --max-time 5 "${MOCK}/__readyz" || true)" != "ok" ]; then
  infra_fail "mock upstream not reachable on ${MOCK}"; end_suite
fi
R="pcf-${RUN_ID##*-}-$$"
SETUP_ERR=""
head -c 65536 /dev/urandom > "$W/whole.bin"
head -c $((2 * MIB)) /dev/urandom > "$W/slow.bin"
[ "$(mock_put /c/whole.bin "$W/whole.bin" 'chunked=1&chunk=16384')" = "65536" ] || SETUP_ERR="${SETUP_ERR} mock:whole"
# Chunked, 64 KiB pieces 200 ms apart: about 6.4 s to send.
[ "$(mock_put /c/slow.bin "$W/slow.bin" 'chunked=1&chunk=65536&trickle_ms=200')" = "$((2 * MIB))" ] || SETUP_ERR="${SETUP_ERR} mock:slow"
made="$(curl -s -X POST "$BASE/api/v1/repositories" -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' \
  -d "{\"key\":\"$R\",\"name\":\"$R\",\"format\":\"generic\",\"repo_type\":\"remote\",\"is_public\":false,\"upstream_url\":\"${UP}/c/\"}" \
  | jqr '.key // empty')"
[ "$made" = "$R" ] || SETUP_ERR="${SETUP_ERR} remote"
if [ -n "$SETUP_ERR" ]; then infra_fail "setup failed:${SETUP_ERR}"; end_suite; fi
pass

# =============================================================================
begin_test "CONTROL: a whole chunked download commits and the next one is served from the cache"
c1="$(get "$BASE/api/v1/repositories/${R}/download/whole.bin" "$W/whole1.out" 30)"
sleep 2
c2="$(get "$BASE/api/v1/repositories/${R}/download/whole.bin" "$W/whole2.out" 30)"
g="$(mock_stat /c/whole.bin get)"
if [ "$c1" = "200" ] && [ "$c2" = "200" ] && cmp -s "$W/whole.bin" "$W/whole1.out" \
   && cmp -s "$W/whole.bin" "$W/whole2.out" && [ "$g" = "1" ]; then pass
else fail "whole.bin: HTTP ${c1} / ${c2}, $(size_of "$W/whole1.out") / $(size_of "$W/whole2.out") bytes, upstream GETs=${g:-?} (want 1)"; fi

begin_test "FIX #7212: a fill cancelled with its client over a chunked body is not cached"
get "$BASE/api/v1/repositories/${R}/download/slow.bin" "$W/slow1.out" 1 >/dev/null
cut="$(size_of "$W/slow1.out")"
# The writer ends right after the tee is dropped, give it a moment
sleep 3
c="$(get "$BASE/api/v1/repositories/${R}/download/slow.bin" "$W/slow2.out" 30)"
g="$(mock_stat /c/slow.bin get)"
if [ "$c" = "200" ] && cmp -s "$W/slow.bin" "$W/slow2.out" && [ "$g" = "2" ]; then pass
else fail "after a hang-up at ${cut} bytes the next download is HTTP ${c} with $(size_of "$W/slow2.out") of $((2 * MIB)) bytes" \
  "upstream GETs=${g:-?} (want 2, the second download goes upstream again)"; fi

end_suite
