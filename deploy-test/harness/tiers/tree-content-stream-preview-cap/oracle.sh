#!/usr/bin/env bash
# =============================================================================
# tiers/tree-content-stream-preview-cap/oracle.sh (artifact-keeper#6465)
# =============================================================================
# run.sh exports BASE_URL, DB_CONTAINER, ADMIN_USER, ADMIN_PASS, RUN_ID,
# DTF_SLOT, COMMON_SH. See the manifest for the bug and the gates.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${DB_CONTAINER:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
# common.sh turns on errexit; every probe here is judged by its assertion.
set +e

SUF="$(echo "${RUN_ID##*-}" | tr -cd '0-9' | tail -c 8)$$"
REPO="tcs-${DTF_SLOT:-x}-${SUF}"
CAP=1048576
BIG="pkg/big-${SUF}.bin"     # 8 MiB of random bytes
LARGE="pkg/large-${SUF}.bin" # 1 MiB + 10 bytes

WORK="$(mktemp -d -t dtf-tcs-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

is_2xx() { case "$1" in 2??) return 0 ;; *) return 1 ;; esac; }
sha_of() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }
size_of() { wc -c <"$1" 2>/dev/null | tr -d ' '; }
hdr() { grep -i "^${2}:" "$1" 2>/dev/null | head -1 | cut -d' ' -f2- | tr -d '\r'; }
psql_q() { docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tAqc "$1" 2>/dev/null | tr -d '[:space:]'; }
# content <path> <out> [max_bytes] -> HTTP code; headers in <out>.h
content() {
  local q="repository_key=${REPO}&path=$1"
  [ -n "${3:-}" ] && q="${q}&max_bytes=$3"
  local c
  c="$(curl -s --max-time 120 -D "$2.h" -o "$2" -w '%{http_code}' "${AUTHZ[@]}" \
        "${BASE_URL}/api/v1/tree/content?${q}" 2>/dev/null)"
  echo "${c:-000}"
}

begin_suite "tree-content-stream-preview-cap (#6465)"
auth_admin
AUTHZ=(-H "Authorization: Bearer ${ADMIN_TOKEN}")

begin_test "setup: a private generic repository with an 8 MiB and a 1 MiB + 10 byte file"
SF=""
c="$(curl -s -o "${WORK}/mk.json" -w '%{http_code}' -X POST "${AUTHZ[@]}" -H 'Content-Type: application/json' \
      -d "{\"key\":\"${REPO}\",\"name\":\"${REPO}\",\"format\":\"generic\",\"repo_type\":\"local\",\"is_public\":false}" \
      "${BASE_URL}/api/v1/repositories")"
is_2xx "$c" || SF="${SF} create=${c}"
head -c $((8 * 1024 * 1024)) /dev/urandom >"${WORK}/big"
head -c $((CAP + 10)) /dev/urandom >"${WORK}/large"
for spec in "big:${BIG}" "large:${LARGE}"; do
  c="$(curl -s -o /dev/null -w '%{http_code}' --max-time 120 -X PUT "${AUTHZ[@]}" \
        --data-binary "@${WORK}/${spec%%:*}" "${BASE_URL}/api/v1/repositories/${REPO}/artifacts/${spec#*:}")"
  is_2xx "$c" || SF="${SF} upload ${spec#*:}=${c}"
done
BIG_SIZE="$(size_of "${WORK}/big")"; LARGE_SIZE="$(size_of "${WORK}/large")"
ROW_BIG="$(psql_q "SELECT a.size_bytes FROM artifacts a JOIN repositories r ON r.id = a.repository_id WHERE r.key = '${REPO}' AND a.path = '${BIG}' AND NOT a.is_deleted")"
ROW_LARGE="$(psql_q "SELECT a.size_bytes FROM artifacts a JOIN repositories r ON r.id = a.repository_id WHERE r.key = '${REPO}' AND a.path = '${LARGE}' AND NOT a.is_deleted")"
echo "-- size_bytes: big ${ROW_BIG:-?} (file ${BIG_SIZE}), large ${ROW_LARGE:-?} (file ${LARGE_SIZE})"
{ [ "$ROW_BIG" = "$BIG_SIZE" ] && [ "$ROW_LARGE" = "$LARGE_SIZE" ]; } || SF="${SF} size_bytes rows big=${ROW_BIG:-none} large=${ROW_LARGE:-none}"
if [ -n "$SF" ]; then infra_fail "setup failed:${SF}"; end_suite; exit $?; fi
pass

begin_test "CONTROL: the 8 MiB download is byte-identical with Content-Length == size_bytes"
c="$(content "$BIG" "${WORK}/dl")"
got_sha="$(sha_of "${WORK}/dl")"; want_sha="$(sha_of "${WORK}/big")"
cl="$(hdr "${WORK}/dl.h" content-length)"
if [ "$c" = 200 ] && [ "$got_sha" = "$want_sha" ] && [ "$cl" = "$ROW_BIG" ]; then pass
else fail "download: ${c}, $(size_of "${WORK}/dl") bytes, sha ${got_sha:0:16} (want ${want_sha:0:16}), Content-Length '${cl}' (want ${ROW_BIG})" "$(head -c 400 "${WORK}/dl.h")"; fi

begin_test "CONTROL: max_bytes=4 answers the 4-byte prefix with x-content-size the full size"
c="$(content "$BIG" "${WORK}/p4" 4)"
got="$(od -An -tx1 "${WORK}/p4" | tr -d ' \n')"; want="$(head -c 4 "${WORK}/big" | od -An -tx1 | tr -d ' \n')"
xs="$(hdr "${WORK}/p4.h" x-content-size)"
if [ "$c" = 200 ] && [ "$(size_of "${WORK}/p4")" = 4 ] && [ "$got" = "$want" ] && [ "$xs" = "$BIG_SIZE" ]; then pass
else fail "max_bytes=4: ${c}, $(size_of "${WORK}/p4") bytes '${got}' (want '${want}'), x-content-size '${xs}' (want ${BIG_SIZE})"; fi

begin_test "CONTROL: max_bytes at or above the size answers the whole file"
c1="$(content "$LARGE" "${WORK}/eq" "$LARGE_SIZE")"; c2="$(content "$LARGE" "${WORK}/over" $((LARGE_SIZE * 4)))"
want_sha="$(sha_of "${WORK}/large")"
if [ "$c1" = 200 ] && [ "$c2" = 200 ] && [ "$(sha_of "${WORK}/eq")" = "$want_sha" ] && [ "$(sha_of "${WORK}/over")" = "$want_sha" ]; then pass
else fail "max_bytes=size: ${c1} $(size_of "${WORK}/eq") bytes; max_bytes=4*size: ${c2} $(size_of "${WORK}/over") bytes (want ${LARGE_SIZE}, same SHA-256)"; fi

begin_test "CONTROL: an absent path answers 404"
c="$(content "pkg/absent-${SUF}.bin" "${WORK}/none")"
if [ "$c" = 404 ]; then pass; else fail "absent path: ${c} (want 404)"; fi

# cap_case <label> <path> <local file> <size>: max_bytes = size - 1
cap_case() {
  local out="${WORK}/cap-$1"
  local c; c="$(content "$2" "$out" $(( $4 - 1 )))"
  local n; n="$(size_of "$out")"
  local xs; xs="$(hdr "${out}.h" x-content-size)"
  local want; want="$(head -c "$CAP" "$3" | sha256sum | cut -d' ' -f1)"
  if [ "$c" = 200 ] && [ "$n" = "$CAP" ] && [ "$(sha_of "$out")" = "$want" ] && [ "$xs" = "$4" ]; then pass
  else fail "#6465: max_bytes=$(( $4 - 1 )) on the $1 file: ${c}, ${n} bytes (want ${CAP}, the 1 MiB prefix), x-content-size '${xs}' (want $4)"; fi
}

begin_test "FIX #6465: max_bytes just under a 1 MiB + 10 byte file answers exactly 1 MiB, its prefix"
cap_case "1 MiB + 10 byte" "$LARGE" "${WORK}/large" "$LARGE_SIZE"

begin_test "FIX #6465: max_bytes just under an 8 MiB file answers exactly 1 MiB, its prefix"
cap_case "8 MiB" "$BIG" "${WORK}/big" "$BIG_SIZE"

end_suite
