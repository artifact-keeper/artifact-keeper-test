#!/usr/bin/env bash
# =============================================================================
# tiers/s3-multipart-part-size/oracle.sh
#   #6795: S3_MULTIPART_PART_SIZE sets the smallest streamed part and
#   S3_MULTIPART_MAX_IN_FLIGHT_PARTS the parts one upload sends at once. With
#   8 MiB a 40 MiB streamed upload goes up as five 8 MiB parts, on main as
#   eight 5 MiB parts. The parts are counted from MinIO's own trace, as in
#   s3-max-parts. See the manifest for the gates.
#
# run.sh exported BASE_URL, DB_CONTAINER, ADMIN_PASS, RUN_ID, DTF_SLOT,
# DTF_DIR, BACKEND_IMAGE, RELEASE_GATE=1, JUNIT_OUTPUT_DIR, COMMON_SH. The
# manifest exported S3_MULTIPART_PART_SIZE=8388608 and
# S3_MULTIPART_MAX_IN_FLIGHT_PARTS=2.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${DB_CONTAINER:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"
: "${DTF_SLOT:?}"; : "${RUN_ID:?}"; : "${DTF_DIR:?}"; : "${BACKEND_IMAGE:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"

BASE="$BASE_URL"
BACKEND_CTR="${DB_CONTAINER%-db}-backend"
MINIO_CTR="${DB_CONTAINER%-db}-minio"
TRACE=/tmp/dtf-s3-trace.json
MIB=1048576
BIG_MIB=40
WANT_FIX="8 8 8 8 8"
WANT_MAIN="5 5 5 5 5 5 5 5"

setup_workdir
W="$WORK_DIR"

jqr(){ jq -r "$1" 2>/dev/null || true; }
sha_of(){ sha256sum "$1" 2>/dev/null | awk '{print $1}' || true; }

FAILS=0
DETAIL=""
fail_g(){ echo "   !!! GATE-FAIL: $1"; FAILS=$((FAILS+1)); DETAIL="${DETAIL}GATE-FAIL: $1
"; }
note(){ echo "   $1"; DETAIL="${DETAIL}$1
"; }
reset_case(){ FAILS=0; DETAIL=""; }
finish_case(){ if [ "$FAILS" -eq 0 ]; then pass; else fail "$1" "$DETAIL"; fi; }

login(){
  curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"${ADMIN_PASS}\"}" | jqr '.access_token // .token // empty'
}
gen_put(){ # <path> <file> <out> -> HTTP code
  curl -s --max-time 300 -o "$3" -w '%{http_code}' -X PUT -H "Authorization: Bearer $TOK" \
    -H 'Content-Type: application/octet-stream' -T "$2" "$BASE/api/v1/repositories/${R_GEN}/artifacts/$1" || true
}
gen_get(){ # <path> <out> <headers> -> HTTP code
  rm -f "$2"
  curl -s --max-time 300 -D "$3" -o "$2" -w '%{http_code}' -H "Authorization: Bearer $TOK" \
    "$BASE/api/v1/repositories/${R_GEN}/download/$1" || true
}

# --- MinIO trace -------------------------------------------------------------
trace_start(){
  docker exec -d "$MINIO_CTR" sh -c "mc alias set dtf http://127.0.0.1:9000 minioadmin minioadmin >/dev/null 2>&1; mc admin trace --json dtf >> ${TRACE} 2>&1" 2>/dev/null || true
}
trace_lines(){ docker exec "$MINIO_CTR" sh -c "wc -l < ${TRACE} 2>/dev/null || echo 0" 2>/dev/null | tr -d '[:space:]' || true; }
trace_since(){ docker exec "$MINIO_CTR" sh -c "tail -n +$(( $1 + 1 )) ${TRACE}" 2>/dev/null || true; }
# parts_of <since-line> -> the part sizes (MiB, in partNumber order) of the one
# multipart upload completed after that line, e.g. "5 10 20 5". `rx` is the
# request bytes MinIO received for the part (payload plus ~100 bytes of
# headers), so floor(rx / MiB) is the payload size in whole MiB.
parts_of(){
  local since="$1" _i dump path
  for _i in $(seq 1 40); do
    dump="$(trace_since "$since")"
    path="$(printf '%s\n' "$dump" | jq -r 'select(.api == "s3.CompleteMultipartUpload") | .path' 2>/dev/null | tail -1)"
    [ -n "$path" ] && break
    sleep 0.5
  done
  [ -n "$path" ] || { echo ""; return 0; }
  printf '%s\n' "$dump" | jq -r --arg p "$path" --argjson mib "$MIB" '
    select(.api == "s3.PutObjectPart" and .path == $p)
    | [((.query | capture("partNumber=(?<n>[0-9]+)").n) | tonumber), ((.callStats.rx // .size) / $mib | floor)]
    | @tsv' 2>/dev/null | sort -n | awk '{printf "%s%s", (NR>1?" ":""), $2} END{print ""}'
}

# traced_upload <name> <path> <file>: upload while tracing; sets UP_CODE, UP_PARTS.
traced_upload(){
  local before
  before="$(trace_lines)"
  UP_CODE="$(gen_put "$2" "$3" "$W/$1.put")"
  UP_PARTS="$(parts_of "${before:-0}")"
}


backend_env(){ docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$BACKEND_CTR" 2>/dev/null | grep '^S3_MULTIPART_' | sort | tr '\n' ' ' || true; }

# =============================================================================
begin_suite "s3-multipart-part-size"

begin_test "setup: admin login, a generic repository on S3 (MinIO), MinIO trace running"
TOK="$(login)"
if [ -z "$TOK" ]; then infra_fail "admin login failed at $BASE"; end_suite; fi
SUF="${RUN_ID##*-}-$$"
R_GEN="s3ps-${DTF_SLOT}-${SUF}"
r="$(curl -s -X POST "$BASE/api/v1/repositories" -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' \
  -d "$(jq -nc --arg k "$R_GEN" '{key:$k,name:$k,format:"generic",repo_type:"local",is_public:false}')" | jqr '.key // empty')"
[ "$r" = "$R_GEN" ] || { infra_fail "could not create generic repository ${R_GEN}"; end_suite; }
trace_start
for _i in $(seq 1 20); do docker exec "$MINIO_CTR" test -s "$TRACE" 2>/dev/null && break; sleep 0.5; done
if ! docker exec "$MINIO_CTR" test -e "$TRACE" 2>/dev/null; then infra_fail "mc admin trace did not start in ${MINIO_CTR}"; end_suite; fi
ENV_NOW="$(backend_env)"
echo "-- repo ${R_GEN}; backend ${ENV_NOW:-no S3_MULTIPART_ variables}"
case "$ENV_NOW" in
  *"S3_MULTIPART_MAX_IN_FLIGHT_PARTS=2 "*"S3_MULTIPART_PART_SIZE=8388608 "*) ;;
  *) infra_fail "the backend was not started with the tier's S3_MULTIPART_ settings (got '${ENV_NOW}')"; end_suite ;;
esac
pass

head -c $(( BIG_MIB * MIB )) /dev/urandom > "$W/big.bin"
begin_test "FIX #6795: with S3_MULTIPART_PART_SIZE=8 MiB a ${BIG_MIB} MiB streamed upload reaches MinIO as parts of ${WANT_FIX// //} MiB"
reset_case
traced_upload big big/big.bin "$W/big.bin"
note "upload HTTP ${UP_CODE}; MinIO PutObjectPart sizes (MiB, by partNumber): ${UP_PARTS:-<no completed multipart upload in the trace>}"
[ "$UP_CODE" = "201" ] || fail_g "upload was HTTP ${UP_CODE}: $(head -c 300 "$W/big.put")"
[ -n "$UP_PARTS" ] || fail_g "MinIO's trace shows no completed multipart upload for the streamed body"
[ "$UP_PARTS" = "$WANT_FIX" ] || fail_g "parts were [${UP_PARTS}], expected [${WANT_FIX}]; [${WANT_MAIN}] is the fixed 5 MiB schedule, i.e. S3_MULTIPART_PART_SIZE ignored"
finish_case "#6795: S3_MULTIPART_PART_SIZE does not set the streamed part size"

begin_test "FIX #6795: the backend reports the part size and parts in flight it uses at start-up"
reset_case
line="$(docker logs "$BACKEND_CTR" 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | grep -a 'S3 multipart uploads configured' | tail -1)" || true
note "log: ${line:-<no 'S3 multipart uploads configured' line>}"
grep -q 'part_size_mib=8' <<<"$line" || fail_g "no part_size_mib=8 in the start-up line"
grep -q 'max_in_flight=2' <<<"$line" || fail_g "no max_in_flight=2 in the start-up line"
finish_case "#6795: the start-up line does not report the multipart settings"

begin_test "CONTROL: the ${BIG_MIB} MiB upload downloads byte-exact"
reset_case
g="$(gen_get big/big.bin "$W/big.get" "$W/big.hdr")"
note "download HTTP ${g}, $(wc -c < "$W/big.get" | tr -d '[:space:]') bytes, sha $(sha_of "$W/big.get")"
[ "$g" = "200" ] && [ "$(sha_of "$W/big.get")" = "$(sha_of "$W/big.bin")" ] || fail_g "the large download is not byte-exact"
finish_case "a large streamed S3 upload does not round-trip byte-exact"

end_suite
