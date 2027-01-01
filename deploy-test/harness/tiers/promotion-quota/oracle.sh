#!/usr/bin/env bash
# Backend #6978. Exercise the same promotion twice with different target quotas.
set -uo pipefail
: "${BASE_URL:?}" "${DB_CONTAINER:?}" "${COMMON_SH:?}"
# shellcheck source=/dev/null
source "$COMMON_SH"
begin_suite "promotion-quota"
setup_workdir
auth_admin

sql() {
  docker exec "$DB_CONTAINER" psql -v ON_ERROR_STOP=1 -U registry -d artifact_registry -Atqc "$1"
}
prefix="promo-$RANDOM-$RANDOM"
src="$prefix-stage"
dst="$prefix-local"
payload="$WORK_DIR/object.bin"
out="$WORK_DIR/response.json"
promote() {
  curl -sS --max-time 60 -o "$out" -w '%{http_code}' -X POST \
    -H "$(auth_header)" -H 'Content-Type: application/json' \
    -d "{\"target_repository\":\"$dst\"}" \
    "$BASE_URL/api/v1/promotion/repositories/$src/artifacts/$id/promote"
}
target_rows() {
  sql "SELECT count(*) FROM artifacts a JOIN repositories r ON a.repository_id=r.id WHERE r.key='$dst' AND NOT a.is_deleted"
}
begin_test "stage an 8 KiB object and set a 1 KiB destination quota"
if create_repo "$src" generic staging && create_repo "$dst" generic local &&
   head -c 8192 /dev/urandom > "$payload" &&
   id=$(curl -fsS --max-time 60 -X PUT -H "$(auth_header)" --data-binary "@$payload" \
      "$BASE_URL/api/v1/repositories/$src/artifacts/object.bin" | jq -er '.id') &&
   [[ -n "$id" ]] &&
   [[ $(sql "UPDATE repositories SET quota_bytes=1024 WHERE key='$dst' RETURNING quota_bytes") == 1024 ]]; then
  pass
else
  fail "could not prepare quota fixture"
  end_suite
  exit 1
fi

begin_test "FIX #6978: an over-quota promotion is refused without a destination row"
status=$(promote)
rows=$(target_rows)
if [[ "$status" == 403 && "$rows" == 0 ]] && grep -q QUOTA_EXCEEDED "$out"; then
  pass "HTTP 403 QUOTA_EXCEEDED, empty destination"
else
  fail "over-quota promotion returned HTTP $status with $rows destination rows"
fi

begin_test "retry into the same destination with room for the copy"
if sql "UPDATE repositories SET quota_bytes=65536 WHERE key='$dst'" &&
   [[ $(promote) == 2?? ]] && [[ $(target_rows) == 1 ]] &&
   curl -fsS --max-time 60 -H "$(auth_header)" -o "$WORK_DIR/copy" \
     "$BASE_URL/api/v1/repositories/$dst/download/object.bin" &&
   cmp -s "$payload" "$WORK_DIR/copy"; then
  pass "one byte-identical copy"
else
  fail "promotion with sufficient quota did not produce the expected copy"
fi
end_suite
