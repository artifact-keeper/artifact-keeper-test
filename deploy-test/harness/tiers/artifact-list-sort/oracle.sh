#!/usr/bin/env bash
# =============================================================================
# tiers/artifact-list-sort/oracle.sh: the flat artifact list sorts by size or
# creation time before paging, and the cursor walk of each order has no gaps
# or repeats (artifact-keeper#6352). See the manifest.
#
# run.sh exports BASE_URL, DB_CONTAINER, ADMIN_PASS, DTF_SLOT, RUN_ID,
# COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${DB_CONTAINER:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"
: "${DTF_SLOT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
# common.sh turns on errexit; every probe here records its outcome instead.
set +e

BASE="$BASE_URL"
SFX="${DTF_SLOT}-${RUN_ID##*-}-$$"
SFX="${SFX//[^a-zA-Z0-9]/}"
setup_workdir
W="$WORK_DIR"

jqr(){ jq -r "$@" 2>/dev/null || true; }
# Comma-separated results only, the trailing tr strips the newline psql adds.
psql_q(){ docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tAqc "$1" 2>/dev/null | tr -d '[:space:]'; }

FAILS=0
DETAIL=""
fail_g(){ echo "   !!! GATE-FAIL: $1"; FAILS=$((FAILS+1)); DETAIL="${DETAIL}GATE-FAIL: $1
"; }
note(){ echo "   $1"; DETAIL="${DETAIL}$1
"; }
reset_case(){ FAILS=0; DETAIL=""; }
finish_case(){ if [ "$FAILS" -eq 0 ]; then pass; else fail "$1" "$DETAIL"; fi; }

# req <method> <path> <token> [json] -> CODE, BODY
req(){
  local m="$1" p="$2" t="$3" d="${4:-}"
  local -a ca=(-s -o "${W}/body" -w '%{http_code}' --max-time 60 -X "$m")
  [ -n "$t" ] && ca+=(-H "Authorization: Bearer ${t}")
  [ -n "$d" ] && ca+=(-H 'Content-Type: application/json' --data-binary "$d")
  : >"${W}/body"
  CODE="$(curl "${ca[@]}" "${BASE}${p}" 2>/dev/null)"; [ -n "$CODE" ] || CODE=000
  BODY="$(cat "${W}/body" 2>/dev/null || true)"
}
is_2xx(){ case "$1" in 2??) return 0;; *) return 1;; esac; }
login_tok(){
  req POST /api/v1/auth/login "" "$(jq -nc --arg u "$1" --arg p "$2" '{username:$u,password:$p}')"
  jqr '.access_token // .token // empty' <<<"$BODY"
}
# mkrepo <key> <repo_type> <is_public> [upstream_url] -> id
mkrepo(){
  req POST /api/v1/repositories "$TOK" "$(jq -nc --arg k "$1" --arg t "$2" --argjson pub "$3" --arg u "${4:-}" \
    '{key:$k,name:$k,format:"generic",repo_type:$t,is_public:$pub} + (if $u == "" then {} else {upstream_url:$u} end)')"
  jqr '.id // empty' <<<"$BODY"
}
add_member(){ # <virtual> <member> <priority> -> CODE
  req POST "/api/v1/repositories/$1/members" "$TOK" "$(jq -nc --arg m "$2" --argjson p "$3" '{member_key:$m,priority:$p}')"
}
# upload <key> <path> <size>: <size> bytes that differ per path
upload(){
  yes "$2" 2>/dev/null | tr -d '\n' | head -c "$3" >"${W}/payload"
  CODE="$(curl -s -o /dev/null -w '%{http_code}' --max-time 60 -X PUT -H "Authorization: Bearer ${TOK}" \
    --data-binary "@${W}/payload" "${BASE}/api/v1/repositories/$1/artifacts/$2")"
}

# walk <token> <key> <query>: every path of a per_page=2 cursor walk, comma
# separated, in WALK; WALK_ERR says why a walk stopped early.
walk(){
  local tok="$1" key="$2" q="$3" cur="" n=0 url items
  WALK=""; WALK_ERR=""
  while [ "$n" -lt 20 ]; do
    n=$((n+1))
    url="/api/v1/repositories/${key}/artifacts?per_page=2"
    [ -n "$q" ] && url="${url}&${q}"
    [ -n "$cur" ] && url="${url}&cursor=${cur}"
    req GET "$url" "$tok"
    if [ "$CODE" != 200 ]; then WALK_ERR="page ${n} answered ${CODE}: ${BODY:0:200}"; return; fi
    items="$(jqr '[.items[].path] | join(",")' <<<"$BODY")"
    [ -n "$items" ] && WALK="${WALK:+${WALK},}${items}"
    cur="$(jqr '.next_cursor // empty' <<<"$BODY")"
    [ -n "$cur" ] || return
  done
  WALK_ERR="the walk did not end after 20 pages"
}
# sql_order <repo ids, quoted and comma separated> <ORDER BY>: the paths in that order
sql_order(){
  psql_q "SELECT string_agg(path, ',' ORDER BY $2) FROM artifacts WHERE repository_id IN ($1) AND is_deleted = false"
}
# cursor <first part> <second part>: the listing's opaque cursor encoding
cursor(){
  jq -nc --arg a "$1" --arg b "$2" '[$a,$b]' | tr -d '\n' | base64 | tr '+/' '-_' | tr -d '=\n'
}
# status <token> <key> <query> -> the HTTP code of one listing read
status(){ req GET "/api/v1/repositories/$2/artifacts?$3" "$1"; printf '%s' "$CODE"; }

begin_suite "artifact-list-sort"

begin_test "setup: admin login, a reader, the repositories and the fixture"
TOK="$(login_tok admin "$ADMIN_PASS")"
[ -n "$TOK" ] || { infra_fail "admin login failed at $BASE"; end_suite; exit 1; }

SRC="als${SFX}"; SRC2="als2${SFX}"; VTWO="alsv${SFX}"
PUB="alsp${SFX}"; PRIV="alsq${SFX}"; VHID="alsh${SFX}"; REM="alsr${SFX}"
SRC_ID="$(mkrepo "$SRC" local true)"; SRC2_ID="$(mkrepo "$SRC2" local true)"
PUB_ID="$(mkrepo "$PUB" local true)"; PRIV_ID="$(mkrepo "$PRIV" local false)"
VTWO_ID="$(mkrepo "$VTWO" virtual true)"; VHID_ID="$(mkrepo "$VHID" virtual true)"
REM_ID="$(mkrepo "$REM" remote true "https://example.com/")"
if [ -z "$SRC_ID" ] || [ -z "$SRC2_ID" ] || [ -z "$PUB_ID" ] || [ -z "$PRIV_ID" ] || [ -z "$VTWO_ID" ] || [ -z "$VHID_ID" ]; then
  infra_fail "repository setup failed (last answer ${CODE}: ${BODY:0:200})"; end_suite; exit 1
fi
ERRS=""
add_member "$VTWO" "$SRC" 1; is_2xx "$CODE" || ERRS="${ERRS} member ${SRC}=${CODE}"
add_member "$VTWO" "$SRC2" 2; is_2xx "$CODE" || ERRS="${ERRS} member ${SRC2}=${CODE}"
add_member "$VHID" "$PUB" 1; is_2xx "$CODE" || ERRS="${ERRS} member ${PUB}=${CODE}"
add_member "$VHID" "$PRIV" 2; is_2xx "$CODE" || ERRS="${ERRS} member ${PRIV}=${CODE}"

# Path order is not size order, c and d tie on size.
for spec in a.bin:50 b.bin:40 c.bin:30 d.bin:30 e.bin:10 f.bin:70 g.bin:5; do
  upload "$SRC" "${spec%%:*}" "${spec##*:}"; is_2xx "$CODE" || ERRS="${ERRS} ${spec%%:*}=${CODE}"
done
upload "$SRC2" "z.bin" 1; is_2xx "$CODE" || ERRS="${ERRS} z.bin=${CODE}"
# The public member's path order is the reverse of its size order.
for spec in p1.bin:3 p2.bin:2 p3.bin:1; do
  upload "$PUB" "${spec%%:*}" "${spec##*:}"; is_2xx "$CODE" || ERRS="${ERRS} ${spec%%:*}=${CODE}"
done
upload "$PRIV" "q.bin" 9; is_2xx "$CODE" || ERRS="${ERRS} q.bin=${CODE}"

# Ascending created_at: f, a, then b c d on one microsecond (split by the
# per_page=2 page boundary, ordered by id), e, g.
TIMED="$(psql_q "WITH u AS (UPDATE artifacts SET created_at = CASE path
  WHEN 'f.bin' THEN TIMESTAMPTZ '2025-12-31 00:00:00+00'
  WHEN 'a.bin' THEN TIMESTAMPTZ '2026-01-01 00:00:00+00'
  WHEN 'e.bin' THEN TIMESTAMPTZ '2026-01-03 00:00:00+00'
  WHEN 'g.bin' THEN TIMESTAMPTZ '2026-01-04 00:00:00+00'
  ELSE TIMESTAMPTZ '2026-01-02 03:04:05.123456+00' END
  WHERE repository_id = '${SRC_ID}' AND is_deleted = false RETURNING 1) SELECT count(*) FROM u")"
[ "$TIMED" = 7 ] || ERRS="${ERRS} created_at=${TIMED}"

R_USER="als${SFX}r"
R_PASS="Als!$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')x9"
req POST /api/v1/users "$TOK" "$(jq -nc --arg u "$R_USER" --arg p "$R_PASS" --arg e "${R_USER}@dtf.local" \
  '{username:$u,password:$p,email:$e,is_admin:false}')"
is_2xx "$CODE" || ERRS="${ERRS} reader=${CODE}"
psql_q "UPDATE users SET must_change_password = false WHERE username = '${R_USER}'" >/dev/null
RTOK="$(login_tok "$R_USER" "$R_PASS")"
[ -n "$RTOK" ] || ERRS="${ERRS} reader-login"
note "remote ${REM_ID:-not created (${CODE})}; errors [${ERRS:-none}]"
if [ -n "$ERRS" ]; then infra_fail "fixture setup failed:${ERRS}"; end_suite; exit 1; fi
pass

begin_test "GUARD: the default order and sort_by=path walk every row once in path order"
reset_case
WANT="$(sql_order "'${SRC_ID}'" "path")"
walk "$TOK" "$SRC" ""; DEF="$WALK"; DEF_ERR="$WALK_ERR"
walk "$TOK" "$SRC" "sort_by=path&sort_order=asc"; BYPATH="$WALK"; BYPATH_ERR="$WALK_ERR"
note "want [${WANT}] default [${DEF}] sort_by=path [${BYPATH}]"
[ -z "$DEF_ERR" ] || fail_g "default walk: ${DEF_ERR}"
[ -z "$BYPATH_ERR" ] || fail_g "sort_by=path walk: ${BYPATH_ERR}"
[ "$DEF" = "$WANT" ] || fail_g "the default walk is [${DEF}], want [${WANT}]"
[ "$BYPATH" = "$WANT" ] || fail_g "the sort_by=path walk is [${BYPATH}], want [${WANT}]"
finish_case "the default path order changed"

# check_walk <query> <ORDER BY> <first>: one FIX case body
check_walk(){
  local want
  want="$(sql_order "'${SRC_ID}'" "$2")"
  walk "$TOK" "$SRC" "$1"
  note "$1: want [${want}] got [${WALK}]"
  [ -z "$WALK_ERR" ] || fail_g "$1: ${WALK_ERR}"
  [ "${WALK%%,*}" = "$3" ] || fail_g "$1: the first row is ${WALK%%,*}, want $3"
  [ "$WALK" = "$want" ] || fail_g "$1: the walk is [${WALK}], want [${want}] (a gap, a repeat or another order)"
}

begin_test "FIX #6352: sort_by=size&sort_order=desc walks the largest first, every row once"
reset_case
check_walk "sort_by=size&sort_order=desc" "size_bytes DESC, id DESC" "f.bin"
finish_case "the size descending walk is not the repository's largest-first order"

begin_test "FIX #6352: sort_by=size walks the smallest first, every row once"
reset_case
check_walk "sort_by=size" "size_bytes ASC, id ASC" "g.bin"
finish_case "the size ascending walk is not the repository's smallest-first order"

begin_test "FIX #6352: sort_by=created_at&sort_order=desc walks the newest first, a created_at tie split across pages included"
reset_case
check_walk "sort_by=created_at&sort_order=desc" "created_at DESC, id DESC" "g.bin"
finish_case "the created_at descending walk is not the repository's newest-first order"

begin_test "FIX #6352: sort_by=created_at walks the oldest first, a created_at tie split across pages included"
reset_case
check_walk "sort_by=created_at" "created_at ASC, id ASC" "f.bin"
finish_case "the created_at ascending walk is not the repository's oldest-first order"

begin_test "FIX #6352: an unknown order, a Remote, a two-member Virtual and a cursor from another order answer 400"
reset_case
req GET "/api/v1/repositories/${SRC}/artifacts?per_page=2&sort_by=size&sort_order=desc" "$TOK"
SIZE_CUR="$(jqr '.next_cursor // empty' <<<"$BODY")"
[ -n "$SIZE_CUR" ] || fail_g "the first size page carries no next_cursor (${CODE})"
YEAR0="$(cursor "created_at:asc:0000-01-01T00:00:00Z" "00000000-0000-0000-0000-000000000001")"
for probe in \
  "${SRC}|sort_by=name" \
  "${SRC}|sort_by=size&sort_order=up" \
  "${VTWO}|sort_by=size" \
  "${VTWO}|sort_by=created_at&sort_order=desc" \
  "${VHID}|sort_by=size&sort_order=desc" \
  "${SRC}|sort_by=created_at&cursor=${SIZE_CUR}" \
  "${SRC}|cursor=${SIZE_CUR}" \
  "${SRC}|sort_by=created_at&cursor=${YEAR0}"; do
  got="$(status "$TOK" "${probe%%|*}" "${probe#*|}")"
  note "admin ${probe%%|*}?${probe#*|} -> ${got}"
  [ "$got" = 400 ] || fail_g "${probe%%|*}?${probe#*|} answered ${got}, want 400"
done
if [ -n "$REM_ID" ]; then
  got="$(status "$TOK" "$REM" "sort_by=created_at")"
  note "admin ${REM}?sort_by=created_at -> ${got}"
  [ "$got" = 400 ] || fail_g "the Remote answered ${got} to sort_by=created_at, want 400"
else
  note "the Remote could not be created, its probe is skipped"
fi
finish_case "a listing that cannot sort, or a cursor it cannot continue, is served instead of refused"

begin_test "GUARD: the two-member Virtual still lists its union by path, and the reader sees only the public member of the other"
reset_case
WANT="$(sql_order "'${SRC_ID}','${SRC2_ID}'" "path")"
walk "$TOK" "$VTWO" ""
note "two-member virtual: want [${WANT}] got [${WALK}]"
[ -z "$WALK_ERR" ] || fail_g "two-member virtual: ${WALK_ERR}"
[ "$WALK" = "$WANT" ] || fail_g "the two-member virtual lists [${WALK}], want [${WANT}]"
walk "$RTOK" "$VHID" ""
note "reader on the virtual with a private member: [${WALK}]"
[ -z "$WALK_ERR" ] || fail_g "reader walk: ${WALK_ERR}"
[ "$WALK" = "p1.bin,p2.bin,p3.bin" ] || fail_g "the reader lists [${WALK}], want [p1.bin,p2.bin,p3.bin] (the private member hidden)"
finish_case "the default Virtual listing or its member visibility changed"

begin_test "FIX #6352: a reader who sees one member of a two-member Virtual gets it sorted, not a 400 that reveals the hidden member"
reset_case
walk "$RTOK" "$VHID" "sort_by=size&sort_order=desc"
note "reader sort_by=size&sort_order=desc: [${WALK}] ${WALK_ERR}"
[ -z "$WALK_ERR" ] || fail_g "reader sorted walk: ${WALK_ERR}"
[ "$WALK" = "p3.bin,p2.bin,p1.bin" ] || fail_g "the reader got [${WALK}], want [p3.bin,p2.bin,p1.bin] (largest first, the private member hidden)"
finish_case "a reader of a Virtual with a hidden member is refused or not sorted"

end_suite
