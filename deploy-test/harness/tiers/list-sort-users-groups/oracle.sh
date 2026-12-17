#!/usr/bin/env bash
# =============================================================================
# tiers/list-sort-users-groups/oracle.sh  (artifact-keeper#5844)
#   The user and group lists sort on the server. See the manifest for the gates.
#
# run.sh exported BASE_URL, ADMIN_PASS, RUN_ID, COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"

BASE="$BASE_URL"

setup_workdir
W="$WORK_DIR"

jqr(){ jq -r "$@" 2>/dev/null || true; }

# call <method> <path> <out> [json] -> "<http_code>"
call(){
  if [ -n "${4:-}" ]; then
    curl -s --max-time 30 -o "$3" -w '%{http_code}' -X "$1" -H "Authorization: Bearer $TOK" \
      -H 'Content-Type: application/json' -d "$4" "${BASE}$2" || true
  else
    curl -s --max-time 30 -o "$3" -w '%{http_code}' -X "$1" -H "Authorization: Bearer $TOK" "${BASE}$2" || true
  fi
}

# names <list path> <field> -> "<http_code> <name> <name>"
names(){
  local c
  c="$(call GET "$1" "$W/list.out")"
  echo "$c $(jqr ".items[]?.$2" "$W/list.out" | tr '\n' ' ')"
}

# =============================================================================
begin_suite "list-sort-users-groups"

begin_test "setup: admin login, five groups and five users"
TOK="$(curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"${ADMIN_PASS}\"}" | jqr '.access_token // .token // empty')"
if [ -z "$TOK" ]; then infra_fail "admin login failed at $BASE"; end_suite; fi
R="ls-${RUN_ID##*-}-$$"
SETUP_ERR=""
for i in 0 1 2 3 4; do
  c="$(call POST /api/v1/groups "$W/g.out" "{\"name\":\"${R}-${i}\",\"description\":\"dtf 5844\"}")"
  case "$c" in 200|201) ;; *) SETUP_ERR="${SETUP_ERR} group${i}:${c}" ;; esac
  c="$(call POST /api/v1/users "$W/u.out" "{\"username\":\"${R}-${i}\",\"email\":\"${R}-${i}@example.test\",\"password\":\"Dtf-5844-pass!\"}")"
  case "$c" in 200|201) ;; *) SETUP_ERR="${SETUP_ERR} user${i}:${c}" ;; esac
done
if [ -n "$SETUP_ERR" ]; then infra_fail "setup failed:${SETUP_ERR}"; end_suite; fi
pass

# =============================================================================
begin_test "FIX #5844: page 2 of the groups sorted by name descending"
got="$(names "/api/v1/groups?search=${R}&per_page=2&page=2&sort_by=name&sort_order=desc" name)"
want="200 ${R}-2 ${R}-1 "
if [ "$got" = "$want" ]; then pass; else fail "got [${got}], want [${want}]"; fi

begin_test "FIX #5844: page 2 of the users sorted by username descending"
got="$(names "/api/v1/users?search=${R}&per_page=2&page=2&sort_by=username&sort_order=desc" username)"
if [ "$got" = "$want" ]; then pass; else fail "got [${got}], want [${want}]"; fi

begin_test "FIX #5844: an unknown sort_by or sort_order answers 400"
a="$(call GET "/api/v1/groups?sort_by=g.name" "$W/bad1.out")"
b="$(call GET "/api/v1/users?sort_by=password_hash" "$W/bad2.out")"
c="$(call GET "/api/v1/users?sort_by=email&sort_order=sideways" "$W/bad3.out")"
if [ "$a" = "400" ] && [ "$b" = "400" ] && [ "$c" = "400" ]; then pass
else fail "groups sort_by=g.name -> ${a}, users sort_by=password_hash -> ${b}, sort_order=sideways -> ${c}, want 400 each"; fi

begin_test "CONTROL: without sort parameters both lists keep name order"
g="$(names "/api/v1/groups?search=${R}&per_page=2&page=1" name)"
u="$(names "/api/v1/users?search=${R}&per_page=2&page=1" username)"
want="200 ${R}-0 ${R}-1 "
if [ "$g" = "$want" ] && [ "$u" = "$want" ]; then pass
else fail "groups [${g}], users [${u}], want [${want}]"; fi

end_suite
