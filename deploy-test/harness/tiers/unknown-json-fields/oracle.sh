#!/usr/bin/env bash
# =============================================================================
# tiers/unknown-json-fields/oracle.sh
#   #7398 permission rules and the age gate config refuse a JSON field they do
#         not know instead of dropping it
# See the manifest for the bug, the primitives and the gates.
#
# run.sh exported BASE_URL, ADMIN_PASS, RUN_ID, JUNIT_OUTPUT_DIR, COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"

BASE="$BASE_URL"
setup_workdir
W="$WORK_DIR"

jqr(){ jq -r "$1" 2>/dev/null || true; }

FAILS=0
DETAIL=""
fail_g(){ echo "   !!! GATE-FAIL: $1"; FAILS=$((FAILS+1)); DETAIL="${DETAIL}GATE-FAIL: $1
"; }
reset_case(){ FAILS=0; DETAIL=""; }
finish_case(){ if [ "$FAILS" -eq 0 ]; then pass; else fail "$1" "$DETAIL"; fi; }

login(){ # <user> <password> -> prints a token
  curl -s --max-time 30 -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
    -d "$(jq -n --arg u "$1" --arg p "$2" '{username:$u,password:$p}')" \
    | jqr '.access_token // .token // empty'
}
api(){ # <method> <path> [body] -> sets ST, body in $W/api
  local body=()
  [ -n "${3:-}" ] && body=(-H 'Content-Type: application/json' -d "$3")
  ST="$(curl -s --max-time 30 -o "$W/api" -w '%{http_code}' -X "$1" \
    -H "Authorization: Bearer $TOK" ${body[@]+"${body[@]}"} "${BASE}$2" || true)"
}
snip(){ head -c 300 "$W/api" 2>/dev/null | tr '\n' ' ' || true; }

rule(){ # <actions json> -> prints a rule for U on the repository
  jq -nc --arg u "$U_ID" --arg r "$L_ID" --argjson a "$1" \
    '{principal_type:"user",principal_id:$u,target_type:"repository",target_id:$r,actions:$a}'
}
with(){ jq -c "$2" <<<"$1"; } # <json> <jq update>
rules(){ # prints the ids of U's rules on the repository
  api GET "/api/v1/permissions?principal_type=user&principal_id=${U_ID}&target_id=${L_ID}&per_page=100"
  jqr '.items[].id' < "$W/api"
}
u_reads(){ # prints the status U gets for the artifact
  curl -s --max-time 30 -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $UTOK" \
    "${BASE}/api/v1/repositories/${L}/download/${ART}" || true
}
refused(){ # <field>: the last call answered 400 and named the field
  if [ "$ST" != "400" ]; then
    fail_g "answered ${ST}, expected 400: $(snip)"
  elif ! grep -q "$1" "$W/api"; then
    fail_g "the 400 does not name $1: $(snip)"
  fi
}

L="dtf-fields-l-${RUN_ID}"
R="dtf-fields-r-${RUN_ID}"
U="dtf-fields-u-${RUN_ID}"
U_PASS="DtfFields_${RUN_ID}_Aa1!"
ART="com/example/rest/a.txt"

cleanup(){
  for r in "$L" "$R"; do api DELETE "/api/v1/repositories/$r"; done
  if [ -n "${U_ID:-}" ]; then api DELETE "/api/v1/users/${U_ID}"; fi
}
add_exit_handler "cleanup"

# =============================================================================
begin_suite "unknown-json-fields"

begin_test "setup: a private repository with one artifact, a user with no grant, an npm Remote"
TOK="$(login admin "$ADMIN_PASS")"
if [ -z "$TOK" ]; then infra_fail "admin login failed at $BASE"; end_suite; fi
SETUP_ERR=""
api POST /api/v1/repositories "$(jq -n --arg k "$L" \
  '{key:$k,name:$k,format:"generic",repo_type:"local",is_public:false}')"
L_ID="$(jqr '.id // empty' < "$W/api")"; [ -n "$L_ID" ] || SETUP_ERR="${SETUP_ERR} create:$L:${ST}"
api POST /api/v1/repositories "$(jq -n --arg k "$R" \
  '{key:$k,name:$k,format:"npm",repo_type:"remote",is_public:false,upstream_url:"https://registry.npmjs.org"}')"
[ -n "$(jqr '.id // empty' < "$W/api")" ] || SETUP_ERR="${SETUP_ERR} create:$R:${ST}"
echo "outside the pattern" > "$W/a.txt"
c="$(curl -s --max-time 30 -o "$W/api" -w '%{http_code}' -X PUT -H "Authorization: Bearer $TOK" \
  --data-binary @"$W/a.txt" "${BASE}/api/v1/repositories/${L}/artifacts/${ART}" || true)"
case "$c" in 200|201) ;; *) SETUP_ERR="${SETUP_ERR} upload:${c}" ;; esac
api POST /api/v1/users "$(jq -n --arg u "$U" --arg p "$U_PASS" \
  '{username:$u,password:$p,email:($u+"@dtf.invalid")}')"
U_ID="$(jqr '.user.id // .id // empty' < "$W/api")"; [ -n "$U_ID" ] || SETUP_ERR="${SETUP_ERR} user:${ST}"
UTOK="$(login "$U" "$U_PASS")"; [ -n "$UTOK" ] || SETUP_ERR="${SETUP_ERR} user-login"
if [ -n "$SETUP_ERR" ]; then infra_fail "setup failed:${SETUP_ERR} $(snip)"; end_suite; fi
c="$(u_reads)"
if [ "$c" = "200" ]; then infra_fail "U reads the private repository without a grant"; end_suite; fi
pass

begin_test "FIX #7398: creating a rule with a top-level path_pattern is refused and grants nothing"
reset_case
api POST /api/v1/permissions "$(with "$(rule '["read"]')" '.path_pattern="com/example/lib/**"')"
refused path_pattern
IDS="$(rules)"
[ -z "$IDS" ] || fail_g "a rule was stored: $(snip)"
c="$(u_reads)"
[ "$c" != "200" ] || fail_g "U reads ${ART}, a path outside the pattern"
finish_case "a dropped field stored a wider grant"
for id in $IDS; do api DELETE "/api/v1/permissions/${id}"; done

begin_test "CONTROL: the same rule without the unknown field is created and U reads the artifact"
reset_case
api POST /api/v1/permissions "$(rule '["read"]')"
P_ID="$(jqr '.id // empty' < "$W/api")"
[ "$ST" = "200" ] && [ -n "$P_ID" ] || fail_g "the create answered ${ST}: $(snip)"
c="$(u_reads)"
[ "$c" = "200" ] || fail_g "U gets ${c} with a read grant"
finish_case "a valid rule was refused"

begin_test "FIX #7398: updating a rule with a top-level path_pattern is refused and changes nothing"
reset_case
api PUT "/api/v1/permissions/${P_ID}" "$(with "$(rule '["read","write"]')" '.path_pattern="com/example/lib/**"')"
refused path_pattern
api GET "/api/v1/permissions/${P_ID}"
GOT="$(jqr '.actions | sort | join(",")' < "$W/api")"
[ "$GOT" = "read" ] || fail_g "the rule's actions are '${GOT}', expected read"
finish_case "a dropped field widened a rule"

begin_test "CONTROL: the same update without the unknown field is applied"
reset_case
api PUT "/api/v1/permissions/${P_ID}" "$(rule '["read","write"]')"
[ "$ST" = "200" ] || fail_g "the update answered ${ST}: $(snip)"
api GET "/api/v1/permissions/${P_ID}"
GOT="$(jqr '.actions | sort | join(",")' < "$W/api")"
[ "$GOT" = "read,write" ] || fail_g "the rule's actions are '${GOT}', expected read,write"
finish_case "a valid update was refused"

GATE='{"enabled":true,"min_age_days":7,"mode":"first_seen"}'
begin_test "FIX #7398: setting the age gate with dry_run is refused and leaves the gate off"
reset_case
api PUT "/api/v1/repositories/${R}/age-gate" "$(with "$GATE" '.dry_run=true')"
refused dry_run
api GET "/api/v1/repositories/${R}/age-gate"
GOT="$(jqr '.enabled' < "$W/api")"
[ "$GOT" = "false" ] || fail_g "the gate reads enabled=${GOT}, expected false"
finish_case "a dropped field turned the gate on"

begin_test "CONTROL: the same policy without the unknown field is applied"
reset_case
api PUT "/api/v1/repositories/${R}/age-gate" "$GATE"
[ "$ST" = "200" ] || fail_g "the update answered ${ST}: $(snip)"
api GET "/api/v1/repositories/${R}/age-gate"
GOT="$(jqr '"\(.enabled),\(.min_age_days),\(.mode)"' < "$W/api")"
[ "$GOT" = "true,7,first_seen" ] || fail_g "the policy reads '${GOT}'"
finish_case "a valid policy was refused"

end_suite
