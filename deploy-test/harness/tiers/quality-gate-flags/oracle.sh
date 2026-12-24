#!/usr/bin/env bash
# =============================================================================
# tiers/quality-gate-flags/oracle.sh  (artifact-keeper#7411)
#   A gate with enforce_on_promotion off does not block a promotion, a
#   suppressed issue leaves the health row and the gate, and the high and
#   medium limits count their own severity. See the manifest for the gates.
#
# run.sh exported BASE_URL, ADMIN_USER, ADMIN_PASS, RUN_ID, DTF_SLOT,
# COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"; : "${DTF_SLOT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
set +e

BASE="$BASE_URL"
ADMIN="${ADMIN_USER:-admin}"

setup_workdir
W="$WORK_DIR"

jqr(){ jq -r "$1" 2>/dev/null || true; }

# call <method> <path> [json body] -> sets CODE, body in $W/out.json
call(){
  local args=(-s --max-time 60 -o "$W/out.json" -w '%{http_code}' -X "$1" -H "Authorization: Bearer $TOK")
  [ $# -ge 3 ] && args+=(-H 'Content-Type: application/json' -d "$3")
  CODE="$(curl "${args[@]}" "$BASE$2" || true)"
}

mk_repo(){ # <key> <format> <type>
  call POST /api/v1/repositories "$(jq -n --arg k "$1" --arg f "$2" --arg t "$3" '{key:$k,name:$k,format:$f,repo_type:$t}')"
  jqr '.id // empty' < "$W/out.json"
}

set_gate(){ call PUT "/api/v1/quality/gates/${GATE}" "$1"; [ "$CODE" = 200 ]; }

# evaluate -> the violated rules, space separated, or "ERR <code>"
evaluate(){
  call POST "/api/v1/quality/gates/evaluate/${ART}"
  if [ "$CODE" = 200 ]; then jqr '[.violations[].rule] | join(" ")' < "$W/out.json"; else echo "ERR $CODE"; fi
}

health(){ call GET "/api/v1/quality/health/artifacts/${ART}"; jqr '.total_issues // "none"' < "$W/out.json"; }

promote(){
  call POST "/api/v1/promotion/repositories/${STG}/artifacts/${ART}/promote" "{\"target_repository\":\"${REL}\"}"
  echo "$CODE"
}

# =============================================================================
begin_suite "quality-gate-flags-7411"

begin_test "setup: a Maven staging and release repository, a checked jar, a blocking gate"
TOK="$(curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"${ADMIN}\",\"password\":\"${ADMIN_PASS}\"}" | jqr '.access_token // .token // empty')"
if [ -z "$TOK" ]; then infra_fail "admin login failed at $BASE"; end_suite; fi
SUF="${DTF_SLOT}x${RUN_ID##*-}"
STG="qg7411-stg-${SUF}"
REL="qg7411-rel-${SUF}"
STG_ID="$(mk_repo "$STG" maven staging)"
REL_ID="$(mk_repo "$REL" maven local)"
cleanup_repos(){
  for k in "$STG" "$REL"; do curl -s -o /dev/null --max-time 30 -X DELETE -H "Authorization: Bearer $TOK" "$BASE/api/v1/repositories/$k" || true; done
}
add_exit_handler "cleanup_repos"
head -c 2048 /dev/urandom > "$W/demo-1.0.jar"
PUT_CODE="$(curl -s -o /dev/null -w '%{http_code}' --max-time 60 -u "${ADMIN}:${ADMIN_PASS}" -T "$W/demo-1.0.jar" \
  "$BASE/maven/${STG}/com/example/qg7411/demo/1.0/demo-1.0.jar" || true)"
call GET "/api/v1/repositories/${STG}/artifacts?per_page=50"
ART="$(jqr '[(.items // .)[] | select(.path | endswith("demo-1.0.jar"))][0].id // empty' < "$W/out.json")"
SETUP_ERR=""
[ -n "$STG_ID" ] && [ -n "$REL_ID" ] || SETUP_ERR="${SETUP_ERR} repositories"
[ -n "$ART" ] || SETUP_ERR="${SETUP_ERR} jar upload (PUT ${PUT_CODE})"
# meta_check_ids -> the artifact's metadata_completeness check ids, one per line
meta_check_ids(){
  call GET "/api/v1/quality/checks?artifact_id=${ART}"
  jqr '.[] | select(.check_type == "metadata_completeness") | .id' < "$W/out.json"
}
if [ -z "$SETUP_ERR" ]; then
  BEFORE="$(meta_check_ids)"
  call POST /api/v1/quality/checks/trigger "{\"artifact_id\":\"${ART}\"}"
  CHECK=""; TOTAL="none"
  for _i in $(seq 1 30); do
    CHECK="$(meta_check_ids | grep -vxF "${BEFORE:-none}" | head -n1)"
    [ -n "$CHECK" ] && TOTAL="$(health)" && [ "$TOTAL" != none ] && break
    sleep 1
  done
  [ -n "$CHECK" ] && [ "$TOTAL" != none ] || SETUP_ERR="${SETUP_ERR} no new check and health row after the trigger"
fi
if [ -z "$SETUP_ERR" ]; then
  call GET "/api/v1/quality/checks/${CHECK}/issues"
  cp "$W/out.json" "$W/issues.json"
  N_MED="$(jqr '[.[] | select(.severity == "medium")] | length' < "$W/issues.json")"
  N_HIGH="$(jqr '[.[] | select(.severity == "high" or .severity == "critical")] | length' < "$W/issues.json")"
  ISSUES="$(jqr '.[].id' < "$W/issues.json")"
  echo "   health total_issues ${TOTAL}, medium ${N_MED}, high or critical ${N_HIGH}, issues $(echo "$ISSUES" | grep -c .)"
  if [ -z "$CHECK" ] || [ "${N_MED:-0}" -lt 1 ] || [ "${N_HIGH:-1}" != 0 ] || [ "$TOTAL" -le "$N_MED" ]; then
    SETUP_ERR="${SETUP_ERR} the metadata check did not leave a medium plus a low issue and no high one"
  fi
fi
if [ -z "$SETUP_ERR" ]; then
  call POST /api/v1/quality/gates "$(jq -n --arg r "$STG_ID" --arg n "qg7411-${SUF}" \
    '{repository_id:$r,name:$n,min_health_score:100,action:"block",enforce_on_promotion:true,accepted_grade_status:"any"}')"
  GATE="$(jqr '.id // empty' < "$W/out.json")"
  [ -n "$GATE" ] || SETUP_ERR="${SETUP_ERR} gate create ${CODE}"
fi
if [ -n "$SETUP_ERR" ]; then infra_fail "setup failed:${SETUP_ERR}"; end_suite; fi
pass

begin_test "CONTROL: a failing blocking gate enforced on promotion answers 409"
got="$(promote)"
if [ "$got" = 409 ]; then pass; else fail "promotion answered ${got}, expected 409" "$(head -c 300 "$W/out.json")"; fi

begin_test "FIX #7411: the same gate with enforce_on_promotion off lets the promotion through"
if set_gate '{"enforce_on_promotion":false}'; then
  got="$(promote)"
  if [ "$got" = 200 ]; then pass; else fail "promotion answered ${got}, expected 200 (main: 409)" "$(head -c 300 "$W/out.json")"; fi
else
  fail "gate update answered ${CODE}"
fi

begin_test "FIX #7411: max_high_issues 0 passes an artifact with no high issue"
set_gate '{"min_health_score":0,"max_high_issues":0}' || true
got="$(evaluate)"
if [ -z "$got" ]; then pass; else fail "violations: ${got} (main: max_high_issues counts the medium and low issues)"; fi

begin_test "FIX #7411: max_medium_issues at the medium count passes"
set_gate "{\"max_high_issues\":100,\"max_medium_issues\":${N_MED}}" || true
got="$(evaluate)"
if [ -z "$got" ]; then pass; else fail "violations: ${got} (main: max_medium_issues compares the total)"; fi

begin_test "CONTROL: max_medium_issues 0 fails with rule max_medium_issues"
set_gate '{"max_medium_issues":0}' || true
got="$(evaluate)"
if [ "$got" = max_medium_issues ]; then pass; else fail "violations: '${got}', expected max_medium_issues"; fi

begin_test "FIX #7411: suppressing every issue clears total_issues and the gate"
bad=""
for i in $ISSUES; do
  call POST "/api/v1/quality/issues/${i}/suppress" '{"reason":"accepted for the 7411 tier"}'
  [ "$CODE" = 200 ] || bad="${bad} ${i}:${CODE}"
done
total="$(health)"
got="$(evaluate)"
if [ -z "$bad" ] && [ "$total" = 0 ] && [ -z "$got" ]; then
  pass
else
  fail "total_issues ${total} (main: unchanged), violations '${got}'${bad:+, suppress failed:${bad}}"
fi

end_suite
