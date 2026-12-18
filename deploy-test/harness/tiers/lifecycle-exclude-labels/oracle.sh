#!/usr/bin/env bash
# =============================================================================
# tiers/lifecycle-exclude-labels/oracle.sh (artifact-keeper#7223)
# =============================================================================
# See the manifest for the feature and the gates.
#
# run.sh exported BASE_URL, DB_CONTAINER, ADMIN_PASS, RUN_ID, DTF_SLOT,
# RELEASE_GATE=1, JUNIT_OUTPUT_DIR, COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${DB_CONTAINER:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"
: "${DTF_SLOT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
set +e

BASE="$BASE_URL"
DBC="$DB_CONTAINER"

setup_workdir
W="$WORK_DIR"

jqr(){ jq -r "$1" 2>/dev/null || true; }
psql_q(){ docker exec "$DBC" psql -U registry -d artifact_registry -tAc "$1" 2>/dev/null | tr -d '[:space:]' || true; }
psql_x(){ docker exec "$DBC" psql -U registry -d artifact_registry -v ON_ERROR_STOP=1 -tAc "$1" >/dev/null 2>&1; }

FAILS=0
DETAIL=""
fail_g(){ echo "   !!! GATE-FAIL: $1"; FAILS=$((FAILS+1)); DETAIL="${DETAIL}GATE-FAIL: $1
"; }
note(){ echo "   $1"; DETAIL="${DETAIL}$1
"; }
reset_case(){ FAILS=0; DETAIL=""; }
finish_case(){ if [ "$FAILS" -eq 0 ]; then pass; else fail "$1" "$DETAIL"; fi; }

# http <method> <path> <outfile> [curl args...] -> HTTP code (admin bearer)
http(){
  local m="$1" u="$2" o="$3"
  shift 3
  rm -f "$o"
  curl -s --max-time 60 -o "$o" -w '%{http_code}' -X "$m" -H "Authorization: Bearer $TOK" "$@" "$BASE$u" || true
  [ -f "$o" ] || : > "$o"
}
body(){ head -c 400 "$1" 2>/dev/null | tr -d '\n' || true; }
post_json(){ http POST "$1" "$2" -H 'Content-Type: application/json' -d "$3"; }

POLICIES=()
policy_cleanup(){ local p; for p in "${POLICIES[@]:-}"; do [ -n "$p" ] && http DELETE "/api/v1/admin/lifecycle/$p" "$W/del" >/dev/null; done; POLICIES=(); }
trap policy_cleanup EXIT
mkpol(){ # <json body> -> sets PCODE, PID (empty on failure); response in $W/pol
  PCODE="$(post_json /api/v1/admin/lifecycle "$W/pol" "$1")"
  PID="$(jqr '.id // empty' < "$W/pol")"
  [ -n "$PID" ] && POLICIES+=("$PID")
  return 0
}
mkrepo(){ # <key> -> id
  curl -s -X POST "$BASE/api/v1/repositories" -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' \
    -d "$(jq -nc --arg k "$1" '{key:$k,name:$k,format:"generic",repo_type:"local",is_public:false}')" \
    | jqr '.id // empty'
}
# seed <repo key> <path> : upload a small unique file, backdate it 20 days, echo its artifact id
seed(){
  printf '%s %s %s\n' "$1" "$2" "$RANDOM$RANDOM" > "$W/up.bin"
  local c
  c="$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $TOK" -H 'Content-Type: application/octet-stream' \
    --data-binary "@$W/up.bin" "$BASE/api/v1/repositories/$1/artifacts/$2" || true)"
  [ "$c" = "201" ] || { infra_fail "upload $1/$2 was HTTP $c"; end_suite; }
  psql_x "UPDATE artifacts a SET created_at = NOW() - INTERVAL '20 days' FROM repositories r WHERE r.id=a.repository_id AND r.key='$1' AND a.path='$2';"
  psql_q "SELECT a.id FROM artifacts a JOIN repositories r ON r.id=a.repository_id WHERE r.key='$1' AND a.path='$2' AND NOT a.is_deleted;"
}
gone(){ psql_q "SELECT is_deleted FROM artifacts WHERE id='$1';"; }
label(){ post_json "/api/v1/artifacts/$1/labels/$2" "$W/lbl" "$(jq -nc --arg v "$3" '{value:$v}')"; }

# =============================================================================
begin_suite "lifecycle-exclude-labels"

begin_test "setup: admin login, two generic repositories with two 20-day-old artifacts each"
TOK="$(curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"${ADMIN_PASS}\"}" | jqr '.access_token // .token // empty')"
if [ -z "$TOK" ]; then infra_fail "admin login failed at $BASE"; end_suite; fi
SUF="$(echo "${RUN_ID##*-}" | tr 'A-Z_' 'a-z-' | tr -cd 'a-z0-9-')-$$"
EXK="lc-exlbl-${DTF_SLOT}-${SUF}"
MTK="lc-mtlbl-${DTF_SLOT}-${SUF}"
EXR="$(mkrepo "$EXK")"; MTR="$(mkrepo "$MTK")"
[ -n "$EXR" ] && [ -n "$MTR" ] || { infra_fail "could not create repositories $EXK $MTK"; end_suite; }
KEPT="$(seed "$EXK" app/1.0/kept.bin)"
SWEPT="$(seed "$EXK" app/1.1/swept.bin)"
CI="$(seed "$MTK" app/1.0/ci.bin)"
OTHER="$(seed "$MTK" app/1.1/other.bin)"
[ -n "$KEPT" ] && [ -n "$SWEPT" ] && [ -n "$CI" ] && [ -n "$OTHER" ] || { infra_fail "artifact ids missing: $KEPT $SWEPT $CI $OTHER"; end_suite; }
pass

begin_test "CONTROL: labels are stored, and a max_age_days 14 policy without labels previews both artifacts"
reset_case
c1="$(label "$KEPT" retain true)"
c2="$(label "$CI" env ci)"
stored="$(psql_q "SELECT count(*) FROM artifact_labels WHERE (artifact_id='$KEPT' AND label_key='retain' AND label_value='true') OR (artifact_id='$CI' AND label_key='env' AND label_value='ci');")"
note "label POSTs HTTP ${c1}/${c2}, stored ${stored}/2"
[ "$c1" = "200" ] && [ "$c2" = "200" ] && [ "$stored" = "2" ] || fail_g "labels were not stored: HTTP ${c1}/${c2}, ${stored}/2 rows, $(body "$W/lbl")"
mkpol "$(jq -nc --arg n "lc-ctl-${SUF}" --arg r "$EXR" '{name:$n,repository_ids:[$r],policy_type:"max_age_days",config:{days:14}}')"
[ -n "$PID" ] || { infra_fail "control policy create was HTTP ${PCODE}: $(body "$W/pol")"; end_suite; }
c="$(http POST "/api/v1/admin/lifecycle/$PID/preview" "$W/pv")"
pm="$(jqr '.artifacts_matched' < "$W/pv")"
note "preview HTTP ${c} matched=${pm}"
[ "$c" = "200" ] && [ "$pm" = "2" ] || fail_g "preview was HTTP ${c} matched=${pm}, expected 200 matched=2"
policy_cleanup
finish_case "control: labels or a plain max_age_days preview broken"

begin_test "FIX #7223: exclude.labels {retain: true} keeps the labelled artifact, previews 1 and the run deletes only the unlabelled one"
reset_case
mkpol "$(jq -nc --arg n "lc-exlbl-${SUF}" --arg r "$EXR" '{name:$n,repository_ids:[$r],policy_type:"max_age_days",config:{days:14,exclude:{labels:{retain:"true"}}}}')"
note "create HTTP ${PCODE} $(body "$W/pol" | head -c 200)"
EXPID="$PID"
if [ -z "$EXPID" ]; then
  fail_g "a policy with exclude.labels was refused: HTTP ${PCODE} (main: 400 unknown key 'exclude.labels')"
else
  c="$(http POST "/api/v1/admin/lifecycle/$EXPID/preview" "$W/pv")"
  pm="$(jqr '.artifacts_matched' < "$W/pv")"
  c2="$(http POST "/api/v1/admin/lifecycle/$EXPID/execute" "$W/ex")"
  er="$(jqr '.artifacts_removed' < "$W/ex")"
  note "preview HTTP ${c} matched=${pm}; execute HTTP ${c2} removed=${er}; kept deleted=$(gone "$KEPT") swept deleted=$(gone "$SWEPT")"
  [ "$c" = "200" ] && [ "$pm" = "1" ] || fail_g "preview was HTTP ${c} matched=${pm}, expected 200 matched=1"
  [ "$c2" = "200" ] && [ "$er" = "1" ] || fail_g "execute was HTTP ${c2} removed=${er}, expected 200 removed=1"
  [ "$(gone "$KEPT")" = "f" ] || fail_g "the retain=true artifact was deleted"
  [ "$(gone "$SWEPT")" = "t" ] || fail_g "the unlabelled 20-day-old artifact survived"
fi
finish_case "#7223: exclude.labels does not protect a labelled artifact"

begin_test "FIX #7223: once the label is removed, the next run deletes the artifact"
reset_case
if [ -z "$EXPID" ]; then
  fail_g "no exclude.labels policy to run (create refused above)"
else
  c="$(http DELETE "/api/v1/artifacts/$KEPT/labels/retain" "$W/dl")"
  c2="$(http POST "/api/v1/admin/lifecycle/$EXPID/execute" "$W/ex")"
  er="$(jqr '.artifacts_removed' < "$W/ex")"
  note "label DELETE HTTP ${c}; execute HTTP ${c2} removed=${er}; kept deleted=$(gone "$KEPT")"
  [ "$c" = "204" ] || fail_g "label DELETE was HTTP ${c}"
  [ "$c2" = "200" ] && [ "$er" = "1" ] || fail_g "execute was HTTP ${c2} removed=${er}, expected 200 removed=1"
  [ "$(gone "$KEPT")" = "t" ] || fail_g "the unlabelled artifact survived the second run"
fi
policy_cleanup
finish_case "#7223: a removed label still protects"

begin_test "FIX #7223: match.labels {env: \"\"} limits a max_age_days policy to the artifact labelled env=ci"
reset_case
mkpol "$(jq -nc --arg n "lc-mtlbl-${SUF}" --arg r "$MTR" '{name:$n,repository_ids:[$r],policy_type:"max_age_days",config:{days:14,match:{labels:{env:""}}}}')"
note "create HTTP ${PCODE} $(body "$W/pol" | head -c 200)"
if [ -z "$PID" ]; then
  fail_g "a policy with match.labels was refused: HTTP ${PCODE} (main: 400 unknown key 'match.labels')"
else
  c="$(http POST "/api/v1/admin/lifecycle/$PID/preview" "$W/pv")"
  pm="$(jqr '.artifacts_matched' < "$W/pv")"
  c2="$(http POST "/api/v1/admin/lifecycle/$PID/execute" "$W/ex")"
  er="$(jqr '.artifacts_removed' < "$W/ex")"
  note "preview HTTP ${c} matched=${pm}; execute HTTP ${c2} removed=${er}; ci deleted=$(gone "$CI") other deleted=$(gone "$OTHER")"
  [ "$c" = "200" ] && [ "$pm" = "1" ] || fail_g "preview was HTTP ${c} matched=${pm}, expected 200 matched=1"
  [ "$c2" = "200" ] && [ "$er" = "1" ] || fail_g "execute was HTTP ${c2} removed=${er}, expected 200 removed=1"
  [ "$(gone "$CI")" = "t" ] || fail_g "the env=ci artifact survived"
  [ "$(gone "$OTHER")" = "f" ] || fail_g "the unlabelled artifact outside match.labels was deleted"
fi
policy_cleanup
finish_case "#7223: match.labels does not scope the policy"

end_suite
