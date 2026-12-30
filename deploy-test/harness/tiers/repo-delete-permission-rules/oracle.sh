#!/usr/bin/env bash
# =============================================================================
# tiers/repo-delete-permission-rules/oracle.sh  (artifact-keeper#7217, #7228)
#   Deleting a repository removes the permission rules that target it, and a
#   rule write for a missing target is refused. See the manifest for the gates.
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

# rule <target_type> <target_id> -> the new rule's id
rule(){
  call POST /api/v1/permissions "$W/rule.out" \
    "{\"principal_type\":\"group\",\"principal_id\":\"${GID}\",\"target_type\":\"$1\",\"target_id\":\"$2\",\"actions\":[\"read\"]}" >/dev/null
  jqr '.id // empty' "$W/rule.out"
}

# repo <key> -> the new Docker Local repository's id
repo(){
  call POST /api/v1/repositories "$W/repo.out" \
    "{\"key\":\"$1\",\"name\":\"$1\",\"format\":\"docker\",\"repo_type\":\"local\",\"is_public\":false}" >/dev/null
  jqr '.id // empty' "$W/repo.out"
}

# The group's rule ids, one per line
group_rules(){
  call GET "/api/v1/permissions?principal_id=${GID}&per_page=100" "$W/list.out" >/dev/null
  jqr '.items[]?.id' "$W/list.out"
}

# =============================================================================
begin_suite "repo-delete-permission-rules"

begin_test "setup: admin login, a group, two Docker Local repositories, a project, three rules"
TOK="$(curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"${ADMIN_PASS}\"}" | jqr '.access_token // .token // empty')"
if [ -z "$TOK" ]; then infra_fail "admin login failed at $BASE"; end_suite; fi
R="rdp-${RUN_ID##*-}-$$"
SETUP_ERR=""
call POST /api/v1/groups "$W/group.out" "{\"name\":\"${R}-grp\",\"description\":\"dtf 7217\"}" >/dev/null
GID="$(jqr '.id // empty' "$W/group.out")"
[ -n "$GID" ] || SETUP_ERR="${SETUP_ERR} group"
DOOMED_ID="$(repo "${R}-doomed")"; [ -n "$DOOMED_ID" ] || SETUP_ERR="${SETUP_ERR} repo:doomed"
OTHER_ID="$(repo "${R}-other")"; [ -n "$OTHER_ID" ] || SETUP_ERR="${SETUP_ERR} repo:other"
call POST /api/v1/projects "$W/project.out" "{\"key\":\"${R}-prj\",\"name\":\"${R}-prj\"}" >/dev/null
PID="$(jqr '.id // empty' "$W/project.out")"
[ -n "$PID" ] || SETUP_ERR="${SETUP_ERR} project"
if [ -n "$SETUP_ERR" ]; then infra_fail "setup failed:${SETUP_ERR}"; end_suite; fi
DOOMED_RULE="$(rule repository "$DOOMED_ID")"
OTHER_RULE="$(rule repository "$OTHER_ID")"
PROJECT_RULE="$(rule project "$PID")"
if [ -z "$DOOMED_RULE" ] || [ -z "$OTHER_RULE" ] || [ -z "$PROJECT_RULE" ]; then
  infra_fail "rule create failed: $(cat "$W/rule.out" 2>/dev/null)"; end_suite
fi
listed="$(group_rules | sort | tr '\n' ' ')"
want="$(printf '%s\n' "$DOOMED_RULE" "$OTHER_RULE" "$PROJECT_RULE" | sort | tr '\n' ' ')"
if [ "$listed" != "$want" ]; then infra_fail "the group lists [${listed}], want [${want}]"; end_suite; fi
pass

begin_test "setup: DELETE the repository and wait for its delete job to reach done"
c="$(call DELETE "/api/v1/repositories/${R}-doomed" "$W/del.out")"
JOB="$(jqr '.id // empty' "$W/del.out")"
status=""; phase=""
if [ "$c" = "202" ] && [ -n "$JOB" ]; then
  for _ in $(seq 1 60); do
    call GET "/api/v1/repository-deletions/${JOB}" "$W/job.out" >/dev/null
    status="$(jqr '.status // empty' "$W/job.out")"; phase="$(jqr '.phase // empty' "$W/job.out")"
    case "$status" in completed|completed_with_errors|failed) break ;; esac
    sleep 1
  done
fi
if [ "$status" = "completed" ] && [ "$phase" = "done" ]; then pass
else infra_fail "DELETE -> HTTP ${c}, job ${JOB:-none} ended ${status:-?}/${phase:-?}"; end_suite; fi

# =============================================================================
begin_test "FIX #7217: the deleted repository's rule is gone from GET /api/v1/permissions"
after="$(group_rules)"
c="$(call GET "/api/v1/permissions/${DOOMED_RULE}" "$W/one.out")"
if ! printf '%s\n' "$after" | grep -qx "$DOOMED_RULE" && [ "$c" = "404" ]; then pass
else fail "rule ${DOOMED_RULE} on the deleted repository: listed=$(printf '%s\n' "$after" | grep -cx "$DOOMED_RULE" || true), GET -> HTTP ${c}" \
  "target_name=$(jqr '.target_name' "$W/one.out")"; fi

begin_test "CONTROL: the rules on another repository and on a project stay, and so does the group"
c="$(call GET "/api/v1/groups/${GID}" "$W/g.out")"
if printf '%s\n' "$after" | grep -qx "$OTHER_RULE" && printf '%s\n' "$after" | grep -qx "$PROJECT_RULE" \
   && [ "$c" = "200" ]; then pass
else fail "listed after the delete: [$(printf '%s' "$after" | tr '\n' ' ')], want ${OTHER_RULE} and ${PROJECT_RULE}" "GET group -> HTTP ${c}"; fi

begin_test "CONTROL: a repository created under the freed key lists no rules"
NEW_ID="$(repo "${R}-doomed")"
c="$(call GET "/api/v1/permissions?target_id=${NEW_ID}" "$W/new.out")"
n="$(jqr '.items | length' "$W/new.out")"
if [ -n "$NEW_ID" ] && [ "$NEW_ID" != "$DOOMED_ID" ] && [ "$c" = "200" ] && [ "$n" = "0" ]; then pass
else fail "new repository ${NEW_ID:-none} (old ${DOOMED_ID}): HTTP ${c}, ${n:-?} rules"; fi

# =============================================================================
begin_test "FIX #7228: a rule for a repository that does not exist answers 400 and is not stored"
GHOST="00000000-7228-4000-8000-$(printf '%012d' $$)"
c="$(call POST /api/v1/permissions "$W/ghost.out" \
  "{\"principal_type\":\"group\",\"principal_id\":\"${GID}\",\"target_type\":\"repository\",\"target_id\":\"${GHOST}\",\"actions\":[\"read\"]}")"
call GET "/api/v1/permissions?principal_id=${GID}&target_id=${GHOST}" "$W/ghost-list.out" >/dev/null
n="$(jqr '.items | length' "$W/ghost-list.out")"
if [ "$c" = "400" ] && [ "$n" = "0" ]; then pass
else fail "POST rule on missing repository ${GHOST}: HTTP ${c} (want 400), ${n:-?} stored" "$(head -c 300 "$W/ghost.out")"; fi

begin_test "FIX #7228: moving a rule onto the deleted repository answers 400 and keeps the rule"
c="$(call PUT "/api/v1/permissions/${OTHER_RULE}" "$W/move.out" \
  "{\"principal_type\":\"group\",\"principal_id\":\"${GID}\",\"target_type\":\"repository\",\"target_id\":\"${DOOMED_ID}\",\"actions\":[\"read\"]}")"
call GET "/api/v1/permissions/${OTHER_RULE}" "$W/kept.out" >/dev/null
t="$(jqr '.target_id // empty' "$W/kept.out")"
if [ "$c" = "400" ] && [ "$t" = "$OTHER_ID" ]; then pass
else fail "PUT rule ${OTHER_RULE} onto deleted ${DOOMED_ID}: HTTP ${c} (want 400), target now ${t:-?} (want ${OTHER_ID})"; fi

end_suite
