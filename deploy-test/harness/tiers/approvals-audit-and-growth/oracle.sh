#!/usr/bin/env bash
# =============================================================================
# tiers/approvals-audit-and-growth/oracle.sh
#   (artifact-keeper#7667, #7668, #7703, #7704, #7711, #7714, #7715, #7717)
#   Service account changes are audited, a refused OIDC login ends on the error
#   page, growth has a real baseline, and the answers of monitoring, plugins,
#   approvals, promotion rules and versions say what is so. See the manifest.
#
# run.sh exported BASE_URL, DB_CONTAINER, ADMIN_USER, ADMIN_PASS, RUN_ID,
# DTF_SLOT, TRIVY_PORT (the mock IdP's published port), COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"; : "${DB_CONTAINER:?}"
: "${DTF_SLOT:?}"; : "${TRIVY_PORT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
set +e

BASE="$BASE_URL"
ADMIN="${ADMIN_USER:-admin}"
SFX="${DTF_SLOT}x$(printf '%s' "${RUN_ID##*-}$$" | tr -cd '0-9')"
# A random one per run for the throwaway accounts, with every character class.
UPASS="$(python3 -c 'import secrets; print(secrets.token_hex(12) + "-Xy")')"

setup_workdir
W="$WORK_DIR"

jqr(){ jq -r "$1" 2>/dev/null || true; }
out(){ jqr "$1" < "$W/out.json"; }
body(){ head -c 600 "$W/out.json" 2>/dev/null; }
psql_q(){ docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tAc "$1" 2>/dev/null | tr -d '[:space:]' || true; }
psql_x(){ docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -v ON_ERROR_STOP=1 -tAc "$1" >/dev/null 2>&1; }

# call <method> <path> [json body] -> sets CODE, body in $W/out.json. As the
# administrator, or as the holder of the token in AS.
AS=""
call(){
  local args=(-s --max-time 60 -o "$W/out.json" -w '%{http_code}' -X "$1" -H "Authorization: Bearer ${AS:-$ADMIN_TOKEN}")
  : > "$W/out.json"
  [ $# -ge 3 ] && args+=(-H 'Content-Type: application/json' -d "$3")
  CODE="$(curl "${args[@]}" "$BASE$2" || true)"
}
setup_failed(){ infra_fail "setup failed: $1" "$(body)"; end_suite; exit 1; }

REPOS=(); RULES=(); USERS=(); PLUGIN=""; PROVIDER=""
cleanup(){
  local x
  AS=""
  for x in ${RULES[@]+"${RULES[@]}"}; do call DELETE "/api/v1/promotion-rules/${x}"; done
  for x in ${REPOS[@]+"${REPOS[@]}"}; do call DELETE "/api/v1/repositories/${x}"; done
  for x in ${USERS[@]+"${USERS[@]}"}; do call DELETE "/api/v1/users/${x}"; done
  [ -n "$PROVIDER" ] && call DELETE "/api/v1/admin/sso/oidc/${PROVIDER}"
  [ -n "$PLUGIN" ] && psql_x "DELETE FROM plugins WHERE id = '${PLUGIN}'"
  psql_x "DELETE FROM alert_state WHERE service_name = 'trivy'"
}

# mk_repo <key> <type> [format] [public] -> sets REPO_ID
mk_repo(){
  call POST /api/v1/repositories "$(jq -nc --arg k "$1" --arg t "$2" --arg f "${3:-generic}" --argjson p "${4:-true}" \
    '{key:$k,name:$k,format:$f,repo_type:$t,is_public:$p}')"
  REPO_ID="$(out '.id // empty')"
  [ -n "$REPO_ID" ] || setup_failed "create $1 (HTTP ${CODE})"
  REPOS+=("$1")
}
# mk_user <name> <is_admin> -> sets USER_ID and USER_TOKEN
mk_user(){
  USER_ID="$(create_test_user_with_retry "$1" "$UPASS" "$1@dtf.test" \
    "$(jq -nc --arg u "$1" --arg p "$UPASS" --argjson a "$2" '{username:$u,password:$p,email:"\($u)@dtf.test",is_admin:$a}')")"
  [ -n "$USER_ID" ] || setup_failed "create the user $1"
  USERS+=("$USER_ID")
  USER_TOKEN="$(login_as "$1" "$UPASS")"
  [ -n "$USER_TOKEN" ] || setup_failed "log in as $1"
}
# put_file <repository> <name> <content>, as in call -> sets ART
put_file(){
  CODE="$(curl -s --max-time 60 -o "$W/out.json" -w '%{http_code}' -X PUT -H "Authorization: Bearer ${AS:-$ADMIN_TOKEN}" \
    -H 'Content-Type: application/octet-stream' --data-binary "$3" "$BASE/api/v1/repositories/$1/artifacts/dir/$2" || true)"
  case "$CODE" in 2??) ;; *) setup_failed "upload of $2 to $1 answered ${CODE}" ;; esac
  ART="$(psql_q "SELECT a.id FROM artifacts a JOIN repositories r ON r.id = a.repository_id
    WHERE r.key = '$1' AND a.path = 'dir/$2' AND NOT a.is_deleted")"
  [ -n "$ART" ] || setup_failed "no artifact row for $2 in $1"
}

# =============================================================================
begin_suite "approvals-audit-and-growth"
auth_admin
add_exit_handler "cleanup"

begin_test "setup: a second administrator and a normal user"
ADMIN_ID="$(psql_q "SELECT id FROM users WHERE username = '${ADMIN}'")"
mk_user "aag-admin-${SFX}" true; ADMIN2_ID="$USER_ID"; ADMIN2_TOKEN="$USER_TOKEN"
U_NAME="aag-user-${SFX}"; mk_user "$U_NAME" false; U_ID="$USER_ID"; U_TOKEN="$USER_TOKEN"
pass

# =============================================================================
# #7667: the audit log of service accounts
# =============================================================================
# audited <resource id> <action> <count>: that many rows, all by the administrator
audited(){
  call GET "/api/v1/admin/audit?action=$2&resource_id=$1&per_page=20"
  [ "$(jq -r --arg a "$ADMIN_ID" '"\(.total)/\([.items[] | select(.user_id == $a)] | length)"' "$W/out.json" 2>/dev/null)" = "$3/$3" ]
}
begin_test "CONTROL: #7667 creating a normal user is audited"
if wait_until "USER_CREATED of a normal user" 20 audited "$U_ID" USER_CREATED 1; then pass
else fail "no single USER_CREATED row by the administrator" "$(body)"; fi

begin_test "FIX #7667: creating, editing, deactivating and deleting a service account is audited"
call POST /api/v1/service-accounts "{\"name\":\"aag-${SFX}\"}"
SA="$(out '.id // empty')"; SA_NAME="$(out '.username // empty')"
[ -n "$SA" ] || setup_failed "create a service account (HTTP ${CODE})"
call PATCH "/api/v1/service-accounts/${SA}" '{"display_name":"Build bot"}'; C="$CODE"
call PATCH "/api/v1/service-accounts/${SA}" '{"is_active":false}'; C="$C $CODE"
call DELETE "/api/v1/service-accounts/${SA}"; C="$C $CODE"
[ "$C" = "200 200 204" ] || setup_failed "edit, deactivate and delete answered ${C}"
MISSING=""
for want in "USER_CREATED 1" "USER_UPDATED 2" "USER_DELETED 1"; do
  # shellcheck disable=SC2086
  wait_until "$want" 10 audited "$SA" $want \
    && jq -e --arg n "$SA_NAME" 'all(.items[]; .details.username == $n and .details.is_service_account == true)' "$W/out.json" >/dev/null \
    || MISSING="${MISSING}[${want}: $(out '.total') rows] "
done
if [ -z "$MISSING" ]; then pass
else fail "not recorded with the administrator and '${SA_NAME}': ${MISSING}" "$(body)"; fi

# =============================================================================
# #7668: a refused OIDC login. The cookie jar is the browser.
# =============================================================================
SSO="$BASE/api/v1/auth/sso/oidc"
HTML="text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
# visit <url> <accept> -> sets SEEN ("status location"), body in $W/out.json
visit(){ SEEN="$(curl -s --max-time 60 -o "$W/out.json" -D "$W/hdr" -w '%{http_code}' -b "$W/jar" -c "$W/jar" -H "Accept: $2" "$1" || true)"
  SEEN="$SEEN $(tr -d '\r' < "$W/hdr" | sed -n 's/^[Ll]ocation: *//p')"; }
# start_login -> sets AUTHORIZE, the provider URL the browser is sent to
start_login(){
  : > "$W/jar"; visit "${SSO}/${PROVIDER}/login" "$HTML"; AUTHORIZE="${SEEN#* }"
  [[ "$AUTHORIZE" == http*state=* ]] || setup_failed "the OIDC login answered '${SEEN}'"
}
begin_test "setup: an OIDC provider and a login the provider refuses"
call POST /api/v1/admin/sso/oidc "$(jq -nc --arg n "aag-${SFX}" '{name:$n,issuer_url:"http://mock-oidc",client_id:$n,
  client_secret:"dtf-oidc-secret",is_enabled:true,auto_create_users:true,pkce_enabled:true,map_groups_to_groups:false}')"
PROVIDER="$(out '.id // empty')"
[ -n "$PROVIDER" ] || setup_failed "create the OIDC provider (HTTP ${CODE})"
start_login
STATE="$(sed -n 's/.*[?&]state=\([^&]*\).*/\1/p' <<<"$AUTHORIZE")"
# The mock has no refusal of its own: this is the redirect RFC 6749 4.1.2.1 asks for.
REFUSAL="${SSO}/${PROVIDER}/callback?error=access_denied&error_description=User+denied&state=${STATE}"
pass

begin_test "CONTROL: #7668 a client that does not accept HTML gets the 401 JSON"
visit "$REFUSAL" "application/json"
if [ "$SEEN|$(out .code)" = "401 |AUTH_ERROR" ]; then pass; else fail "answered '${SEEN}', expected 401 AUTH_ERROR" "$(body)"; fi

begin_test "FIX #7668: a browser is sent to the error page when the provider refuses the login"
visit "$REFUSAL" "$HTML"
if [ "$SEEN" = "307 /callback?error=access_denied" ]; then pass
else fail "answered '${SEEN}', expected 307 /callback?error=access_denied" "$(body)"; fi

begin_test "CONTROL: #7668 a login the provider accepts completes"
start_login
CALLBACK="$(curl -s --max-time 30 -o /dev/null -w '%{redirect_url}' "${AUTHORIZE}&sub=aag-oidc-${SFX}&email=aag-oidc-${SFX}%40dtf.test&groups=" || true)"
visit "$CALLBACK" "$HTML"
USERS+=("$(psql_q "SELECT id FROM users WHERE email = 'aag-oidc-${SFX}@dtf.test'")")
if [[ "$SEEN" == "307 /callback?code="* ]]; then pass; else fail "answered '${SEEN}', expected 307 /callback?code=..." "$(body)"; fi

begin_test "FIX #7668: a browser is sent to the error page when the login state is used up"
visit "$CALLBACK" "$HTML"
if [ "$SEEN" = "307 /callback?error=expired" ]; then pass
else fail "answered '${SEEN}', expected 307 /callback?error=expired" "$(body)"; fi

# =============================================================================
# #7717: who uploaded each revision
# =============================================================================
begin_test "setup: a versioned repository with a file uploaded by the administrator, then by the user"
R_VER="aag-versions-${SFX}"; mk_repo "$R_VER" local
call PATCH "/api/v1/repositories/${R_VER}" '{"versioning_enabled":true}'
[ "$CODE" = 200 ] || setup_failed "enable versioning (HTTP ${CODE})"
grant_repo_permission user "$U_ID" "$R_VER" '["read","write"]' || setup_failed "grant the user ${R_VER}"
put_file "$R_VER" file.bin "one ${SFX}"
AS="$U_TOKEN"; put_file "$R_VER" file.bin "two ${SFX}"
call GET "/api/v1/repositories/${R_VER}/versions/dir/file.bin"; AS=""
cp "$W/out.json" "$W/versions.json"
pass
# uploaders <field> -> that field of each revision, oldest first
uploaders(){ jq -r --arg f "$1" '[.items | sort_by(.revision)[] | .[$f] // "none"] | join(" ")' "$W/versions.json" 2>/dev/null; }

begin_test "CONTROL: #7717 the versions have the uploaders' IDs"
if [ "$(uploaders uploaded_by)" = "${ADMIN_ID} ${U_ID}" ]; then pass
else fail "HTTP ${CODE}, uploaded_by is '$(uploaders uploaded_by)', expected '${ADMIN_ID} ${U_ID}'" "$(body)"; fi

begin_test "FIX #7717: the versions name the uploaders to a normal user"
if [ "$(uploaders uploaded_by_username)" = "${ADMIN} ${U_NAME}" ]; then pass
else fail "uploaded_by_username is '$(uploaders uploaded_by_username)', expected '${ADMIN} ${U_NAME}'" "$(body)"; fi

# =============================================================================
# #7703: growth, over 30 days up to the day of the snapshot
# =============================================================================
# growth -> sets GROWTH ("bytes grown/percent/artifacts added/period_start")
growth(){
  call GET "/api/v1/admin/analytics/storage/growth?from=${FROM}&to=${TODAY}"
  GROWTH="$(out '"\(.storage_growth_bytes)/\(.storage_growth_percent | round)/\(.artifacts_added)/\(.period_start)"')"
}
# seed_snapshot <days ago> <fraction>: a snapshot with 1/fraction of today's bytes, one artifact less
seed_snapshot(){
  psql_x "INSERT INTO storage_metrics (snapshot_date, total_storage_bytes, total_artifacts, total_downloads)
    SELECT snapshot_date - $1, total_storage_bytes / $2, total_artifacts - 1, total_downloads
    FROM storage_metrics WHERE snapshot_date = '${TODAY}'" || setup_failed "seed a snapshot of $1 days ago"
}
begin_test "setup: one storage snapshot, of today"
psql_x "DELETE FROM storage_metrics" || setup_failed "remove the snapshots"
call POST /api/v1/admin/analytics/snapshot
TODAY="$(psql_q "SELECT max(snapshot_date) FROM storage_metrics")"
BYTES="$(psql_q "SELECT total_storage_bytes FROM storage_metrics WHERE snapshot_date = '${TODAY}'")"
[ "${BYTES:-0}" -gt 3 ] || setup_failed "snapshot (HTTP ${CODE}) of '${TODAY}' has '${BYTES}' bytes"
FROM="$(psql_q "SELECT date '${TODAY}' - 30")"; DAY5="$(psql_q "SELECT date '${TODAY}' - 5")"
pass

begin_test "FIX #7703: with a single snapshot there is no growth"
growth
if [ "$GROWTH" = "0/0/0/${TODAY}" ]; then pass
else fail "bytes/percent/artifacts/start ${GROWTH}, expected 0/0/0/${TODAY}" "$(body)"; fi

begin_test "FIX #7703: growth is measured from the oldest snapshot, five days ago"
seed_snapshot 5 2; growth
if [ "${GROWTH%%/*}" = "$((BYTES - BYTES / 2))" ] && [[ "$GROWTH" == */1/"$DAY5" ]]; then pass
else fail "bytes/percent/artifacts/start ${GROWTH}, expected $((BYTES - BYTES / 2)) bytes, 1 artifact, ${DAY5}" "$(body)"; fi

begin_test "CONTROL: #7703 a snapshot older than the period is the baseline"
seed_snapshot 40 3; growth
if [ "${GROWTH%%/*}" = "$((BYTES - BYTES / 3))" ] && [[ "$GROWTH" == */1/"$FROM" ]]; then pass
else fail "bytes/percent/artifacts/start ${GROWTH}, expected $((BYTES - BYTES / 3)) bytes, 1 artifact, ${FROM}" "$(body)"; fi

# =============================================================================
# #7704: the status of a service that is no longer configured
# =============================================================================
psql_x "INSERT INTO alert_state (service_name, current_status, consecutive_failures, updated_at)
  VALUES ('trivy', 'unhealthy', 4, NOW() - INTERVAL '33 days')" || setup_failed "seed the status of trivy"
call POST /api/v1/admin/monitoring/check; C="$CODE"
call GET /api/v1/admin/monitoring/alerts
LISTED=" $(out '[.[].service_name] | sort | join(" ")') "
begin_test "CONTROL: #7704 the services that are checked are listed"
if [ "$C $CODE" = "200 200" ] && [[ "$LISTED" == *" database "* && "$LISTED" == *" storage "* ]]; then pass
else fail "check and alerts HTTP ${C} ${CODE}, listed:${LISTED}" "$(body)"; fi

begin_test "FIX #7704: trivy, which is not configured any more, is not listed"
if [ "$CODE" = 200 ] && [ -n "${LISTED// /}" ] && [[ "$LISTED" != *" trivy "* ]]; then pass
else fail "HTTP ${CODE}, listed:${LISTED}" "$(body)"; fi

# =============================================================================
# #7711: a plugin in status error
# =============================================================================
# plugin <status> <action> -> sets GOT ("HTTP code status error_message") after the action
plugin(){
  psql_x "UPDATE plugins SET status = '$1', error_message = $([ "$1" = error ] && echo "'nofile'" || echo NULL) WHERE id = '${PLUGIN}'" \
    || setup_failed "set the plugin to $1"
  call POST "/api/v1/plugins/${PLUGIN}/$2"
  GOT="${CODE} $(psql_q "SELECT status || '/' || COALESCE(error_message, 'none') FROM plugins WHERE id = '${PLUGIN}'")"
}
begin_test "CONTROL: #7711 an active plugin is disabled, a disabled one enabled"
PLUGIN="$(python3 -c 'import uuid; print(uuid.uuid4())')"
psql_x "INSERT INTO plugins (id, name, version, display_name, status, plugin_type)
  VALUES ('${PLUGIN}', 'aag-${SFX}', '1.0.0', 'dtf', 'active', 'format_handler')" || setup_failed "seed a plugin"
plugin active disable; G1="$GOT"; plugin disabled enable
if [ "$G1|$GOT" = "200 disabled/none|200 active/none" ]; then pass; else fail "disable: ${G1}, enable: ${GOT}" "$(body)"; fi

begin_test "FIX #7711: a plugin in error is disabled, and enabled without its old error message"
plugin error disable; G1="$GOT"; plugin error enable
if [[ "$G1" == "200 disabled/"* ]] && [ "$GOT" = "200 active/none" ]; then pass
else fail "disable: ${G1}, enable: ${GOT}; expected 200 disabled and 200 active/none"; fi

# =============================================================================
# #7714: rejecting a request without a role on the repositories
# =============================================================================
begin_test "setup: a request to promote between two private repositories"
S="aag-src-${SFX}"; T="aag-tgt-${SFX}"
mk_repo "$S" staging generic false; mk_repo "$T" local generic false
put_file "$S" app.bin "app ${SFX}"
call POST /api/v1/approval/request "{\"source_repository\":\"${S}\",\"target_repository\":\"${T}\",\"artifact_id\":\"${ART}\"}"
REQUEST="$(out '.id // empty')"
[ -n "$REQUEST" ] || setup_failed "request the promotion (HTTP ${CODE})"
pass

AS="$ADMIN2_TOKEN"
begin_test "CONTROL: #7714 the second administrator sees the request and approve answers 403"
call GET "/api/v1/approval/pending?source_repository=${S}"; LISTED="$(out '[.items[].id] | join(" ")')"
call POST "/api/v1/approval/${REQUEST}/approve" '{}'
if [ "$LISTED $CODE" = "${REQUEST} 403" ]; then pass; else fail "listed '${LISTED}', approve ${CODE}" "$(body)"; fi

begin_test "FIX #7714: reject answers 403 as well and decides nothing"
call POST "/api/v1/approval/${REQUEST}/reject" '{}'
STATUS="$(psql_q "SELECT status FROM promotion_approvals WHERE id = '${REQUEST}'")"
if [ "$CODE $STATUS" = "403 pending" ]; then pass; else fail "reject ${CODE}, request ${STATUS}, expected 403 and pending" "$(body)"; fi

begin_test "CONTROL: #7714 with a role on both repositories the reject goes through"
for r in "$S" "$T"; do grant_repo_permission user "$ADMIN2_ID" "$r" '["read","write"]' || setup_failed "grant ${r}"; done
call POST "/api/v1/approval/${REQUEST}/reject" '{}'
if [ "$CODE $(out .status)" = "200 rejected" ]; then pass; else fail "reject ${CODE}" "$(body)"; fi
AS=""

# =============================================================================
# #7715: promotion rules for repositories nothing can go between
# =============================================================================
# rule <source id> <target id> -> sets CODE and RULE
rule(){
  call POST /api/v1/promotion-rules "$(jq -nc --arg n "aag-${SFX}-${#RULES[@]}" --arg s "$1" --arg t "$2" '{name:$n,source_repo_id:$s,target_repo_id:$t}')"
  RULE="$(out '.id // empty')"; [ -n "$RULE" ] && RULES+=("$RULE")
}
begin_test "setup: repositories of each kind, the local one with an artifact"
mk_repo "aag-local-${SFX}" local; ID_LOCAL="$REPO_ID"; put_file "aag-local-${SFX}" app.bin "rule ${SFX}"
mk_repo "aag-release-${SFX}" local; ID_RELEASE="$REPO_ID"
mk_repo "aag-staging-${SFX}" staging; ID_STAGING="$REPO_ID"
mk_repo "aag-virtual-${SFX}" virtual; ID_VIRTUAL="$REPO_ID"
mk_repo "aag-npm-${SFX}" local npm; ID_NPM="$REPO_ID"
pass

begin_test "CONTROL: #7715 a rule for a possible pair is created and passes the artifact"
rule "$ID_LOCAL" "$ID_RELEASE"; C="$CODE"
call POST "/api/v1/promotion-rules/${RULE}/evaluate"
if [ "$C $CODE $(out '"\(.passed)/\(.failed)"')" = "200 200 1/0" ]; then pass; else fail "create ${C}, evaluate ${CODE}" "$(body)"; fi

begin_test "FIX #7715: a rule for another format, the same repository, a staging target or a virtual source is refused"
GOT=""
for pair in "$ID_LOCAL $ID_NPM" "$ID_LOCAL $ID_LOCAL" "$ID_LOCAL $ID_STAGING" "$ID_VIRTUAL $ID_RELEASE"; do
  rule "${pair% *}" "${pair#* }"; GOT="${GOT}${CODE} "
done
if [ "$GOT" = "400 400 400 400 " ]; then pass; else fail "created with ${GOT}, expected 400 four times" "$(body)"; fi

begin_test "FIX #7715: a stored rule for such a pair fails the artifact and gives the reason"
RULE="$(python3 -c 'import uuid; print(uuid.uuid4())')"; RULES+=("$RULE")
psql_x "INSERT INTO promotion_rules (id, name, source_repo_id, target_repo_id, max_cve_severity, auto_promote)
  VALUES ('${RULE}', 'aag-stored-${SFX}', '${ID_LOCAL}', '${ID_NPM}', NULL, false)" || setup_failed "seed a rule"
call POST "/api/v1/promotion-rules/${RULE}/evaluate"
if [ "$CODE $(out '"\(.passed)/\(.failed)"')" = "200 0/1" ] && [[ "$(out '.results[0].violations[0]')" == *"format mismatch"* ]]; then pass
else fail "HTTP ${CODE}, passed/failed $(out '"\(.passed)/\(.failed)"'), expected 0/1 with a format mismatch" "$(body)"; fi

end_suite
