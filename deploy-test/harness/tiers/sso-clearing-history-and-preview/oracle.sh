#!/usr/bin/env bash
# =============================================================================
# tiers/sso-clearing-history-and-preview/oracle.sh
#   (artifact-keeper#7759, #7760, #7530, #7762)
#   Optional SSO settings can be cleared, the approval history has decided
#   requests only, users preview a repository selector, and the quick search runs
#   one query. See the manifest.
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

REPOS=(); USERS=(); PROVIDERS=()
cleanup(){
  local x
  AS=""
  statement_log off
  for x in ${REPOS[@]+"${REPOS[@]}"}; do call DELETE "/api/v1/repositories/${x}"; done
  for x in ${USERS[@]+"${USERS[@]}"}; do call DELETE "/api/v1/users/${x}"; done
  for x in ${PROVIDERS[@]+"${PROVIDERS[@]}"}; do call DELETE "/api/v1/admin/sso/${x}"; done
}
# statement_log <on|off>: PostgreSQL writes each statement to its log
statement_log(){
  if [ "$1" = on ]; then psql_x "ALTER SYSTEM SET log_statement = 'all'"; else psql_x "ALTER SYSTEM RESET log_statement"; fi \
    && psql_x "SELECT pg_reload_conf()" && sleep 1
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

# mk_provider <oidc|ldap|saml> <json> -> sets PROVIDER
mk_provider(){
  call POST "/api/v1/admin/sso/$1" "$2"
  PROVIDER="$(out '.id // empty')"
  [ -n "$PROVIDER" ] || setup_failed "create the $1 provider (HTTP ${CODE})"
  PROVIDERS+=("$1/${PROVIDER}")
}

# =============================================================================
begin_suite "sso-clearing-history-and-preview"
auth_admin
add_exit_handler "cleanup"

begin_test "setup: a normal user"
mk_user "shp-user-${SFX}" false; U_ID="$USER_ID"; U_TOKEN="$USER_TOKEN"
pass

# =============================================================================
# #7759: clearing LDAP and SAML settings
# =============================================================================
ldap(){ out '"\(.bind_dn)|\(.has_bind_password)|\(.group_base_dn)|\(.group_filter)|\(.admin_group_dn)"'; }
LDAP_SET="cn=reader,dc=dtf,dc=test|true|ou=groups,dc=dtf,dc=test|(member={0})|cn=admins,dc=dtf,dc=test"
begin_test "CONTROL: #7759 an update that omits the optional LDAP settings keeps them"
mk_provider ldap "$(jq -nc --arg n "shp-ldap-${SFX}" --arg p "$UPASS" '{name:$n,server_url:"ldaps://ldap.example.com:636",
  bind_dn:"cn=reader,dc=dtf,dc=test",bind_password:$p,user_base_dn:"ou=people,dc=dtf,dc=test",user_filter:"(uid={0})",
  group_base_dn:"ou=groups,dc=dtf,dc=test",group_filter:"(member={0})",admin_group_dn:"cn=admins,dc=dtf,dc=test",is_enabled:false}')"
LDAP_ID="$PROVIDER"
call PUT "/api/v1/admin/sso/ldap/${LDAP_ID}" '{"priority":3}'
if [ "$CODE $(ldap)" = "200 ${LDAP_SET}" ]; then pass; else fail "HTTP ${CODE}, settings $(ldap)" "$(body)"; fi

begin_test "FIX #7759: an empty string clears the optional LDAP settings and the bind password"
call PUT "/api/v1/admin/sso/ldap/${LDAP_ID}" '{"bind_dn":"","group_base_dn":"","group_filter":"","admin_group_dn":""}'
if [ "$CODE $(ldap)" = "200 null|false|null|null|null" ]; then pass
else fail "HTTP ${CODE}, settings '$(ldap)', expected null|false|null|null|null" "$(body)"; fi

begin_test "FIX #7759: an empty string clears the SLO URL and the admin group of a SAML provider"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$W/idp.key" -out "$W/idp.crt" -days 2 -subj /CN=dtf-idp >/dev/null 2>&1
mk_provider saml "$(jq -nc --arg n "shp-saml-${SFX}" --rawfile c "$W/idp.crt" '{name:$n,entity_id:"https://idp.example.com/saml",
  sso_url:"https://idp.example.com/sso",slo_url:"https://idp.example.com/slo",certificate:$c,admin_group:"admins",is_enabled:false}')"
BEFORE="$(out '"\(.slo_url)|\(.admin_group)"')"
call PUT "/api/v1/admin/sso/saml/${PROVIDER}" '{"slo_url":"","admin_group":""}'
AFTER="$(out '"\(.slo_url)|\(.admin_group)"')"
if [ "$CODE $BEFORE $AFTER" = "200 https://idp.example.com/slo|admins null|null" ]; then pass
else fail "HTTP ${CODE}, '${BEFORE}' became '${AFTER}', expected null|null" "$(body)"; fi

# =============================================================================
# #7759: the admin group of an OIDC provider. The cookie jar is the browser.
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
# oidc_login: the same user, in the group "devs" -> sets FLAG, the administrator flag after it
EMAIL="shp-oidc-${SFX}@dtf.test"
oidc_login(){
  start_login
  visit "$(curl -s --max-time 30 -o /dev/null -w '%{redirect_url}' "${AUTHORIZE}&sub=shp-oidc-${SFX}&email=${EMAIL/@/%40}&groups=devs" || true)" "$HTML"
  [[ "$SEEN" == "307 /callback?code="* ]] || setup_failed "the OIDC login ended with '${SEEN}'"
  FLAG="$(psql_q "SELECT is_admin FROM users WHERE email = '${EMAIL}'")"
}
make_admin(){ psql_x "UPDATE users SET is_admin = true WHERE email = '${EMAIL}'" || setup_failed "make the OIDC user an administrator"; }

begin_test "CONTROL: #7759 a configured admin group takes the flag from a user outside it"
mk_provider oidc "$(jq -nc --arg n "shp-oidc-${SFX}" '{name:$n,issuer_url:"http://mock-oidc",client_id:$n,client_secret:"dtf-oidc-secret",
  is_enabled:true,auto_create_users:true,pkce_enabled:true,map_groups_to_groups:false,admin_group:"admins"}')"
oidc_login
USERS+=("$(psql_q "SELECT id FROM users WHERE email = '${EMAIL}'")")
make_admin; oidc_login
if [ "$FLAG" = f ]; then pass; else fail "is_admin is '${FLAG}' after the login, expected f"; fi

begin_test "FIX #7759: an empty admin group stored by an earlier release takes nobody's flag"
psql_x "UPDATE oidc_configs SET attribute_mapping = jsonb_set(attribute_mapping, '{admin_group}', '\"\"') WHERE id = '${PROVIDER}'" \
  || setup_failed "store an empty admin group"
make_admin; oidc_login
if [ "$FLAG" = t ]; then pass; else fail "is_admin is '${FLAG}' after the login, expected t"; fi

begin_test "FIX #7759: an empty string removes the admin group of an OIDC provider"
call PUT "/api/v1/admin/sso/oidc/${PROVIDER}" '{"admin_group":"admins"}'; BEFORE="$(out .attribute_mapping.admin_group)"
call PUT "/api/v1/admin/sso/oidc/${PROVIDER}" '{"admin_group":""}'
if [ "$CODE $BEFORE $(out '.attribute_mapping | has("admin_group")')" = "200 admins false" ]; then pass
else fail "HTTP ${CODE}, '${BEFORE}' became $(out '.attribute_mapping.admin_group | tojson'), expected no admin_group" "$(body)"; fi

# =============================================================================
# #7760: the approval history
# =============================================================================
begin_test "setup: a rejected and a pending request"
S="shp-src-${SFX}"; T="shp-tgt-${SFX}"
mk_repo "$S" staging; mk_repo "$T" local
REQUESTS=()
for n in one two; do
  put_file "$S" "$n.bin" "$n ${SFX}"
  call POST /api/v1/approval/request "{\"source_repository\":\"${S}\",\"target_repository\":\"${T}\",\"artifact_id\":\"${ART}\"}"
  [ -n "$(out '.id // empty')" ] || setup_failed "request a promotion (HTTP ${CODE})"
  REQUESTS+=("$(out .id)")
done
call POST "/api/v1/approval/${REQUESTS[0]}/reject" '{}'
[ "$CODE" = 200 ] || setup_failed "reject a request (HTTP ${CODE})"
pass
history(){ call GET "/api/v1/approval/history?source_repository=${S}$1"; GOT="${CODE} $(out '"\(.pagination.total) \([.items[].id] | join(" "))"')"; }

begin_test "CONTROL: #7760 status=pending lists the pending request"
history "&status=pending"
if [ "$GOT" = "200 1 ${REQUESTS[1]}" ]; then pass; else fail "got ${GOT}" "$(body)"; fi

begin_test "FIX #7760: without a status the history has the decided request only"
history ""
if [ "$GOT" = "200 1 ${REQUESTS[0]}" ]; then pass; else fail "got ${GOT}, expected total 1 with ${REQUESTS[0]}" "$(body)"; fi

# =============================================================================
# #7530: the preview of a repository selector
# =============================================================================
begin_test "setup: a public, a granted and a private repository"
mk_repo "shp-p-public-${SFX}" local
mk_repo "shp-p-granted-${SFX}" local generic false
mk_repo "shp-p-private-${SFX}" local generic false
grant_repo_permission user "$U_ID" "shp-p-granted-${SFX}" '["read"]' || setup_failed "grant the user a repository"
pass
SELECTOR="\"repo_selector\":{\"match_pattern\":\"shp-p-*-${SFX}\"}"
preview(){ call POST "/api/v1/$1/repo-selector/preview" "{${SELECTOR}}"
  GOT="${CODE} $(out '"\(.total) \([.matched_repositories[]?.key] | sort | join(" "))"')"; }

begin_test "CONTROL: #7530 an administrator previews all three"
preview service-accounts
if [ "$GOT" = "200 3 shp-p-granted-${SFX} shp-p-private-${SFX} shp-p-public-${SFX}" ]; then pass; else fail "got ${GOT}" "$(body)"; fi

AS="$U_TOKEN"
begin_test "FIX #7530: a user previews the repositories they can read"
preview auth/tokens
if [ "$GOT" = "200 2 shp-p-granted-${SFX} shp-p-public-${SFX}" ]; then pass
else fail "got ${GOT}, expected the granted and the public repository" "$(body)"; fi

begin_test "CONTROL: #7530 the service account preview stays closed to a user"
preview service-accounts
if [ "$CODE" = 403 ]; then pass; else fail "answered ${CODE}, expected 403" "$(body)"; fi
AS=""

# =============================================================================
# #7762: the statements of a search
# =============================================================================
# counted <path> -> the request in CODE and $W/out.json, and in COUNTS how many
# aggregates over the artifacts PostgreSQL logged for it
counted(){
  local since; since="$(docker logs "$DB_CONTAINER" 2>&1 | wc -l)"
  call GET "$1"; sleep 1
  docker logs "$DB_CONTAINER" 2>&1 | tail -n "+$((since + 1))" > "$W/pg.log"
  COUNTS="$(python3 - "$W/pg.log" <<'PY'
import re, sys
text = open(sys.argv[1], errors="replace").read()
statements = re.split(r"\n(?=\S)", text)
print(sum(1 for s in statements if re.search(r"COUNT\(\*\)::BIGINT\s+FROM artifacts a\b", s)))
PY
)"
}
begin_test "setup: a file to search for, and the statement log"
FILE="shpneedle${SFX//[!0-9a-z]/}.bin"; put_file "$T" "$FILE" "needle ${SFX}"
statement_log on || setup_failed "turn on the statement log"
pass

begin_test "CONTROL: #7762 the advanced search has its total and facets"
counted "/api/v1/search/advanced?query=${FILE%.bin}"
if [ "$CODE $(out '"\(.pagination.total) \(.facets.formats | length > 0)"')" = "200 1 true" ] && [ "${COUNTS:-0}" -ge 4 ]; then pass
else fail "HTTP ${CODE}, $(out '"\(.pagination.total) \(.facets.formats | length)"'), ${COUNTS} aggregates logged" "$(body)"; fi

begin_test "FIX #7762: the quick search finds the file without a total and facets"
counted "/api/v1/search/quick?q=${FILE%.bin}"
FOUND="$(out '[.results[].name] | join(" ")')"
[ "$CODE" = 200 ] && [[ "$FOUND" == *"$FILE"* ]] || setup_failed "the quick search answered ${CODE} with '${FOUND}'"
if [ "$COUNTS" = 0 ]; then pass; else fail "${COUNTS} aggregates over the artifacts, expected 0"; fi

end_suite
