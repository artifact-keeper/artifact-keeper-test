#!/usr/bin/env bash
# =============================================================================
# tiers/npm-bundled-scan-and-accounts/oracle.sh
#   (artifact-keeper#7652, #7666, #7669)
#   Packages bundled in an npm tarball are scanned, users change their own
#   display name, and TOTP can be turned off for an account without a password.
#   See the manifest for the gates.
#
# run.sh exported BASE_URL, DB_CONTAINER, ADMIN_USER, ADMIN_PASS, RUN_ID,
# DTF_SLOT, COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"; : "${DB_CONTAINER:?}"
: "${DTF_SLOT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
set +e

BASE="$BASE_URL"
SFX="${DTF_SLOT}x$(printf '%s' "${RUN_ID##*-}$$" | tr -cd '0-9')"
R_NPM="nb7652-${SFX}"
SCAN_WAIT=180
UPASS="Dtf-Acct-${SFX}-Aa1!"

setup_workdir
W="$WORK_DIR"

jqr(){ jq -r "$1" 2>/dev/null || true; }
body(){ head -c 400 "$W/out.json" 2>/dev/null; }
psql_q(){ docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tAc "$1" 2>/dev/null | tr -d '[:space:]' || true; }
psql_x(){ docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -v ON_ERROR_STOP=1 -tAc "$1" >/dev/null 2>&1; }

# call <token> <method> <path> [json body] -> sets CODE, body in $W/out.json
call(){
  local args=(-s --max-time 60 -o "$W/out.json" -w '%{http_code}' -X "$2" -H "Authorization: Bearer $1")
  : > "$W/out.json"
  [ $# -ge 4 ] && args+=(-H 'Content-Type: application/json' -d "$4")
  CODE="$(curl "${args[@]}" "$BASE$3" || true)"
}

USERS=()
cleanup(){
  local u
  for u in ${USERS[@]+"${USERS[@]}"}; do call "$ADMIN_TOKEN" DELETE "/api/v1/users/${u}"; done
  call "$ADMIN_TOKEN" DELETE "/api/v1/repositories/${R_NPM}"
}
setup_failed(){ infra_fail "setup failed: $1" "$(body)"; end_suite; exit 1; }

# =============================================================================
begin_suite "npm-bundled-scan-and-accounts"
auth_admin
add_exit_handler "cleanup"

# =============================================================================
# #7652: packages bundled in an npm tarball
# =============================================================================
# publish <name>: pack $W/<name>/package and publish it as <name> 1.0.0
publish(){
  local name="$1" tgz="$W/$1-1.0.0.tgz" c
  tar czf "$tgz" -C "$W/$name" package || setup_failed "pack ${name}"
  base64 -w0 < "$tgz" > "$W/tgz.b64"
  jq -nc --slurpfile m "$W/$name/package/package.json" --rawfile b "$W/tgz.b64" --arg n "$name" \
    --argjson s "$(wc -c < "$tgz" | tr -d ' ')" --arg t "$BASE/npm/${R_NPM}/${name}/-/${name}-1.0.0.tgz" \
    '{name:$n,"dist-tags":{latest:"1.0.0"},versions:{"1.0.0":($m[0] + {dist:{tarball:$t}})},
      _attachments:{($n+"-1.0.0.tgz"):{content_type:"application/octet-stream",data:$b,length:$s}}}' > "$W/publish.json"
  c="$(curl -s --max-time 60 -o "$W/out.json" -w '%{http_code}' -X PUT -H "$(auth_header)" \
    -H 'Content-Type: application/json' --data-binary "@$W/publish.json" "$BASE/npm/${R_NPM}/${name}" || true)"
  case "$c" in 2??) ;; *) setup_failed "npm publish of ${name} answered ${c}" ;; esac
}
# bundle <name> <dependency>: the package.json of a package that bundles it
bundle(){
  mkdir -p "$W/$1/package/node_modules/$2"
  jq -nc --arg n "$1" --arg d "$2" \
    '{name:$n,version:"1.0.0",main:"index.js",license:"MIT",dependencies:{($d):"4.17.4"},bundleDependencies:[$d]}' \
    > "$W/$1/package/package.json"
  echo 'module.exports = 1;' > "$W/$1/package/index.js"
  echo 'module.exports = 1;' > "$W/$1/package/node_modules/$2/index.js"
}
artifact_of(){
  psql_q "SELECT a.id FROM artifacts a JOIN repositories r ON r.id = a.repository_id
    WHERE r.key = '${R_NPM}' AND NOT a.is_deleted AND a.path LIKE '%$1-1.0.0.tgz' LIMIT 1"
}
settled(){
  [ "$(psql_q "SELECT count(*) FILTER (WHERE status IN ('pending','running')) = 0
      AND count(*) FILTER (WHERE scan_type = 'grype') > 0 FROM scan_results WHERE artifact_id = '$1'")" = t ]
}
# scan <name> -> sets VERDICT to "<status>|<completeness>", LODASH to the number
# of findings for lodash in the newest Grype scan
scan(){
  local id scan_id
  id="$(artifact_of "$1")"
  [ -n "$id" ] || setup_failed "no artifact row for $1"
  call "$ADMIN_TOKEN" POST /api/v1/security/scan "{\"artifact_id\":\"${id}\"}"
  case "$CODE" in 2??) ;; *) setup_failed "scan of $1 answered ${CODE}" ;; esac
  WAIT_UNTIL_INTERVAL=2 wait_until "the scan of $1" "$SCAN_WAIT" settled "$id" || setup_failed "the scan of $1 did not finish in ${SCAN_WAIT} s"
  scan_id="$(psql_q "SELECT id FROM scan_results WHERE artifact_id = '${id}' AND scan_type = 'grype' ORDER BY created_at DESC LIMIT 1")"
  VERDICT="$(psql_q "SELECT status || '|' || COALESCE(scan_completeness, '') FROM scan_results WHERE id = '${scan_id}'")"
  LODASH="$(psql_q "SELECT count(*) FROM scan_findings WHERE scan_result_id = '${scan_id}' AND affected_component = 'lodash'")"
  echo "   $1: ${VERDICT}, ${LODASH} findings for lodash"
}

begin_test "setup: three npm packages, with bundled lodash 4.17.4, the same plus a shrinkwrap, and an unreadable bundle"
create_local_repo "$R_NPM" npm || setup_failed "create ${R_NPM}"
P_BUNDLE="dtf-bundle-${SFX}"; P_SHRINK="dtf-shrink-${SFX}"; P_BROKEN="dtf-broken-${SFX}"
for p in "$P_BUNDLE" "$P_SHRINK"; do
  bundle "$p" lodash
  echo '{"name":"lodash","version":"4.17.4","main":"index.js","license":"MIT"}' > "$W/$p/package/node_modules/lodash/package.json"
done
jq -nc --arg n "$P_SHRINK" '{name:$n,version:"1.0.0",lockfileVersion:3,requires:true,packages:{
    "":{name:$n,version:"1.0.0",license:"MIT",dependencies:{lodash:"4.17.4"},bundleDependencies:["lodash"]},
    "node_modules/lodash":{version:"4.17.4",resolved:"https://registry.npmjs.org/lodash/-/lodash-4.17.4.tgz",inBundle:true,license:"MIT"}}}' \
  > "$W/$P_SHRINK/package/npm-shrinkwrap.json"
bundle "$P_BROKEN" dtf-nameless      # node_modules/dtf-nameless has no package.json
for p in "$P_BUNDLE" "$P_SHRINK" "$P_BROKEN"; do publish "$p"; done
pass

begin_test "CONTROL: #7652 lodash 4.17.4 listed in a shrinkwrap has findings"
scan "$P_SHRINK"
if [ "${VERDICT%%|*}" = completed ] && [ "${LODASH:-0}" -ge 1 ]; then pass
else fail "scan ${VERDICT}, ${LODASH} findings for lodash: the scanner or its database is not usable"; fi

begin_test "FIX #7652: lodash 4.17.4 bundled in node_modules has findings"
scan "$P_BUNDLE"
if [ "$VERDICT" = "completed|complete" ] && [ "${LODASH:-0}" -ge 1 ]; then pass
else fail "scan ${VERDICT}, ${LODASH} findings for lodash, expected at least 1 in a complete scan"; fi

begin_test "FIX #7652: a scan is not complete when a bundled package has no package.json"
scan "$P_BROKEN"
case "$VERDICT" in
  "completed|complete") fail "scan ${VERDICT}: the bundled package was passed over in silence" ;;
  "completed|"?*) pass ;;
  *) fail "scan ${VERDICT}, expected completed and incomplete" ;;
esac

# =============================================================================
# accounts for #7666 and #7669
# =============================================================================
# mk_account <label> -> sets NEW_ID and NEW_TOKEN (a sign-in session)
mk_account(){
  NEW_ID="$(create_test_user "nb-$1-${SFX}" "$UPASS" "nb-$1-${SFX}@test.local")"
  [ -n "$NEW_ID" ] || setup_failed "create the user $1"
  USERS+=("$NEW_ID")
  psql_x "UPDATE users SET must_change_password = false WHERE id = '${NEW_ID}'"
  NEW_TOKEN="$(login_as "nb-$1-${SFX}" "$UPASS")"
  [ -n "$NEW_TOKEN" ] || setup_failed "sign in as $1"
}
# enrol <session>: turn TOTP on -> sets SECRET
enrol(){
  call "$1" POST /api/v1/auth/totp/setup
  SECRET="$(jqr '.secret // empty' < "$W/out.json")"
  [ -n "$SECRET" ] || setup_failed "TOTP setup answered ${CODE}"
  call "$1" POST /api/v1/auth/totp/enable "{\"code\":\"$(totp_code "$SECRET")\"}"
  [ "$CODE" = 200 ] || setup_failed "TOTP enable answered ${CODE}"
}
totp_on(){ psql_q "SELECT totp_enabled FROM users WHERE id = '$1'"; }
name_of(){ docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tAc "SELECT display_name FROM users WHERE id = '$1'" 2>/dev/null || true; }

begin_test "setup: a local and an SSO account and one to reset, all with TOTP, and an API token"
mk_account local; ID_LOCAL="$NEW_ID"; T_LOCAL="$NEW_TOKEN"
mk_account sso;   ID_SSO="$NEW_ID";   T_SSO="$NEW_TOKEN"
mk_account reset; ID_RESET="$NEW_ID"; T_RESET="$NEW_TOKEN"
enrol "$T_LOCAL"; S_LOCAL="$SECRET"
enrol "$T_SSO";   S_SSO="$SECRET"
enrol "$T_RESET"
call "$T_LOCAL" POST /api/v1/auth/tokens "{\"name\":\"nb-user-${SFX}\",\"scopes\":[\"read:artifacts\"],\"expires_in_days\":1}"
API_LOCAL="$(jqr '.token // empty' < "$W/out.json")"
[ -n "$API_LOCAL" ] || setup_failed "create the user's API token (HTTP ${CODE})"
call "$ADMIN_TOKEN" POST /api/v1/auth/tokens "{\"name\":\"nb-admin-${SFX}\",\"scopes\":[\"*\"],\"expires_in_days\":1}"
API_ADMIN="$(jqr '.token // empty' < "$W/out.json")"
API_ADMIN_ID="$(jqr '.id // empty' < "$W/out.json")"
[ -n "$API_ADMIN" ] || setup_failed "create the administrator's API token (HTTP ${CODE})"
drop_admin_token(){ [ -z "$API_ADMIN_ID" ] || call "$ADMIN_TOKEN" DELETE "/api/v1/auth/tokens/${API_ADMIN_ID}"; }
add_exit_handler "drop_admin_token"
call "$ADMIN_TOKEN" GET /api/v1/auth/me
ID_ADMIN="$(jqr '.id // empty' < "$W/out.json")"
[ -n "$ID_ADMIN" ] || setup_failed "read the administrator's id (HTTP ${CODE})"
psql_x "UPDATE users SET auth_provider = 'oidc', password_hash = NULL WHERE id = '${ID_SSO}'" || setup_failed "switch the SSO account"
for t in "$T_LOCAL" "$T_SSO" "$T_RESET"; do
  call "$t" GET /api/v1/users/me
  [ "$CODE" = 200 ] || setup_failed "a session does not survive the setup (HTTP ${CODE})"
done
pass

# =============================================================================
# #7666: PATCH /api/v1/users/me
# =============================================================================
begin_test "CONTROL: #7666 a user reads /users/me and may not PATCH /users/{own id}"
call "$T_LOCAL" GET /api/v1/users/me; C1="${CODE} $(jqr '.id' < "$W/out.json")"
call "$T_LOCAL" PATCH "/api/v1/users/${ID_LOCAL}" '{"display_name":"By Id"}'; C2="$CODE"
if [ "$C1" = "200 ${ID_LOCAL}" ] && [ "$C2" = 403 ] && [ "$(name_of "$ID_LOCAL")" != "By Id" ]; then pass
else fail "GET /users/me ${C1}, PATCH /users/{own id} ${C2}, expected 200 and 403"; fi

begin_test "FIX #7666: a user changes their own display name, trimmed"
call "$T_LOCAL" PATCH /api/v1/users/me '{"display_name":"  New Name  "}'
ANSWER="${CODE} $(jqr '.display_name' < "$W/out.json")"; STORED="$(name_of "$ID_LOCAL")"
if [ "$ANSWER" = "200 New Name" ] && [ "$STORED" = "New Name" ]; then pass
else fail "PATCH /users/me answered '${ANSWER}', stored '${STORED}'" "$(body)"; fi

begin_test "FIX #7666: PATCH /users/me refuses other fields and an SSO account (400) and an API token (403)"
GOT=""
for extra in '"email":"other@test.local"' '"is_admin":true'; do
  call "$T_LOCAL" PATCH /api/v1/users/me "{\"display_name\":\"Sneaky\",${extra}}"; GOT="${GOT}${CODE} "
done
call "$T_SSO" PATCH /api/v1/users/me '{"display_name":"Sneaky"}'; GOT="${GOT}${CODE} "
call "$API_LOCAL" PATCH /api/v1/users/me '{"display_name":"Sneaky"}'; GOT="${GOT}${CODE}"
CHANGED="$(psql_q "SELECT count(*) FROM users WHERE id IN ('${ID_LOCAL}', '${ID_SSO}')
  AND (display_name = 'Sneaky' OR is_admin OR email = 'other@test.local')")"
if [ "$GOT" = "400 400 400 403" ] && [ "$CHANGED" = 0 ]; then pass
else fail "email, is_admin, SSO account, API token answered ${GOT}, expected 400 400 400 403; ${CHANGED} accounts changed"; fi

# =============================================================================
# #7669: turning TOTP off
#   A code is accepted once, so both accounts wait for the window after the one
#   they enrolled in.
# =============================================================================
begin_test "CONTROL: #7669 an account with a password needs it and the code to disable TOTP"
CODE_LOCAL="$(totp_code "$S_LOCAL" wait)"
call "$T_LOCAL" POST /api/v1/auth/totp/disable "{\"password\":\"Wrong-${UPASS}\",\"code\":\"${CODE_LOCAL}\"}"; C1="$CODE"
ON1="$(totp_on "$ID_LOCAL")"
call "$T_LOCAL" POST /api/v1/auth/totp/disable "{\"password\":\"${UPASS}\",\"code\":\"${CODE_LOCAL}\"}"; C2="$CODE"
ON2="$(totp_on "$ID_LOCAL")"
if [ "$C1|$ON1|$C2|$ON2" = "401|t|200|f" ]; then pass
else fail "wrong password ${C1} (enabled ${ON1}), right one ${C2} (enabled ${ON2}), expected 401 (t), 200 (f)" "$(body)"; fi

begin_test "FIX #7669: an SSO account disables TOTP with the code alone, not with a wrong one"
call "$T_SSO" POST /api/v1/auth/totp/disable '{"code":"not-a-code"}'; C1="$CODE"
ON1="$(totp_on "$ID_SSO")"
call "$T_SSO" POST /api/v1/auth/totp/disable "{\"code\":\"$(totp_code "$S_SSO")\"}"; C2="$CODE"
ON2="$(totp_on "$ID_SSO")"
if [ "$C1|$ON1|$C2|$ON2" = "401|t|200|f" ]; then pass
else fail "wrong code ${C1} (enabled ${ON1}), right one ${C2} (enabled ${ON2}), expected 401 (t), 200 (f)" "$(body)"; fi

begin_test "FIX #7669: a user, an API token and the administrator on their own account cannot use the TOTP reset"
call "$T_LOCAL" POST "/api/v1/users/${ID_RESET}/totp/reset"; C1="$CODE"
call "$API_ADMIN" POST "/api/v1/users/${ID_RESET}/totp/reset"; C2="$CODE"
call "$ADMIN_TOKEN" POST "/api/v1/users/${ID_ADMIN}/totp/reset"; C3="$CODE"
ON1="$(totp_on "$ID_RESET")"
if [ "$C1|$C2|$C3|$ON1" = "403|403|400|t" ]; then pass
else fail "user ${C1}, API token ${C2}, own account ${C3}, still enabled ${ON1}, expected 403, 403, 400, t"; fi

begin_test "FIX #7669: an administrator resets a user's TOTP, which ends the user's sessions and is audited"
call "$ADMIN_TOKEN" POST "/api/v1/users/${ID_RESET}/totp/reset"; C1="$CODE"
ON1="$(totp_on "$ID_RESET")"
call "$T_RESET" GET /api/v1/users/me; C2="$CODE"
audited(){
  [ "$(psql_q "SELECT count(*) FROM audit_log WHERE action = 'TOTP_DISABLED' AND resource_id = '${ID_RESET}'
      AND details->>'actor_id' = '${ID_ADMIN}'")" = 1 ]
}
AUDIT=missing
if [ "$C1" = 200 ] && wait_until "the audit entry" 15 audited; then AUDIT=present; fi
SIGNIN="$(curl -s --max-time 30 -X POST -H 'Content-Type: application/json' \
  -d "{\"username\":\"nb-reset-${SFX}\",\"password\":\"${UPASS}\"}" "$BASE/api/v1/auth/login" \
  | jqr 'if .totp_required == true then "asks for a code" elif (.access_token // "") != "" then "ok" else "no session" end')"
if [ "$C1|$ON1|$C2|$AUDIT|$SIGNIN" = "200|f|401|present|ok" ]; then pass
else fail "reset ${C1} (enabled ${ON1}), old session ${C2}, audit entry ${AUDIT}, password sign-in: ${SIGNIN}; expected 200 (f), 401, present, ok"; fi

end_suite
