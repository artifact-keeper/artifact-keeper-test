#!/usr/bin/env bash
# =============================================================================
# tiers/oidc-display-name-and-logout/oracle.sh -- artifact-keeper#6505
# =============================================================================
# run.sh has stood up filesystem/single + sso=oidc (the oidc-group-sync mock
# IdP, profiles/sso.oidc.yml) and exported BASE_URL, DB_CONTAINER, ADMIN_USER/
# ADMIN_PASS, RELEASE_GATE=1, COMMON_SH, JUNIT_OUTPUT_DIR, TRIVY_PORT (the
# mock's host port), DTF_SLOT.
#
# (a) display name from the configured claim (artifact-keeper#6707)
# (b) RP-initiated logout through the IdP's end_session_endpoint
#     (artifact-keeper#6713)
# See the manifest for the cases and what main does on each.
# =============================================================================
# common.sh turns on errexit: every helper whose pipeline may legitimately
# find nothing (no such cookie, an empty body) ends in `|| true`.
set -uo pipefail
: "${BASE_URL:?}"; : "${DB_CONTAINER:?}"; : "${COMMON_SH:?}"
# shellcheck source=/dev/null
source "$COMMON_SH"

ADMPASS="${ADMIN_PASS:-TestRunner!2026secure}"
ISSUER="http://mock-oidc"
MOCK_URL="http://127.0.0.1:${TRIVY_PORT:-}"
SSO="${BASE_URL}/api/v1/auth/sso"
SUF="$(date +%s)-${DTF_SLOT:-x}"
W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT

# --- helpers -----------------------------------------------------------------
snip() { head -c 400 "$1" 2>/dev/null | tr -d '\n'; }
db() {
  docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tAc "$1" 2>/dev/null \
    | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//'
}
display_name_of() { db "SELECT COALESCE(display_name,'<null>') FROM users WHERE external_id='$1' AND auth_provider='oidc'"; }
# set_cookie HDR NAME -> the value the response's Set-Cookie gives NAME ("" if none)
set_cookie() {
  grep -i "^set-cookie: *$2=" "$1" 2>/dev/null | tr -d '\r' | tail -1 \
    | sed -E "s/^[Ss]et-[Cc]ookie: *$2=([^;]*).*/\1/" || true
}
# query_param URL NAME -> decoded value ("" if absent)
query_param() {
  python3 -c 'import sys,urllib.parse as u; q=u.parse_qs(u.urlparse(sys.argv[1]).query); print(q.get(sys.argv[2],[""])[0])' "$1" "$2"
}
has_query_param() {
  python3 -c 'import sys,urllib.parse as u; sys.exit(0 if sys.argv[2] in u.parse_qs(u.urlparse(sys.argv[1]).query) else 1)' "$1" "$2"
}

# create_provider NAME ATTRIBUTE_MAPPING_JSON TAG -> HTTP status; body in $W/TAG.body
create_provider() {
  local body
  body=$(jq -n --arg name "$1" --arg iss "$ISSUER" --argjson attr "$2" \
    '{name:$name, issuer_url:$iss, client_id:("dtf-client-" + $name), client_secret:"dtf-oidc-secret",
      is_enabled:true, auto_create_users:true, pkce_enabled:false,
      map_groups_to_groups:false, attribute_mapping:$attr}')
  curl -s -o "$W/$3.body" -w '%{http_code}' -X POST "${BASE_URL}/api/v1/admin/sso/oidc" \
    -H "Authorization: Bearer ${TOK}" -H 'Content-Type: application/json' -d "$body" || echo 000
}
provider_id() { jq -r '.id // empty' "$W/$1.body" 2>/dev/null || true; }

# sign_in PID SUB CLAIMS_JSON OMIT_CSV TAG -> AK callback status. One browser
# (cookie jar) from login to callback (artifact-keeper#5486); the callback's
# headers land in $W/TAG.hdr.
sign_in() {
  local pid="$1" sub="$2" claims="$3" omit="$4" tag="$5" jar authz cb
  jar="$W/$tag.jar"; : > "$jar"
  authz=$(curl -s -b "$jar" -c "$jar" -o /dev/null -w '%{redirect_url}' "${SSO}/oidc/${pid}/login" || true)
  [ -n "$authz" ] || { echo "000-no-login-redirect"; return; }
  cb=$(curl -s -o /dev/null -w '%{redirect_url}' \
    "${authz}&sub=${sub}&email=${sub}%40dtf.test&claims=$(jq -rn --arg c "$claims" '$c|@uri')&omit=$(jq -rn --arg o "$omit" '$o|@uri')" || true)
  [ -n "$cb" ] || { echo "000-no-authorize-redirect"; return; }
  : > "$W/$tag.hdr"
  curl -s -b "$jar" -c "$jar" -D "$W/$tag.hdr" -o /dev/null -w '%{http_code}' "$cb" || echo 000
}

# sign_out TAG -> logout status; uses the session and hint cookie the callback
# in $W/TAG.hdr set. Body in $W/TAG-logout.body, headers in $W/TAG-logout.hdr.
sign_out() {
  local at hint
  at="$(set_cookie "$W/$1.hdr" ak_access_token)"
  hint="$(set_cookie "$W/$1.hdr" ak_oidc_logout_hint)"
  local -a args=(-s -X POST -D "$W/$1-logout.hdr" -o "$W/$1-logout.body" -w '%{http_code}'
                 -H "Authorization: Bearer ${at}")
  [ -n "$hint" ] && args+=(-H "Cookie: ak_oidc_logout_hint=${hint}")
  curl "${args[@]}" "${BASE_URL}/api/v1/auth/logout" || echo 000
}
end_session_url() { jq -r '.end_session_url // empty' "$W/$1-logout.body" 2>/dev/null || true; }
me_status() {
  curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $(set_cookie "$W/$1.hdr" ak_access_token)" \
    "${BASE_URL}/api/v1/auth/me" || echo 000
}

# =============================================================================
begin_suite "oidc-display-name-and-logout"

TOK="$(curl -s -X POST "${BASE_URL}/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"${ADMIN_USER:-admin}\",\"password\":\"${ADMPASS}\"}" | jq -r '.access_token // empty')"
if [ -z "$TOK" ]; then
  begin_test "admin login"
  infra_fail "admin login to ${BASE_URL} failed (no access_token)"
  end_suite
fi

begin_test "CONTROL: mock IdP advertises an end_session_endpoint on :${TRIVY_PORT:-}"
END_SESSION="$(curl -s "${MOCK_URL}/.well-known/openid-configuration" | jq -r '.end_session_endpoint // empty')"
if [ "$END_SESSION" = "${MOCK_URL}/logout" ]; then
  pass
else
  infra_fail "mock discovery has no browser-facing end_session_endpoint (got '${END_SESSION}')"
  end_suite
fi

# ---- providers ---------------------------------------------------------------
ALLOWED_REDIRECT="${BASE_URL}/login"
declare -A P=()
for spec in \
  "dn|{\"display_name_claim\":\"nickname\"}" \
  "plain|{}" \
  "logout|{\"rp_initiated_logout\":true,\"post_logout_redirect_uri\":\"${ALLOWED_REDIRECT}\"}" \
  "offsite|{\"rp_initiated_logout\":true,\"post_logout_redirect_uri\":\"https://evil.example/landing\"}"; do
  key="${spec%%|*}"; attr="${spec#*|}"
  st="$(create_provider "dtf-6505-${key}-${SUF}" "$attr" "prov-${key}")"
  P[$key]="$(provider_id "prov-${key}")"
  if [ "$st" != "200" ] && [ "$st" != "201" ] || [ -z "${P[$key]}" ]; then
    begin_test "provision OIDC provider '${key}'"
    infra_fail "POST /admin/sso/oidc answered ${st}" "$(snip "$W/prov-${key}.body")"
    end_suite
  fi
done

# =============================================================================
# (a) display name claim (artifact-keeper#6707)
# =============================================================================
# CASE (sub, provider, claims, omit, expected display name, label)
while IFS='|' read -r sub key claims omit expected label; do
  sub="${sub}-${SUF}"
  begin_test "$label"
  st="$(sign_in "${P[$key]}" "$sub" "$claims" "$omit" "dn-${sub}")"
  got="$(display_name_of "$sub")"
  if [ "$st" != "307" ]; then
    fail "OIDC callback answered ${st}, expected 307"
  elif [ "$got" = "$expected" ]; then
    pass
  else
    fail "users.display_name is '${got}', expected '${expected}'"
  fi
done <<'CASES'
dtf-dn-custom|dn|{"nickname":"DTF Nick","name":"Wrong Name Claim"}||DTF Nick|FIX #6505: (a) display_name_claim=nickname stores the nickname claim, not name
dtf-dn-split|dn|{"given_name":"Ada","family_name":"Lovelace"}|name|Ada Lovelace|FIX #6505: (a) no nickname and no name falls back to given_name + family_name
dtf-dn-fallback|dn|{"name":"Fallback Name"}||Fallback Name|CONTROL: a configured claim absent from the token falls back to name
dtf-dn-default|plain|{"name":"Default Name"}||Default Name|CONTROL: a provider without display_name_claim stores name
CASES

# =============================================================================
# (b) RP-initiated logout (artifact-keeper#6713)
# =============================================================================
SUB_LO="dtf-logout-${SUF}"
st="$(sign_in "${P[logout]}" "$SUB_LO" '{}' '' lo)"
begin_test "FIX #6505: (b) the callback keeps the id_token in ak_oidc_logout_hint for an opted-in provider"
HINT="$(set_cookie "$W/lo.hdr" ak_oidc_logout_hint)"
if [ "$st" != "307" ]; then
  fail "OIDC callback answered ${st}, expected 307"
elif [ -n "$HINT" ] && grep -qi '^set-cookie: *ak_oidc_logout_hint=[^;]*;.*HttpOnly' "$W/lo.hdr" \
     && grep -qi '^set-cookie: *ak_oidc_logout_hint=[^;]*;.*Path=/api/v1/auth/logout' "$W/lo.hdr"; then
  pass
else
  fail "no HttpOnly ak_oidc_logout_hint cookie scoped to /api/v1/auth/logout" \
       "$(grep -i '^set-cookie' "$W/lo.hdr" | sed -E 's/=([^;]{8})[^;]*;/=\1...;/' || true)"
fi

# The revocation control below needs a live session before logout, or its 401
# would prove nothing.
AT_LO="$(set_cookie "$W/lo.hdr" ak_access_token)"
ME_LO_BEFORE="$(me_status lo)"

begin_test "FIX #6505: (b) logout returns the IdP end_session_url with client_id, id_token_hint and the allowed redirect"
st="$(sign_out lo)"
URL="$(end_session_url lo)"
if [ "$st" != "200" ]; then
  fail "logout answered ${st}" "$(snip "$W/lo-logout.body")"
elif [ "${URL%%\?*}" != "$END_SESSION" ]; then
  fail "end_session_url is '${URL}', expected it on ${END_SESSION}" "$(snip "$W/lo-logout.body")"
elif [ -z "$HINT" ] \
     || [ "$(query_param "$URL" client_id)" != "dtf-client-dtf-6505-logout-${SUF}" ] \
     || [ "$(query_param "$URL" id_token_hint)" != "$HINT" ] \
     || [ "$(query_param "$URL" post_logout_redirect_uri)" != "$ALLOWED_REDIRECT" ]; then
  fail "end_session_url parameters wrong" "$URL"
else
  pass
fi

begin_test "FIX #6505: (b) the IdP accepts the hint as its own id_token for this user"
IDP="$(curl -s "$URL" 2>/dev/null || true)"
if [ -n "$URL" ] && echo "$IDP" | jq -e --arg sub "$SUB_LO" \
     '.id_token_hint_valid == true and .id_token_hint_sub == $sub' >/dev/null 2>&1; then
  pass
else
  fail "the mock IdP did not get a valid id_token_hint for ${SUB_LO}" "${IDP:0:300}"
fi

begin_test "FIX #6505: (b) logout clears the hint cookie"
if grep -qi '^set-cookie: *ak_oidc_logout_hint=;.*Max-Age=0' "$W/lo-logout.hdr"; then
  pass
else
  fail "logout did not clear ak_oidc_logout_hint" "$(grep -i '^set-cookie' "$W/lo-logout.hdr" || true)"
fi

begin_test "CONTROL: the signed-out session is revoked"
if [ -z "$AT_LO" ] || [ "$ME_LO_BEFORE" != "200" ]; then
  fail "no live session before logout (access token '${AT_LO:0:8}', /auth/me ${ME_LO_BEFORE})"
elif [ "$(me_status lo)" = "401" ]; then
  pass
else
  fail "/auth/me still accepts the signed-out session ($(me_status lo))"
fi

begin_test "FIX #6505: (b) a post_logout_redirect_uri on another origin is left out"
SUB_OFF="dtf-offsite-${SUF}"
st="$(sign_in "${P[offsite]}" "$SUB_OFF" '{}' '' off)"
lst="$(sign_out off)"
URL="$(end_session_url off)"
if [ "$st" != "307" ] || [ "$lst" != "200" ]; then
  fail "callback ${st} / logout ${lst}, expected 307 / 200"
elif [ "${URL%%\?*}" != "$END_SESSION" ]; then
  fail "no end_session_url on ${END_SESSION} (got '${URL}')" "$(snip "$W/off-logout.body")"
elif has_query_param "$URL" post_logout_redirect_uri; then
  fail "the off-site redirect was sent to the IdP" "$URL"
else
  pass
fi

begin_test "FIX #6505: (b) the admin API refuses a javascript: post_logout_redirect_uri"
st="$(create_provider "dtf-6505-js-${SUF}" '{"rp_initiated_logout":true,"post_logout_redirect_uri":"javascript:alert(1)"}' prov-js)"
if [ "$st" = "400" ]; then
  pass
else
  fail "POST /admin/sso/oidc answered ${st}, expected 400" "$(snip "$W/prov-js.body")"
fi

begin_test "CONTROL: a provider without rp_initiated_logout logs out with no end_session_url"
SUB_PL="dtf-plain-logout-${SUF}"
st="$(sign_in "${P[plain]}" "$SUB_PL" '{}' '' pl)"
AT_PL="$(set_cookie "$W/pl.hdr" ak_access_token)"
ME_PL_BEFORE="$(me_status pl)"
lst="$(sign_out pl)"
if [ "$st" != "307" ] || [ "$lst" != "200" ]; then
  fail "callback ${st} / logout ${lst}, expected 307 / 200"
elif [ -z "$AT_PL" ] || [ "$ME_PL_BEFORE" != "200" ]; then
  fail "no live session before logout (access token '${AT_PL:0:8}', /auth/me ${ME_PL_BEFORE})"
elif [ -n "$(set_cookie "$W/pl.hdr" ak_oidc_logout_hint)" ]; then
  fail "the callback stored an id_token for a provider that did not opt in"
elif [ -n "$(end_session_url pl)" ]; then
  fail "logout returned an end_session_url" "$(snip "$W/pl-logout.body")"
elif [ "$(me_status pl)" != "401" ]; then
  fail "/auth/me still accepts the signed-out session"
else
  pass
fi

end_suite
