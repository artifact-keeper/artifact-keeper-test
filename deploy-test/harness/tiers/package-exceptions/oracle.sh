#!/usr/bin/env bash
# =============================================================================
# tiers/package-exceptions/oracle.sh - a refused proxied package can be let
# through on its own through the package-exception queue (artifact-keeper#5152)
# =============================================================================
# run.sh has stood up `storage.filesystem upstreams.mock-scan-formats` and
# exported BASE_URL, ADMIN_USER, ADMIN_PASS, RUN_ID, DTF_SLOT, TRIVY_PORT (the
# mock's control port), DB_CONTAINER, COMMON_SH. Grype (bundled, pre-seeded
# DB) grades; nothing leaves the host. bash 3.2 clean (macOS).
#
# Red: main before #5782, and #5782 alone for the #5774 cases. Green: an
# image of #5783.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${DB_CONTAINER:?}"; : "${TRIVY_PORT:?}"
: "${RUN_ID:?}"; : "${DTF_SLOT:?}"; : "${ADMIN_PASS:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
# common.sh turns on errexit; every probe below is an assignment or a test.

begin_suite "package-exceptions"
auth_admin
setup_workdir

MOCK="http://127.0.0.1:${TRIVY_PORT}"
UP="http://172.16.${DTF_SLOT}.72/maven2"
SUF="${DTF_SLOT}x${RUN_ID##*-}"
BACKEND_CONTAINER="${DB_CONTAINER%-db}-backend"

SCAN="pex-scan-${SUF}"   # Remote, scan_on_proxy, fail_closed
CUR="pex-cur-${SUF}"     # Remote, curation on, commons-text blocked
AGE="pex-age-${SUF}"     # Remote, age gate first_seen 7 days
PW="Pex_${RUN_ID##*-}_Aa1!"
REQ="pex-req-${SUF}"     # a plain user who asks
REV="pex-rev-${SUF}"     # a security reviewer, not an admin
REV2="pex-rev2-${SUF}"   # a security reviewer who also asks

L4J="org/apache/logging/log4j/log4j-core"
D1_PATH="${L4J}/2.14.1/log4j-core-2.14.1.jar"
D2_PATH="${L4J}/2.14.1/log4j-core-2.14.1-tests.jar"
UNSC_PATH="${L4J}/2.14.0/log4j-core-2.14.0.jar"
CT_PATH="org/apache/commons/commons-text/1.9/commons-text-1.9.jar"
CLEAN_PATH="com/example/dtfscan/dtf-clean/1.0.0/dtf-clean-1.0.0.jar"
TEMPLATE="https://ask.dtf.invalid/x?gate={gate}&repo={repo}&package={package}&version={version}"
GRYPE_BAK=""

cleanup() {
  local k
  [ -n "$GRYPE_BAK" ] && [ -f "$GRYPE_BAK" ] && \
    docker cp "$GRYPE_BAK" "${BACKEND_CONTAINER}:/usr/local/bin/grype" >/dev/null 2>&1 || true
  for k in "$SCAN" "$CUR" "$AGE"; do
    api_delete "/api/v1/repositories/${k}" >/dev/null 2>&1 || true
  done
  curl -s -o /dev/null -X POST -H "$(auth_header)" -H 'Content-Type: application/json' \
    -d '{"exception_request_url":""}' "${BASE_URL}/api/v1/admin/settings" 2>/dev/null || true
}
add_exit_handler "cleanup"

psql_q() { docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tAc "$1" 2>/dev/null | tr -d '[:space:]' || true; }
golden_sha() { curl -s --max-time 10 "${MOCK}/__sha256/maven2/$1" || true; }
BODY="${WORK_DIR}/body"
HDRS="${WORK_DIR}/headers"
# req METHOD URL [TOKEN] [JSON] -> ST, body in $BODY, headers in $HDRS
req() {
  local tok="${3:-$ADMIN_TOKEN}" data="${4:-}"
  : > "$HDRS"
  if [ -n "$data" ]; then
    ST=$(curl -s -D "$HDRS" -o "$BODY" -w '%{http_code}' --max-time 180 -X "$1" -H "Authorization: Bearer ${tok}" \
      -H 'Content-Type: application/json' -d "$data" "$2" 2>/dev/null) || ST="000"
  else
    ST=$(curl -s -D "$HDRS" -o "$BODY" -w '%{http_code}' --max-time 180 -X "$1" -H "Authorization: Bearer ${tok}" "$2" 2>/dev/null) || ST="000"
  fi
}
jb() { jq -r "$@" "$BODY" 2>/dev/null || true; }
snippet() { head -c 240 "$BODY" | tr -c '[:print:]' '.'; }
hdr() { grep -i "^$1:" "$HDRS" 2>/dev/null | head -1 | sed 's/^[^:]*:[[:space:]]*//' | tr -d '\r' || true; }
body_sha() { shasum -a 256 "$BODY" 2>/dev/null | cut -d' ' -f1; }
repo_id() { psql_q "SELECT id FROM repositories WHERE key='$1'"; }
# qparam URL NAME -> the decoded query parameter
qparam() {
  local v
  v=$(printf '%s' "$1" | sed -n "s/.*[?&]$2=\([^&]*\).*/\1/p")
  v=${v//+/ }
  printf '%b' "${v//%/\\x}"
}
# link_names GATE REPO PACKAGE VERSION: the header and the body both carry a
# link to the template with these values
link_names() {
  local h b
  h=$(hdr x-ak-exception-request)
  b=$(jb '.exception_request_url // empty')
  [ -n "$h" ] && [ "$h" = "$b" ] \
    && [ "$(qparam "$h" gate)" = "$1" ] && [ "$(qparam "$h" repo)" = "$2" ] \
    && [ "$(qparam "$h" package)" = "$3" ] && [ "$(qparam "$h" version)" = "$4" ]
}
pull() { req GET "${BASE_URL}/maven/$1/$2" "${3:-$ADMIN_TOKEN}"; }
# scan_rows REPO PATH-DIGEST-SHA -> "status|refusal" of the scan row bound to that digest
scan_row() {
  psql_q "SELECT status||'|'||coalesce(basis_refusal,'') FROM age_gate_reviews
           WHERE gate='scan' AND repository_id='$(repo_id "$1")' AND basis_digest IN ('$2','sha256:$2')"
}
# find_review TOKEN REPO GATE PACKAGE VERSION DIGEST -> REVIEW_ID, REVIEW_DIGEST (pending rows, any origin)
find_review() {
  REVIEW_ID=""; REVIEW_DIGEST=""
  req GET "${BASE_URL}/api/v1/exceptions/reviews?repository_key=$2&gate=$3&status=pending&per_page=100" "$1"
  [ "$ST" = "200" ] || return 1
  REVIEW_ID=$(jq -r --arg p "$4" --arg v "$5" --arg d "$6" \
    '[.items[] | select(.package_name == $p and .package_version == $v
       and (($d == "") or (.basis_digest == $d) or (.basis_digest == ("sha256:" + $d))))][0].id // empty' "$BODY" 2>/dev/null)
  REVIEW_DIGEST=$(jq -r --arg id "$REVIEW_ID" '.items[] | select(.id == $id) | .basis_digest // empty' "$BODY" 2>/dev/null)
  [ -n "$REVIEW_ID" ]
}
file_request() { # TOKEN REPO GATE PACKAGE VERSION WHY
  req POST "${BASE_URL}/api/v1/exceptions/requests" "$1" \
    "$(jq -nc --arg r "$2" --arg g "$3" --arg p "$4" --arg v "$5" --arg j "$6" \
      '{repository_key:$r, gate:$g, package_name:$p, package_version:$v, justification:$j}')"
}
approve() { # TOKEN ID JSON
  req POST "${BASE_URL}/api/v1/exceptions/reviews/$2/approve" "$1" "$3"
}
approve_body() { # REASON [DIGEST]
  if [ -n "${2:-}" ]; then
    jq -nc --arg r "$1" --arg d "$2" '{reason:$r, expected_digest:$d, expires_in_days:1}'
  else
    jq -nc --arg r "$1" '{reason:$r, expires_in_days:1}'
  fi
}
new_user() { # NAME -> id
  req POST "${BASE_URL}/api/v1/users" "" \
    "{\"username\":\"$1\",\"password\":\"${PW}\",\"email\":\"$1@dtf.invalid\"}"
  psql_q "SELECT id FROM users WHERE username='$1'"
}
SR="${BASE_URL}/api/v1/admin/security-reviewers"
# can_review TOKEN -> 0 when /auth/me lists security_review
can_review() {
  req GET "${BASE_URL}/api/v1/auth/me" "$1"
  [ "$ST" = "200" ] && [ "$(jb 'any(.capabilities[]?; . == "security_review")')" = "true" ]
}
break_grype() {
  GRYPE_BAK="${WORK_DIR}/grype.orig"
  docker cp "${BACKEND_CONTAINER}:/usr/local/bin/grype" "$GRYPE_BAK" >/dev/null 2>&1 || return 1
  printf 'not-a-real-grype-binary\n' > "${WORK_DIR}/grype_stub"
  docker cp "${WORK_DIR}/grype_stub" "${BACKEND_CONTAINER}:/usr/local/bin/grype" >/dev/null 2>&1
}
restore_grype() {
  [ -n "$GRYPE_BAK" ] && [ -f "$GRYPE_BAK" ] && \
    docker cp "$GRYPE_BAK" "${BACKEND_CONTAINER}:/usr/local/bin/grype" >/dev/null 2>&1
}

# ---------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------
begin_test "Setup: link template, three Maven Remotes over the mock, a requester and two non-admin security reviewers"
ok=1; err=""
for p in "$D1_PATH" "$D2_PATH" "$UNSC_PATH" "$CT_PATH"; do
  [ -n "$(golden_sha "$p")" ] || { ok=0; err="${err} mock:${p##*/}"; }
done
req POST "${BASE_URL}/api/v1/admin/settings" "" "$(jq -nc --arg t "$TEMPLATE" '{exception_request_url:$t}')"
[ "$ST" = "200" ] || { ok=0; err="${err} settings:${ST}:$(snippet)"; }
for k in "$SCAN" "$CUR" "$AGE"; do create_repo "$k" maven remote "$UP" || { ok=0; err="${err} create:${k}"; }; done
req PUT "${BASE_URL}/api/v1/repositories/${SCAN}/security" "" \
  '{"scan_enabled":true,"scan_on_proxy":true,"proxy_scan_action":"fail_closed"}'
[ "$ST" = "200" ] || { ok=0; err="${err} scancfg:${ST}"; }
req PATCH "${BASE_URL}/api/v1/repositories/${CUR}" "" '{"curation_enabled":true,"curation_default_action":"allow"}'
case "$ST" in 200|204) ;; *) ok=0; err="${err} curation:${ST}";; esac
req POST "${BASE_URL}/api/v1/curation/rules" "" \
  "{\"staging_repo_id\":\"$(repo_id "$CUR")\",\"package_pattern\":\"*commons-text*\",\"action\":\"block\",\"reason\":\"dtf package-exceptions\",\"priority\":5}"
[ "$ST" = "201" ] || { ok=0; err="${err} rule:${ST}:$(snippet)"; }
req PUT "${BASE_URL}/api/v1/repositories/${AGE}/age-gate" "" '{"enabled":true,"min_age_days":7,"mode":"first_seen"}'
[ "$ST" = "200" ] || { ok=0; err="${err} age:${ST}:$(snippet)"; }
REQ_ID=$(new_user "$REQ"); REV_ID=$(new_user "$REV"); REV2_ID=$(new_user "$REV2")
for u in "$REQ_ID" "$REV_ID" "$REV2_ID"; do [ -n "$u" ] || { ok=0; err="${err} user"; }; done
req POST "${BASE_URL}/api/v1/groups" "" "{\"name\":\"pex-reviewers-${SUF}\"}"
GRP_ID=$(jb '.id // empty')
[ -n "$GRP_ID" ] || { ok=0; err="${err} group:${ST}"; }
req POST "${BASE_URL}/api/v1/groups/${GRP_ID}/members" "" "{\"user_ids\":[\"${REV2_ID}\"]}"
[ "$ST" = "200" ] || { ok=0; err="${err} member:${ST}"; }
REQ_TOK=$(login_as "$REQ" "$PW"); REV_TOK=$(login_as "$REV" "$PW"); REV2_TOK=$(login_as "$REV2" "$PW")
[ -n "$REQ_TOK" ] && [ -n "$REV_TOK" ] && [ -n "$REV2_TOK" ] || { ok=0; err="${err} login"; }
if [ "$ok" = 1 ]; then pass; else infra_fail "setup failed:${err}"; end_suite; fi

# ---------------------------------------------------------------------------
# Granting the reviewer role (artifact-keeper#5774)
# ---------------------------------------------------------------------------
begin_test "FIX #5774: a plain user and a repository-scoped admin token cannot grant the role (403)"
SCOPED_TOK=$(curl -s --max-time 30 -X POST -H "$(auth_header)" -H 'Content-Type: application/json' \
  -d "{\"name\":\"pex-scoped-${SUF}\",\"scopes\":[\"*\"],\"repo_selector\":{\"match_repos\":[\"$(repo_id "$SCAN")\"]}}" \
  "${BASE_URL}/api/v1/auth/tokens" | jq -r '.token // empty' 2>/dev/null)
req PUT "${SR}/users/${REQ_ID}" "$REQ_TOK"; st_user="$ST"
req PUT "${SR}/users/${REQ_ID}" "${SCOPED_TOK:-none}"; st_scoped="$ST"
if [ -n "$SCOPED_TOK" ] && [ "$st_user" = "403" ] && [ "$st_scoped" = "403" ] && ! can_review "$REQ_TOK"; then
  pass
else
  fail "plain user HTTP ${st_user}, scoped admin token HTTP ${st_scoped} (token minted: ${SCOPED_TOK:+yes}); requester capability after: $(jb -c '.capabilities')"
fi

begin_test "FIX #5774: a service account cannot be granted the role (400)"
SA_ID=$(new_user "pex-sa-${SUF}")
psql_q "UPDATE users SET is_service_account = true WHERE id = '${SA_ID}' RETURNING 1" >/dev/null
req PUT "${SR}/users/${SA_ID:-none}" ""
if [ "$ST" = "400" ]; then pass; else fail "service-account grant HTTP ${ST} $(snippet)"; fi

begin_test "FIX #5774: a grant to a user and one to a group show in /auth/me"
req PUT "${SR}/users/${REV_ID}" ""; st_u="$ST"
req PUT "${SR}/groups/${GRP_ID}" ""; st_g="$ST"
if [ "$st_u" = "204" ] && [ "$st_g" = "204" ] && can_review "$REV_TOK" && can_review "$REV2_TOK"; then
  pass
else
  fail "user grant HTTP ${st_u}, group grant HTTP ${st_g}; reviewer capabilities $(jb -c '.capabilities')"
fi
D1=$(golden_sha "$D1_PATH"); D2=$(golden_sha "$D2_PATH"); DU=$(golden_sha "$UNSC_PATH"); DCT=$(golden_sha "$CT_PATH")
PKG="org.apache.logging.log4j:log4j-core"
CT_PKG=""; CT_VER=""

# ---------------------------------------------------------------------------
# The refusals carry the request link
# ---------------------------------------------------------------------------
begin_test "CONTROL: a clean coordinate is served through the fail_closed Remote"
pull "$SCAN" "$CLEAN_PATH" "$REQ_TOK"
if [ "$ST" = "200" ]; then pass; else fail "dtf-clean HTTP ${ST} $(snippet)"; fi

begin_test "FIX #5152: the scan 403 for log4j-core-2.14.1.jar carries the request link (header and body)"
pull "$SCAN" "$D1_PATH" "$REQ_TOK"
SCAN_LINK=$(hdr x-ak-exception-request)
if [ "$ST" = "403" ] && [ "$(jb '.error')" = "scan_blocked" ] && link_names scan "$SCAN" "$PKG" "2.14.1"; then
  pass
else
  fail "HTTP ${ST} error $(jb '.error') header '${SCAN_LINK}' body $(snippet)"
fi

begin_test "FIX #5152: the curation 403 for commons-text-1.9.jar carries the request link"
pull "$CUR" "$CT_PATH" "$REQ_TOK"
CUR_LINK=$(hdr x-ak-exception-request)
CT_PKG=$(qparam "$CUR_LINK" package); CT_VER=$(qparam "$CUR_LINK" version)
if [ "$ST" = "403" ] && [ "$(jb '.error')" = "curation_blocked" ] && [ -n "$CT_PKG" ] \
   && link_names curation "$CUR" "$CT_PKG" "$CT_VER"; then
  pass
else
  fail "HTTP ${ST} error $(jb '.error') header '${CUR_LINK}' body $(snippet)"
fi

begin_test "FIX #5152: the age-gate 451 for a first-seen version carries the request link"
pull "$AGE" "$D1_PATH" "$REQ_TOK"
if [ "$ST" = "451" ] && link_names age "$AGE" "$PKG" "2.14.1"; then
  pass
else
  fail "HTTP ${ST} header '$(hdr x-ak-exception-request)' body $(snippet)"
fi

# ---------------------------------------------------------------------------
# Request, separation of duties, the digest the reviewer saw, approve, served
# ---------------------------------------------------------------------------
begin_test "FIX #5152: a plain user files a request for the refused jar, it is pending and serves nothing"
file_request "$REQ_TOK" "$SCAN" scan "$PKG" "2.14.1" "dtf: the build needs log4j-core 2.14.1"
st_req="$ST"; origin=$(jb '.origin'); status=$(jb '.status')
pull "$SCAN" "$D1_PATH" "$REQ_TOK"
if [ "$st_req" = "200" ] && [ "$origin" = "requested" ] && [ "$status" = "pending" ] && [ "$ST" = "403" ]; then
  pass
else
  fail "request HTTP ${st_req} origin ${origin} status ${status}; pull after the request HTTP ${ST}"
fi

begin_test "FIX #5152: the non-admin reviewer sees the row with the refused digest"
if find_review "$REV_TOK" "$SCAN" scan "$PKG" "2.14.1" "$D1"; then
  D1_REVIEW="$REVIEW_ID"; D1_DIGEST="$REVIEW_DIGEST"; pass
else
  D1_REVIEW=""; D1_DIGEST=""
  fail "no pending scan row for ${PKG} 2.14.1 at ${D1:0:12} (list HTTP ${ST}: $(snippet))"
fi

begin_test "FIX #5152: a reviewer who also asked for it cannot grant it (403), nothing is granted"
file_request "$REV2_TOK" "$SCAN" scan "$PKG" "2.14.1" "dtf: me too"
approve "$REV2_TOK" "${D1_REVIEW:-none}" "$(approve_body "dtf: self grant" "$D1_DIGEST")"
st_self="$ST"
pull "$SCAN" "$D1_PATH" "$REQ_TOK"
if [ "$st_self" = "403" ] && [ "$ST" = "403" ]; then pass; else fail "co-requester approve HTTP ${st_self}; pull HTTP ${ST}"; fi

begin_test "FIX #5152: an approval without expected_digest is 400 and one naming other bytes is 409"
approve "$REV_TOK" "${D1_REVIEW:-none}" "$(approve_body "dtf: no digest")"
st_none="$ST"
approve "$REV_TOK" "${D1_REVIEW:-none}" "$(approve_body "dtf: other bytes" "sha256:$(printf '0%.0s' $(seq 1 64))")"
st_other="$ST"
pull "$SCAN" "$D1_PATH" "$REQ_TOK"
if [ "$st_none" = "400" ] && [ "$st_other" = "409" ] && [ "$ST" = "403" ]; then
  pass
else
  fail "no digest HTTP ${st_none}, other digest HTTP ${st_other}, pull HTTP ${ST}"
fi

begin_test "FIX #5152: the non-admin reviewer approves with the refused digest, the jar is served with X-AK-Scan: recorded"
approve "$REV_TOK" "${D1_REVIEW:-none}" "$(approve_body "dtf: accepted for the build" "$D1_DIGEST")"
st_ok="$ST"; status=$(jb '.status')
pull "$SCAN" "$D1_PATH" "$REQ_TOK"
if [ "$st_ok" = "200" ] && [ "$status" = "approved" ] && [ "$ST" = "200" ] \
   && [ "$(hdr x-ak-scan)" = "recorded" ] && [ "$(body_sha)" = "$D1" ]; then
  pass
else
  fail "approve HTTP ${st_ok} status ${status}; pull HTTP ${ST} x-ak-scan '$(hdr x-ak-scan)' sha $(body_sha | head -c 12) want ${D1:0:12}"
fi

# ---------------------------------------------------------------------------
# Sibling file of the granted version
# ---------------------------------------------------------------------------
begin_test "FIX #5152: the sibling classifier jar of 2.14.1 is refused and gets its own row"
pull "$SCAN" "$D2_PATH" "$REQ_TOK"
st_sib="$ST"
row_d2=$(scan_row "$SCAN" "$D2")
if [ "$st_sib" = "403" ] && [ "$row_d2" = "pending|blocked" ]; then pass; else fail "tests jar HTTP ${st_sib}; its row '${row_d2}'"; fi

begin_test "FIX #5152: after the sibling's refusal the granted jar is still served and its grant unchanged"
pull "$SCAN" "$D1_PATH" "$REQ_TOK"
row_d1=$(scan_row "$SCAN" "$D1")
if [ "$ST" = "200" ] && [ "$(body_sha)" = "$D1" ] && [ "$row_d1" = "approved|blocked" ]; then
  pass
else
  fail "granted jar HTTP ${ST}; its row '${row_d1}' (a re-pended or rebound row means the sibling took it over)"
fi

# ---------------------------------------------------------------------------
# Bytes republished under the granted version
# ---------------------------------------------------------------------------
begin_test "FIX #5152: commons-text 1.9 granted on its digest is served"
pull "$SCAN" "$CT_PATH" "$REQ_TOK"
st_first="$ST"
file_request "$REQ_TOK" "$SCAN" scan "org.apache.commons:commons-text" "1.9" "dtf: text templating"
ok=0
if find_review "$REV_TOK" "$SCAN" scan "org.apache.commons:commons-text" "1.9" "$DCT"; then
  approve "$REV_TOK" "$REVIEW_ID" "$(approve_body "dtf: accepted" "$REVIEW_DIGEST")"
  [ "$ST" = "200" ] && ok=1
fi
pull "$SCAN" "$CT_PATH" "$REQ_TOK"
if [ "$st_first" = "403" ] && [ "$ok" = 1 ] && [ "$ST" = "200" ] && [ "$(body_sha)" = "$DCT" ]; then
  pass
else
  fail "first pull HTTP ${st_first}; grant ok=${ok}; pull after the grant HTTP ${ST}"
fi

begin_test "FIX #5152: bytes the upstream republishes under 1.9 are refused and the grant stays on the old digest"
DCT2=$(curl -s --max-time 10 "${MOCK}/__republish/maven2/${CT_PATH}" || true)
req POST "${BASE_URL}/api/v1/repositories/${SCAN}/cache/invalidate?path=${CT_PATH}.sha1"
req POST "${BASE_URL}/api/v1/repositories/${SCAN}/cache/invalidate?path=${CT_PATH}"
evicted=$(jb '.invalidated // empty')
pull "$SCAN" "$CT_PATH" "$REQ_TOK"
st_new="$ST"
row_new=$(scan_row "$SCAN" "$DCT2"); row_old=$(scan_row "$SCAN" "$DCT")
if [ -n "$DCT2" ] && [ "$DCT2" != "$DCT" ] && [ "$st_new" = "403" ] \
   && [ "$row_new" = "pending|blocked" ] && [ "$row_old" = "approved|blocked" ]; then
  pass
else
  fail "republished ${DCT2:0:12} (cache evicted: ${evicted:-no}) HTTP ${st_new}; new row '${row_new}', granted row '${row_old}'"
fi

# ---------------------------------------------------------------------------
# Reject
# ---------------------------------------------------------------------------
begin_test "FIX #5152: a rejected grant is refused again"
req POST "${BASE_URL}/api/v1/exceptions/reviews/${D1_REVIEW:-none}/reject" "$REV_TOK" '{"reason":"dtf: revoked"}'
st_rej="$ST"; status=$(jb '.status')
pull "$SCAN" "$D1_PATH" "$REQ_TOK"
if [ "$st_rej" = "200" ] && [ "$status" = "rejected" ] && [ "$ST" = "403" ]; then
  pass
else
  fail "reject HTTP ${st_rej} status ${status}; pull HTTP ${ST}"
fi

# ---------------------------------------------------------------------------
# A grant for unscannable bytes does not cover a later vulnerable verdict
# ---------------------------------------------------------------------------
begin_test "Setup: stub Grype so log4j-core 2.14.0 cannot be scanned"
if break_grype; then pass; else infra_fail "could not stub grype in ${BACKEND_CONTAINER}"; fi

begin_test "FIX #5152: the 423 that cannot clear carries the request link"
pull "$SCAN" "$UNSC_PATH" "$REQ_TOK"
if [ "$ST" = "423" ] && [ "$(jb '.error')" = "scan_pending" ] && link_names scan "$SCAN" "$PKG" "2.14.0"; then
  pass
else
  fail "HTTP ${ST} reason '$(jb '.reason')' header '$(hdr x-ak-exception-request)'"
fi

begin_test "FIX #5152: a grant for the unscannable bytes serves them while they cannot be graded"
file_request "$REQ_TOK" "$SCAN" scan "$PKG" "2.14.0" "dtf: no scanner verdict yet"
ok=0; UNSC_REVIEW=""
if find_review "$REV_TOK" "$SCAN" scan "$PKG" "2.14.0" "$DU"; then
  UNSC_REVIEW="$REVIEW_ID"
  approve "$REV_TOK" "$REVIEW_ID" "$(approve_body "dtf: accept unscanned" "$REVIEW_DIGEST")"
  [ "$ST" = "200" ] && [ "$(jb '.basis_refusal')" = "unscannable" ] && ok=1
fi
pull "$SCAN" "$UNSC_PATH" "$REQ_TOK"
if [ "$ok" = 1 ] && [ "$ST" = "200" ] && [ "$(body_sha)" = "$DU" ]; then
  pass
else
  fail "grant ok=${ok} (row ${UNSC_REVIEW:-none}); pull HTTP ${ST}"
fi

begin_test "Setup: restore Grype"
if restore_grype; then GRYPE_BAK=""; pass; else infra_fail "could not restore grype"; fi

begin_test "FIX #5152: once Grype grades the same bytes vulnerable the unscannable grant no longer serves them, the row is pending again"
pull "$SCAN" "$UNSC_PATH" "$REQ_TOK"
row_u=$(scan_row "$SCAN" "$DU")
if [ "$ST" = "403" ] && [ "$(jb '.error')" = "scan_blocked" ] && [ "$row_u" = "pending|blocked" ]; then
  pass
else
  fail "HTTP ${ST} error $(jb '.error'); row '${row_u}'"
fi

# ---------------------------------------------------------------------------
# Backup and restore keep both grants, DELETE revokes on the next request
# ---------------------------------------------------------------------------
begin_test "FIX #5774: a backup then a restore keeps the user grant and the group grant"
BID=$(curl -s --max-time 30 -X POST -H "$(auth_header)" -H 'Content-Type: application/json' \
  -d "{\"backup_type\":\"full\",\"repository_ids\":[\"$(repo_id "$SCAN")\"]}" \
  "${BASE_URL}/api/v1/admin/backups" | jq -r '.id // empty' 2>/dev/null)
req POST "${BASE_URL}/api/v1/admin/backups/${BID:-none}/execute" ""; st_exec="$ST"
req DELETE "${SR}/users/${REV_ID}" ""; st_du="$ST"
req DELETE "${SR}/groups/${GRP_ID}" ""; st_dg="$ST"
gone=0; can_review "$REV_TOK" || can_review "$REV2_TOK" || gone=1
req POST "${BASE_URL}/api/v1/admin/backups/${BID:-none}/restore" "" '{}'; st_rest="$ST"
if [ -n "$BID" ] && [ "$st_exec" = "200" ] && [ "$st_du" = "204" ] && [ "$st_dg" = "204" ] && [ "$gone" = 1 ] \
   && [ "$st_rest" = "200" ] && can_review "$REV_TOK" && can_review "$REV2_TOK"; then
  pass
else
  fail "backup ${BID:-none} execute HTTP ${st_exec}; revoke HTTP ${st_du}/${st_dg} (both gone: ${gone}); restore HTTP ${st_rest}; reviewer capabilities after $(jb -c '.capabilities')"
fi

begin_test "FIX #5774: DELETE revokes the user grant on the next request"
req DELETE "${SR}/users/${REV_ID}" ""; st_del="$ST"
req GET "${BASE_URL}/api/v1/exceptions/reviews?gate=scan" "$REV_TOK"; st_list="$ST"
if [ "$st_del" = "204" ] && [ "$st_list" = "403" ] && ! can_review "$REV_TOK"; then
  pass
else
  fail "revoke HTTP ${st_del}; reviewer queue after it HTTP ${st_list}"
fi

end_suite
