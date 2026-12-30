#!/usr/bin/env bash
# =============================================================================
# tiers/signing-config-unbind/oracle.sh
#   #7521 a repository's signing config can unbind its key
#   #7522 deleting a repository whose key another repository's config uses
#         is refused up front instead of a delete job that fails
# See the manifest for the bugs, the primitives and the gates.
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

api(){ # <method> <path> [body] -> sets ST, body in $W/api
  local body=()
  [ -n "${3:-}" ] && body=(-H 'Content-Type: application/json' -d "$3")
  ST="$(curl -s --max-time 30 -o "$W/api" -w '%{http_code}' -X "$1" \
    -H "Authorization: Bearer $TOK" ${body[@]+"${body[@]}"} "${BASE}$2" || true)"
}
snip(){ head -c 300 "$W/api" 2>/dev/null | tr '\n' ' ' || true; }

mk_repo(){ # <key> -> prints the id
  api POST /api/v1/repositories "$(jq -n --arg k "$1" \
    '{key:$k,name:$k,format:"generic",repo_type:"local",is_public:false}')"
  jqr '.id // empty' < "$W/api"
}
mk_key(){ # <repository id> -> prints the key id
  api POST /api/v1/signing/keys "$(jq -n --arg r "$1" --arg n "dtf-7521-${RUN_ID}-$RANDOM" \
    '{repository_id:$r,name:$n,key_type:"rsa",algorithm:"rsa2048"}')"
  jqr '.id // empty' < "$W/api"
}
config(){ api POST "/api/v1/signing/repositories/$1/config" "$2"; }
bound(){ # <repository id> -> prints the bound key id, or null
  api GET "/api/v1/signing/repositories/$1/config"
  jqr '.signing_key_id' < "$W/api"
}

# deleted <repo key>: DELETE answers 202 and its job completes within 60 s
deleted(){
  local job status="" i
  api DELETE "/api/v1/repositories/$1"
  if [ "$ST" != "202" ]; then
    fail_g "deleting $1 answered ${ST}, expected 202: $(snip)"
    return
  fi
  job="$(jqr '.id // empty' < "$W/api")"
  if [ -z "$job" ]; then
    fail_g "deleting $1 returned no job id: $(snip)"
    return
  fi
  for i in $(seq 1 60); do
    api GET "/api/v1/repository-deletions/${job}"
    status="$(jqr '.status // empty' < "$W/api")"
    case "$status" in completed|failed) break ;; esac
    sleep 1
  done
  [ "$status" = "completed" ] || fail_g "the delete job of $1 ended '${status}', expected completed: $(snip)"
}

A="dtf-unbind-a-${RUN_ID}"
B="dtf-unbind-b-${RUN_ID}"
C="dtf-unbind-c-${RUN_ID}"

cleanup(){
  [ -n "${B_ID:-}" ] && config "$B_ID" '{"signing_key_id":null}'
  for r in "$B" "$A" "$C"; do api DELETE "/api/v1/repositories/$r"; done
}
add_exit_handler "cleanup"

# =============================================================================
begin_suite "signing-config-unbind"

begin_test "setup: admin login, repositories A and B, a key of A bound by B's config"
TOK="$(curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"${ADMIN_PASS}\"}" | jqr '.access_token // .token // empty')"
if [ -z "$TOK" ]; then infra_fail "admin login failed at $BASE"; end_suite; fi
SETUP_ERR=""
A_ID="$(mk_repo "$A")"; [ -n "$A_ID" ] || SETUP_ERR="${SETUP_ERR} create:$A:${ST}"
B_ID="$(mk_repo "$B")"; [ -n "$B_ID" ] || SETUP_ERR="${SETUP_ERR} create:$B:${ST}"
KEY="$(mk_key "$A_ID")"; [ -n "$KEY" ] || SETUP_ERR="${SETUP_ERR} key:${ST}"
config "$B_ID" "{\"signing_key_id\":\"${KEY}\",\"sign_metadata\":true}"
[ "$ST" = "200" ] || SETUP_ERR="${SETUP_ERR} bind:${ST}"
if [ -n "$SETUP_ERR" ]; then infra_fail "setup failed:${SETUP_ERR} $(snip)"; end_suite; fi
pass

begin_test "FIX #7522: deleting A while B's config uses its key answers 409 naming B"
reset_case
api DELETE "/api/v1/repositories/$A"
if [ "$ST" != "409" ]; then
  fail_g "deleting A answered ${ST}, expected 409: $(snip)"
elif ! grep -q "$B" "$W/api"; then
  fail_g "the 409 does not name B: $(snip)"
fi
api GET "/api/v1/repositories/$A"
[ "$ST" = "200" ] || fail_g "A no longer resolves under its key (${ST}), the refused delete renamed it"
finish_case "a delete that cannot finish was accepted"

begin_test "CONTROL: an update without signing_key_id keeps the key"
reset_case
config "$B_ID" '{"sign_packages":true}'
[ "$ST" = "200" ] || fail_g "the update answered ${ST}: $(snip)"
GOT="$(bound "$B_ID")"
[ "$GOT" = "$KEY" ] || fail_g "B's key is '${GOT}' after an update without the field, expected ${KEY}"
finish_case "an absent signing_key_id changed the binding"

begin_test "FIX #7521: \"signing_key_id\": null unbinds the key and keeps the other settings"
reset_case
config "$B_ID" '{"signing_key_id":null}'
[ "$ST" = "200" ] || fail_g "the unbind answered ${ST}: $(snip)"
api GET "/api/v1/signing/repositories/${B_ID}/config"
GOT="$(jqr '.signing_key_id' < "$W/api")"
[ "$GOT" = "null" ] || fail_g "B's key is '${GOT}' after null, expected none"
[ "$(jqr '.sign_metadata' < "$W/api")" = "true" ] || fail_g "the unbind changed sign_metadata: $(snip)"
[ "$(jqr '.sign_packages' < "$W/api")" = "true" ] || fail_g "the unbind changed sign_packages: $(snip)"
finish_case "a key cannot be unbound"

begin_test "FIX #7522: once unbound, deleting A completes"
reset_case
deleted "$A"
api GET "/api/v1/signing/keys/${KEY}"
[ "$ST" = "404" ] || fail_g "A's key is still there (${ST}) after A was deleted"
finish_case "A could not be deleted after the unbind"

begin_test "CONTROL: a repository whose config binds its own key deletes"
reset_case
C_ID="$(mk_repo "$C")"
CKEY="$(mk_key "$C_ID")"
config "$C_ID" "{\"signing_key_id\":\"${CKEY}\",\"sign_metadata\":true}"
if [ -z "$C_ID" ] || [ -z "$CKEY" ] || [ "$ST" != "200" ]; then
  fail_g "setting up C failed (${ST}): $(snip)"
else
  deleted "$C"
fi
finish_case "a repository bound to its own key could not be deleted"

end_suite
