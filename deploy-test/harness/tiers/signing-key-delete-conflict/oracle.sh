#!/usr/bin/env bash
# =============================================================================
# tiers/signing-key-delete-conflict/oracle.sh
#   #7428 deleting a signing key that is still in use answers 409 and says what
#         uses it, and deleting an unknown key answers 404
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

api(){ # <method> <path> [body] -> sets ST, body in $W/api
  local body=()
  [ -n "${3:-}" ] && body=(-H 'Content-Type: application/json' -d "$3")
  ST="$(curl -s --max-time 30 -o "$W/api" -w '%{http_code}' -X "$1" \
    -H "Authorization: Bearer $TOK" ${body[@]+"${body[@]}"} "${BASE}$2" || true)"
}
snip(){ head -c 300 "$W/api" 2>/dev/null | tr '\n' ' ' || true; }

mk_key(){ # <label> -> sets KID, empty when the create failed
  api POST /api/v1/signing/keys "$(jq -n --arg n "dtf-7428-$1-${RUN_ID}" \
    '{name:$n,key_type:"rsa",algorithm:"rsa2048"}')"
  KID="$(jqr '.id // empty' < "$W/api")"
}
bind(){ # <key id>: the repository's signing config uses this key
  api POST "/api/v1/signing/repositories/${REPO_ID}/config" \
    "{\"signing_key_id\":\"$1\",\"sign_metadata\":true}"
}

# refused <key id> <text>: DELETE answers 409 with <text>, the key stays
refused(){
  api DELETE "/api/v1/signing/keys/$1"
  if [ "$ST" != "409" ]; then
    fail_g "the delete answered ${ST}, expected 409: $(snip)"
  elif ! grep -qi "$2" "$W/api"; then
    fail_g "the 409 does not mention '$2': $(snip)"
  fi
  api GET "/api/v1/signing/keys/$1"
  [ "$ST" = "200" ] || fail_g "the key reads ${ST} after a refused delete, expected 200: $(snip)"
}

# deleted <what> <key id>: DELETE answers 200 and the key is gone
deleted(){
  api DELETE "/api/v1/signing/keys/$2"
  [ "$ST" = "200" ] || fail_g "deleting $1 answered ${ST}, expected 200: $(snip)"
  api GET "/api/v1/signing/keys/$2"
  [ "$ST" = "404" ] || fail_g "$1 reads ${ST} after its delete, expected 404: $(snip)"
}

REPO="dtf-key-delete-${RUN_ID}"
UNKNOWN="00000000-0000-4000-8000-000000007428"

# =============================================================================
begin_suite "signing-key-delete-conflict"

begin_test "setup: admin login, a repository whose signing config uses a key, a spare key, a rotated key"
TOK="$(curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"${ADMIN_PASS}\"}" | jqr '.access_token // .token // empty')"
if [ -z "$TOK" ]; then infra_fail "admin login failed at $BASE"; end_suite; fi
SETUP_ERR=""
api POST /api/v1/repositories "$(jq -n --arg k "$REPO" \
  '{key:$k,name:$k,format:"generic",repo_type:"local",is_public:false}')"
REPO_ID="$(jqr '.id // empty' < "$W/api")"
[ -n "$REPO_ID" ] || SETUP_ERR="${SETUP_ERR} repository:${ST}"
mk_key bound;   BOUND="$KID"; [ -n "$BOUND" ] || SETUP_ERR="${SETUP_ERR} bound-key:${ST}"
mk_key spare;   SPARE="$KID"; [ -n "$SPARE" ] || SETUP_ERR="${SETUP_ERR} spare-key:${ST}"
mk_key rotated; OLD="$KID";   [ -n "$OLD" ]   || SETUP_ERR="${SETUP_ERR} old-key:${ST}"
bind "$BOUND"
[ "$ST" = "200" ] || SETUP_ERR="${SETUP_ERR} bind:${ST}"
api POST "/api/v1/signing/keys/${OLD}/rotate"
NEW="$(jqr '.id // empty' < "$W/api")"
{ [ "$ST" = "200" ] && [ -n "$NEW" ] && [ "$NEW" != "$OLD" ]; } || SETUP_ERR="${SETUP_ERR} rotate:${ST}"
if [ -n "$SETUP_ERR" ]; then infra_fail "setup failed:${SETUP_ERR} $(snip)"; end_suite; fi
pass

begin_test "FIX #7428: deleting a key a repository's signing config uses answers 409 naming the config"
reset_case
refused "$BOUND" "signing config"
finish_case "the refusal does not say that a signing config uses the key"

begin_test "FIX #7428: deleting a rotated key answers 409 naming the rotation"
reset_case
refused "$OLD" "rotated"
finish_case "the refusal does not say that the key was rotated"

begin_test "FIX #7428: deleting an unknown key answers 404"
reset_case
api DELETE "/api/v1/signing/keys/${UNKNOWN}"
[ "$ST" = "404" ] || fail_g "the delete answered ${ST}, expected 404: $(snip)"
finish_case "a key that does not exist was reported as deleted"

begin_test "CONTROL: the key deletes once the signing config points at another key"
reset_case
bind "$SPARE"
[ "$ST" = "200" ] || fail_g "pointing the config at the spare key answered ${ST}: $(snip)"
deleted "the key the config no longer uses" "$BOUND"
finish_case "a key nothing uses could not be deleted"

begin_test "CONTROL: the rotated key deletes once its successor is gone"
reset_case
deleted "the successor" "$NEW"
deleted "the rotated key" "$OLD"
finish_case "a rotated key without a successor could not be deleted"

end_suite
