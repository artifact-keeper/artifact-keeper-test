#!/usr/bin/env bash
# =============================================================================
# tiers/proxy-upstream-limits-virtual/oracle.sh  (artifact-keeper#6589)
#   a virtual answers its member Remote's own upstream-limit refusal (429
#   UPSTREAM_BUDGET_EXCEEDED + Retry-After, 502 UPSTREAM_OBJECT_TOO_LARGE)
#   from the OCI blob and manifest walks and the npm and PyPI metadata walks,
#   not the generic 503. See the manifest for the gates.
#
# run.sh exported BASE_URL, DB_CONTAINER, ADMIN_PASS, RUN_ID, DTF_SLOT,
# TRIVY_PORT (the mock's published control port), RELEASE_GATE=1,
# JUNIT_OUTPUT_DIR, COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"
: "${DTF_SLOT:?}"; : "${TRIVY_PORT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"

BASE="$BASE_URL"
MOCK="http://127.0.0.1:${TRIVY_PORT}"
UP="http://172.16.${DTF_SLOT}.76"
MIB=1048576

setup_workdir
W="$WORK_DIR"

jqr(){ jq -r "$1" 2>/dev/null || true; }
sha_of(){ sha256sum "$1" 2>/dev/null | awk '{print $1}' || true; }

FAILS=0
DETAIL=""
fail_g(){ echo "   !!! GATE-FAIL: $1"; FAILS=$((FAILS+1)); DETAIL="${DETAIL}GATE-FAIL: $1
"; }
note(){ echo "   $1"; DETAIL="${DETAIL}$1
"; }
reset_case(){ FAILS=0; DETAIL=""; }
finish_case(){ if [ "$FAILS" -eq 0 ]; then pass; else fail "$1" "$DETAIL"; fi; }

mock_put(){ # <path> <file> -> bytes stored
  curl -s --max-time 60 -X PUT --data-binary @"$2" "${MOCK}/__file?path=$1" | jqr '.bytes // empty'
}
mock_stat(){ # <path> <field>
  curl -s --max-time 10 "${MOCK}/__stats?path=$1" | jqr ".$2 // empty"
}
api(){ # <method> <path> [json] -> body
  if [ -n "${3:-}" ]; then
    curl -s --max-time 30 -X "$1" -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' -d "$3" "$BASE$2" || true
  else
    curl -s --max-time 30 -X "$1" -H "Authorization: Bearer $TOK" "$BASE$2" || true
  fi
}
api_code(){ # <method> <path> <json> -> http code
  curl -s --max-time 30 -o /dev/null -w '%{http_code}' -X "$1" -H "Authorization: Bearer $TOK" \
    -H 'Content-Type: application/json' -d "$3" "$BASE$2" || true
}
# fetch <path> <name> -> "<code>"; body in $W/<name>.out, headers in $W/<name>.h
fetch(){
  : > "$W/$2.out"; : > "$W/$2.h"
  curl -s --max-time 60 -o "$W/$2.out" -D "$W/$2.h" -w '%{http_code}' -u "admin:${ADMIN_PASS}" \
    -H 'Accept: application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/json' \
    "$BASE$1" 2>/dev/null || echo 000
}
retry_of(){ tr -d '\r' < "$W/$1.h" | awk -F': ' 'tolower($1)=="retry-after"{print $2}'; }
oci_code_of(){ jqr '.errors[0].code // empty' < "$W/$1.out"; }
code_of(){ jqr '.code // empty' < "$W/$1.out"; }
snip(){ head -c 200 "$W/$1.out" 2>/dev/null | tr -d '\n'; }
# wait_spent <remote>: until GET upstream-limits reports bytes_today >= 1
wait_spent(){
  local t=""
  for _i in $(seq 1 20); do
    t="$(api GET "/api/v1/repositories/$1/upstream-limits" | jqr '.bytes_today // empty')"
    [ -n "$t" ] && [ "$t" -ge 1 ] 2>/dev/null && { echo "$t"; return 0; }
    sleep 0.5
  done
  echo "${t:-none}"; return 1
}

# =============================================================================
begin_suite "proxy-upstream-limits-virtual"

begin_test "setup: admin login, upstream objects on the mock, Remote and virtual repositories"
TOK="$(curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"${ADMIN_PASS}\"}" | jqr '.access_token // .token // empty')"
if [ -z "$TOK" ]; then infra_fail "admin login failed at $BASE"; end_suite; fi
if [ "$(curl -s --max-time 5 "${MOCK}/__readyz" || true)" != "ok" ]; then
  infra_fail "mock upstream not reachable on ${MOCK}"; end_suite
fi
SUF="${RUN_ID##*-}-$$"
R_OB="pulv-ob-${SUF}"    # OCI, bytes_per_day 1
R_OL="pulv-ol-${SUF}"    # OCI, max_object_bytes 1 MiB
R_OK="pulv-ok-${SUF}"    # OCI, no limits
R_NPM="pulv-npm-${SUF}"  # npm, bytes_per_day 1
R_PY="pulv-py-${SUF}"    # PyPI, max_object_bytes 64
V_OB="pulv-vob-${SUF}"   # virtual over R_OB
V_OL="pulv-vol-${SUF}"   # virtual over R_OL
V_FT="pulv-vft-${SUF}"   # virtual over R_OL then R_OK
V_NPM="pulv-vnpm-${SUF}" # virtual over R_NPM
V_PY="pulv-vpy-${SUF}"   # virtual over R_PY
mk(){ # <key> <format> <repo_type> [upstream]
  local body
  if [ -n "${4:-}" ]; then
    body="{\"key\":\"$1\",\"name\":\"$1\",\"format\":\"$2\",\"repo_type\":\"$3\",\"is_public\":false,\"upstream_url\":\"$4\"}"
  else
    body="{\"key\":\"$1\",\"name\":\"$1\",\"format\":\"$2\",\"repo_type\":\"$3\",\"is_public\":false}"
  fi
  curl -s -X POST "$BASE/api/v1/repositories" -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' \
    -d "$body" | jqr '.key // empty'
}
member(){ # <virtual> <member> <priority> -> http code
  curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/api/v1/repositories/$1/members" -H "Authorization: Bearer $TOK" \
    -H 'Content-Type: application/json' -d "{\"member_key\":\"$2\",\"priority\":$3}" || true
}
cleanup_repos(){
  local r
  for r in "$V_OB" "$V_OL" "$V_FT" "$V_NPM" "$V_PY" "$R_OB" "$R_OL" "$R_OK" "$R_NPM" "$R_PY"; do
    api DELETE "/api/v1/repositories/${r}" >/dev/null || true
  done
}
add_exit_handler "cleanup_repos"
SETUP_ERR=""
head -c 4096 /dev/urandom > "$W/c1.bin"            # spends R_OB's budget
head -c 4096 /dev/urandom > "$W/c2.bin"            # cold under the spent budget
head -c $((2 * MIB)) /dev/urandom > "$W/big.bin"   # over R_OL's limit
head -c 4096 /dev/urandom > "$W/ok.bin"            # under every limit
D1="sha256:$(sha_of "$W/c1.bin")"; D2="sha256:$(sha_of "$W/c2.bin")"
DB="sha256:$(sha_of "$W/big.bin")"; DO="sha256:$(sha_of "$W/ok.bin")"
printf '{"name":"spend","dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"name":"spend","version":"1.0.0","dist":{"tarball":"%s/n/spend/-/spend-1.0.0.tgz"}}}}' "$UP" > "$W/spend.json"
cp "$W/spend.json" "$W/cold.json"
{ echo '<!DOCTYPE html><html><body>'; for i in $(seq 1 40); do echo "<a href=\"../../p/bigpkg-1.0.${i}.tar.gz\">bigpkg-1.0.${i}.tar.gz</a><br/>"; done; echo '</body></html>'; } > "$W/simple.html"
[ "$(mock_put "/ob/v2/app/blobs/${D1}" "$W/c1.bin")" = "4096" ] || SETUP_ERR="${SETUP_ERR} mock:c1"
[ "$(mock_put "/ob/v2/app/blobs/${D2}" "$W/c2.bin")" = "4096" ] || SETUP_ERR="${SETUP_ERR} mock:c2"
[ "$(mock_put "/ol/v2/app/blobs/${DB}" "$W/big.bin")" = "$((2 * MIB))" ] || SETUP_ERR="${SETUP_ERR} mock:big-ol"
[ "$(mock_put "/ok/v2/app/blobs/${DB}" "$W/big.bin")" = "$((2 * MIB))" ] || SETUP_ERR="${SETUP_ERR} mock:big-ok"
[ "$(mock_put "/ok/v2/app/blobs/${DO}" "$W/ok.bin")" = "4096" ] || SETUP_ERR="${SETUP_ERR} mock:ok"
[ -n "$(mock_put /n/spend "$W/spend.json")" ] || SETUP_ERR="${SETUP_ERR} mock:spend"
[ -n "$(mock_put /n/coldpkg "$W/cold.json")" ] || SETUP_ERR="${SETUP_ERR} mock:coldpkg"
[ -n "$(mock_put /py/simple/bigpkg/ "$W/simple.html")" ] || SETUP_ERR="${SETUP_ERR} mock:simple"
[ "$(mk "$R_OB" docker remote "${UP}/ob/")" = "$R_OB" ] || SETUP_ERR="${SETUP_ERR} ${R_OB}"
[ "$(mk "$R_OL" docker remote "${UP}/ol/")" = "$R_OL" ] || SETUP_ERR="${SETUP_ERR} ${R_OL}"
[ "$(mk "$R_OK" docker remote "${UP}/ok/")" = "$R_OK" ] || SETUP_ERR="${SETUP_ERR} ${R_OK}"
[ "$(mk "$R_NPM" npm remote "${UP}/n/")" = "$R_NPM" ] || SETUP_ERR="${SETUP_ERR} ${R_NPM}"
[ "$(mk "$R_PY" pypi remote "${UP}/py/")" = "$R_PY" ] || SETUP_ERR="${SETUP_ERR} ${R_PY}"
for v in "$V_OB:docker" "$V_OL:docker" "$V_FT:docker" "$V_NPM:npm" "$V_PY:pypi"; do
  [ "$(mk "${v%%:*}" "${v##*:}" virtual)" = "${v%%:*}" ] || SETUP_ERR="${SETUP_ERR} ${v%%:*}"
done
for m in "$V_OB $R_OB 1" "$V_OL $R_OL 1" "$V_FT $R_OL 1" "$V_FT $R_OK 2" "$V_NPM $R_NPM 1" "$V_PY $R_PY 1"; do
  # shellcheck disable=SC2086
  c="$(member $m)"
  case "$c" in 200|201|204) ;; *) SETUP_ERR="${SETUP_ERR} member(${m}):${c}";; esac
done
for l in "$R_OB {\"bytes_per_day\":1}" "$R_NPM {\"bytes_per_day\":1}" \
         "$R_OL {\"max_object_bytes\":${MIB}}" "$R_PY {\"max_object_bytes\":64}"; do
  c="$(api_code PUT "/api/v1/repositories/${l%% *}/upstream-limits" "${l#* }")"
  [ "$c" = "200" ] || SETUP_ERR="${SETUP_ERR} limits(${l%% *}):${c}"
done
if [ -n "$SETUP_ERR" ]; then infra_fail "setup failed:${SETUP_ERR}"; end_suite; fi
pass

begin_test "CONTROL: a blob under every limit is pulled intact from an OCI Remote"
code="$(fetch "/v2/${R_OK}/app/blobs/${DO}" ok)"
if [ "$code" = "200" ] && [ "$(sha_of "$W/ok.out")" = "$(sha_of "$W/ok.bin")" ]; then pass
else fail "a 4 KiB blob answered ${code} or the wrong bytes: $(snip ok)" ""; fi

begin_test "CONTROL: a virtual whose first member refuses a blob as too large serves it from the next member"
code="$(fetch "/v2/${V_FT}/app/blobs/${DB}" ft)"
if [ "$code" = "200" ] && [ "$(sha_of "$W/ft.out")" = "$(sha_of "$W/big.bin")" ]; then pass
else fail "the fall-through pull answered ${code} or the wrong bytes: $(snip ft)" ""; fi

# =============================================================================
begin_test "FIX #6589: an OCI virtual answers its member's spent budget with 429 TOOMANYREQUESTS and Retry-After"
reset_case
code="$(fetch "/v2/${R_OB}/app/blobs/${D1}" c1)"
[ "$code" = "200" ] || fail_g "the blob that spends the budget answered ${code}: $(snip c1)"
spent="$(wait_spent "$R_OB")" || fail_g "${R_OB} reports bytes_today=${spent} after a 4 KiB pull"
note "${R_OB}: bytes_today=${spent} of a 1-byte budget"
for n in 1 2 3 4; do
  vcode="$(fetch "/v2/${V_OB}/app/blobs/${D2}" vob)"
  vretry="$(retry_of vob)"; voci="$(oci_code_of vob)"
  [ "$vcode" = "429" ] && [ "$voci" = "TOOMANYREQUESTS" ] && [ -n "$vretry" ] || {
    fail_g "virtual blob pull ${n} answered ${vcode} code=${voci:-none} Retry-After=${vretry:-absent}, expected 429 TOOMANYREQUESTS with Retry-After: $(snip vob)"; break; }
done
note "virtual blob pull: ${vcode} code=${voci:-none} Retry-After=${vretry:-absent}"
dcode="$(fetch "/v2/${R_OB}/app/blobs/${D2}" dob)"
note "direct Remote blob pull: ${dcode} code=$(oci_code_of dob) Retry-After=$(retry_of dob)"
[ "$dcode" = "429" ] && [ "$(oci_code_of dob)" = "TOOMANYREQUESTS" ] \
  || fail_g "the direct Remote blob pull answered ${dcode} $(oci_code_of dob), expected 429 TOOMANYREQUESTS"
mcode="$(fetch "/v2/${V_OB}/app/manifests/v1" mob)"
note "virtual manifest by tag: ${mcode} code=$(oci_code_of mob) Retry-After=$(retry_of mob)"
[ "$mcode" = "429" ] && [ "$(oci_code_of mob)" = "TOOMANYREQUESTS" ] && [ -n "$(retry_of mob)" ] \
  || fail_g "the virtual manifest pull answered ${mcode} $(oci_code_of mob), expected 429 TOOMANYREQUESTS with Retry-After"
[ "$(mock_stat "/ob/v2/app/blobs/${D2}" get)" = "0" ] || fail_g "the refused blob reached the upstream"
finish_case "an OCI virtual answers 503 for its member's spent upstream budget"

begin_test "FIX #6589: an OCI virtual answers its member's too-large refusal with 502 UPSTREAM_OBJECT_TOO_LARGE"
reset_case
code="$(fetch "/v2/${V_OL}/app/blobs/${DB}" vol)"
note "virtual pull of a 2 MiB blob over a 1 MiB limit: ${code} code=$(oci_code_of vol)"
[ "$code" = "502" ] && [ "$(oci_code_of vol)" = "UPSTREAM_OBJECT_TOO_LARGE" ] \
  || fail_g "answered ${code} $(oci_code_of vol), expected 502 UPSTREAM_OBJECT_TOO_LARGE: $(snip vol)"
finish_case "an OCI virtual answers 503 for its member's object-size refusal"

begin_test "FIX #6589: an npm virtual answers its member's spent budget with 429 and Retry-After"
reset_case
code="$(fetch "/npm/${R_NPM}/spend" spend)"
note "the packument that spends the budget: ${code}"
spent="$(wait_spent "$R_NPM")" || fail_g "${R_NPM} reports bytes_today=${spent} after a packument fetch (answered ${code})"
code="$(fetch "/npm/${V_NPM}/coldpkg" vnpm)"
retry="$(retry_of vnpm)"
note "virtual packument under the spent budget: ${code} Retry-After=${retry:-absent} body=$(snip vnpm)"
[ "$code" = "429" ] && [ -n "$retry" ] || fail_g "answered ${code} (Retry-After ${retry:-absent}), expected the member's 429 with Retry-After"
[ "$(mock_stat /n/coldpkg get)" = "0" ] || fail_g "the refused packument reached the upstream"
finish_case "an npm virtual answers 503 for its member's spent upstream budget"

begin_test "FIX #6589: a PyPI virtual answers its member's too-large index with 502 UPSTREAM_OBJECT_TOO_LARGE"
reset_case
code="$(fetch "/pypi/${V_PY}/simple/bigpkg/" vpy)"
note "virtual simple index over a 64-byte limit: ${code} code=$(code_of vpy)"
[ "$code" = "502" ] && [ "$(code_of vpy)" = "UPSTREAM_OBJECT_TOO_LARGE" ] \
  || fail_g "answered ${code} $(code_of vpy), expected 502 UPSTREAM_OBJECT_TOO_LARGE: $(snip vpy)"
finish_case "a PyPI virtual answers 503 for its member's object-size refusal"

end_suite
