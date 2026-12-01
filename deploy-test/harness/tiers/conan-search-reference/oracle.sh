#!/usr/bin/env bash
# =============================================================================
# tiers/conan-search-reference/oracle.sh (artifact-keeper#6501)
# =============================================================================
# See the manifest for the bug and the gates.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"; : "${DTF_SLOT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
set +e

BASE="$BASE_URL"
ADMIN="${ADMIN_USER:-admin}"
CC="ak-dtf${DTF_SLOT}-client-conan"
SUF="$(echo "${RUN_ID##*-}" | tr 'A-Z_' 'a-z-' | tr -cd 'a-z0-9' | tail -c 8)$$"
L="csr-l-${SUF}"
V="csr-v-${SUF}"
WORK="$(mktemp -d -t dtf-csr-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

jqr(){ jq -r "$1" 2>/dev/null || true; }
cx(){ # <timeout> <script>: run a shell script in the conan client container
  docker exec "$CC" timeout "$1" bash -c "set -o pipefail; export HOME=/root CONAN_HOME=/root/.conan2 CONAN_NON_INTERACTIVE=1; $2" 2>&1
}
mk(){ # <key> <type> -> HTTP code
  curl -s --max-time 30 -o /dev/null -w '%{http_code}' -X POST "$BASE/api/v1/repositories" \
    -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' \
    -d "$(jq -nc --arg k "$1" --arg t "$2" '{key:$k,name:$k,format:"conan",repo_type:$t,is_public:true}')" || echo 000
}
# clist <remote> <pattern> -> the recipe references `conan list` reports, comma separated
clist(){
  local out
  out="$(cx 120 "conan list '$2' -r $1 --format=json 2>/dev/null")"
  echo "$out" >"$WORK/list-$1-$(printf %s "$2" | tr -c 'a-zA-Z0-9' '_').json"
  echo "$out" | jq -r --arg r "$1" '(.[$r] // {}) | to_entries | map(select(.value | type == "object" and (has("error") | not))) | map(.key) | sort | join(",")' 2>/dev/null
}

begin_suite "conan-search-reference (#6501)"

begin_test "setup: Conan 2, a Local with dtfsr/1.0 uploaded by the real client, a Virtual over it"
TOK="$(curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"${ADMIN}\",\"password\":\"${ADMIN_PASS}\"}" | jqr '.access_token // .token // empty')"
[ -n "$TOK" ] || { infra_fail "admin login failed at $BASE"; end_suite; exit $?; }
ERR=""
case "$(mk "$L" local)" in 200|201) ;; *) ERR+=" create ${L};" ;; esac
case "$(mk "$V" virtual)" in 200|201) ;; *) ERR+=" create ${V};" ;; esac
c="$(curl -s --max-time 30 -o /dev/null -w '%{http_code}' -X POST "$BASE/api/v1/repositories/${V}/members" \
  -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' -d "{\"member_key\":\"${L}\",\"priority\":1}")"
case "$c" in 2*) ;; *) ERR+=" member -> ${c};" ;; esac
out="$(cx 400 "pip install --quiet --disable-pip-version-check --no-input 'conan>=2,<3' 2>&1 | tail -2; conan --version")"
echo "$out" | grep -q 'Conan version 2' || ERR+=" conan install: $(echo "$out" | tail -2);"
out="$(cx 300 "mkdir -p \$CONAN_HOME/profiles && printf '[settings]\\nos=Linux\\narch=x86_64\\n' > \$CONAN_HOME/profiles/default; mkdir -p /work/rec && cat > /work/rec/conanfile.py <<'PY'
from conan import ConanFile

class DtfSr(ConanFile):
    name = 'dtfsr'
    version = '1.0'
PY
cd /work/rec && conan create . 2>&1 | tail -2
conan remote remove conancenter >/dev/null 2>&1 || true
conan remote add akl 'http://backend:8080/conan/${L}' --force
conan remote add akv 'http://backend:8080/conan/${V}' --force
conan remote login akl '${ADMIN}' -p '${ADMIN_PASS}' 2>&1 | tail -1
conan remote login akv '${ADMIN}' -p '${ADMIN_PASS}' 2>&1 | tail -1
conan upload 'dtfsr/1.0' -r akl -c 2>&1 | tail -3")"; rc=$?
[ "$rc" -eq 0 ] || ERR+=" create/upload rc ${rc};"
if [ -n "$ERR" ]; then infra_fail "setup failed:${ERR}" "$out"; end_suite; exit $?; fi
pass

begin_test "CONTROL: conan list \"dtfsr*\" on the Local finds dtfsr/1.0"
got="$(clist akl 'dtfsr*')"
if [ "$got" = "dtfsr/1.0" ]; then pass; else fail "conan list 'dtfsr*' -r akl -> '${got}'"; fi

begin_test "CONTROL: conan list \"other/*\" finds nothing on the Local or the Virtual"
g1="$(clist akl 'other/*')"; g2="$(clist akv 'other/*')"
if [ -z "$g1" ] && [ -z "$g2" ]; then pass; else fail "other/*: Local '${g1}', Virtual '${g2}'"; fi

begin_test "CONTROL: conan list \"dtfsr/2.*\" on the Local does not list dtfsr/1.0"
got="$(clist akl 'dtfsr/2.*')"
if [ -z "$got" ]; then pass; else fail "dtfsr/2.* -r akl -> '${got}'"; fi

begin_test "FIX #6501: conan list \"dtfsr/*\" on the Local finds dtfsr/1.0"
got="$(clist akl 'dtfsr/*')"
if [ "$got" = "dtfsr/1.0" ]; then pass; else fail "#6501: conan list 'dtfsr/*' -r akl -> '${got}'" "$(cat "$WORK"/list-akl-dtfsr__.json 2>/dev/null | head -c 400)"; fi

begin_test "FIX #6501: conan list dtfsr/1.0 on the Local finds it"
got="$(clist akl 'dtfsr/1.0')"
if [ "$got" = "dtfsr/1.0" ]; then pass; else fail "#6501: conan list dtfsr/1.0 -r akl -> '${got}'" "$(cat "$WORK"/list-akl-dtfsr_1_0.json 2>/dev/null | head -c 400)"; fi

begin_test "FIX #6501: conan list \"dtfsr/*\" through the Virtual finds dtfsr/1.0"
got="$(clist akv 'dtfsr/*')"
if [ "$got" = "dtfsr/1.0" ]; then pass; else fail "#6501: conan list 'dtfsr/*' -r akv -> '${got}'" "$(cat "$WORK"/list-akv-dtfsr__.json 2>/dev/null | head -c 400)"; fi

begin_test "FIX #6501: conan list dtfsr/1.0 through the Virtual finds it"
got="$(clist akv 'dtfsr/1.0')"
if [ "$got" = "dtfsr/1.0" ]; then pass; else fail "#6501: conan list dtfsr/1.0 -r akv -> '${got}'" "$(cat "$WORK"/list-akv-dtfsr_1_0.json 2>/dev/null | head -c 400)"; fi

begin_test "FIX #6501: v2 search with the full reference dtfsr/1.0@_/_ answers it"
code="$(curl -s --max-time 30 -o "$WORK/full.json" -w '%{http_code}' -H "Authorization: Bearer $TOK" \
  "$BASE/conan/${L}/v2/conans/search?q=dtfsr%2F1.0%40_%2F_")"
res="$(jqr '.results // [] | join(",")' < "$WORK/full.json")"
if [ "$code" = "200" ] && [ "$res" = "dtfsr/1.0@_/_" ]; then pass; else fail "#6501: search q=dtfsr/1.0@_/_ -> ${code} results '${res}'"; fi

end_suite
