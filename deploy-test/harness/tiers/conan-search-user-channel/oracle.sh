#!/usr/bin/env bash
# =============================================================================
# tiers/conan-search-user-channel/oracle.sh (artifact-keeper#7279)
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
L="csu-l-${SUF}"
V="csu-v-${SUF}"
WORK="$(mktemp -d -t dtf-csu-XXXXXX)"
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

begin_suite "conan-search-user-channel (#7279)"

begin_test "setup: Conan 2, a Local with three dtfuc recipes uploaded by the real client, a Virtual over it"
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
out="$(cx 300 "mkdir -p \$CONAN_HOME/profiles && printf '[settings]\\nos=Linux\\narch=x86_64\\n' > \$CONAN_HOME/profiles/default
conan remote remove conancenter >/dev/null 2>&1 || true
conan remote add akl 'http://backend:8080/conan/${L}' --force
conan remote add akv 'http://backend:8080/conan/${V}' --force
conan remote login akl '${ADMIN}' -p '${ADMIN_PASS}' 2>&1 | tail -1
conan remote login akv '${ADMIN}' -p '${ADMIN_PASS}' 2>&1 | tail -1
mkdir -p /work/uc && cat > /work/uc/conanfile.py <<'PY'
from conan import ConanFile

class DtfUc(ConanFile):
    name = 'dtfuc'
PY
cd /work/uc && conan create . --version=1.0 --user=dtfu --channel=stable 2>&1 | tail -1 && conan create . --version=1.1 --user=dtfu 2>&1 | tail -1 && conan create . --version=2.0 --user=other --channel=stable 2>&1 | tail -1
conan upload 'dtfuc/*' -r akl -c 2>&1 | tail -3
conan remove 'dtfuc/*' -c 2>&1 | tail -1")"; rc=$?
[ "$rc" -eq 0 ] || ERR+=" create/upload rc ${rc};"
if [ -n "$ERR" ]; then infra_fail "setup failed:${ERR}" "$out"; end_suite; exit $?; fi
pass

begin_test "CONTROL: conan list \"dtfuc/*@dtfu/stable\" on the Local finds dtfuc/1.0@dtfu/stable"
got="$(clist akl 'dtfuc/*@dtfu/stable')"
if [ "$got" = "dtfuc/1.0@dtfu/stable" ]; then pass; else fail "conan list 'dtfuc/*@dtfu/stable' -r akl -> '${got}'"; fi

begin_test "CONTROL: conan list \"dtfuc/*@nobody\" finds nothing on the Local"
got="$(clist akl 'dtfuc/*@nobody')"
if [ -z "$got" ]; then pass; else fail "dtfuc/*@nobody -r akl -> '${got}'"; fi

begin_test "FIX #7279: conan list \"dtfuc/*@dtfu\" on the Local finds both dtfu recipes, not other's"
got="$(clist akl 'dtfuc/*@dtfu')"
if [ "$got" = "dtfuc/1.0@dtfu/stable,dtfuc/1.1@dtfu" ]; then pass; else fail "#7279: conan list 'dtfuc/*@dtfu' -r akl -> '${got}'"; fi

begin_test "FIX #7279: conan list \"dtfuc/*@dtfu\" through the Virtual finds both dtfu recipes"
got="$(clist akv 'dtfuc/*@dtfu')"
if [ "$got" = "dtfuc/1.0@dtfu/stable,dtfuc/1.1@dtfu" ]; then pass; else fail "#7279: conan list 'dtfuc/*@dtfu' -r akv -> '${got}'"; fi

begin_test "FIX #7279: the version range dtfuc/[>=1.0]@dtfu resolves dtfuc/1.1@dtfu from the Local"
out="$(cx 180 "conan graph info --requires='dtfuc/[>=1.0]@dtfu' -r akl 2>&1")"
got="$(echo "$out" | grep -o 'dtfuc/[0-9.]*@dtfu[a-z/]*' | head -1)"
if [ "$got" = "dtfuc/1.1@dtfu" ]; then pass; else fail "#7279: dtfuc/[>=1.0]@dtfu -r akl -> '${got}'" "$(echo "$out" | tail -4)"; fi

end_suite
