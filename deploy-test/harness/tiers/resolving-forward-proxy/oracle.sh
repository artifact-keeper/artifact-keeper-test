#!/usr/bin/env bash
# =============================================================================
# tiers/resolving-forward-proxy/oracle.sh  (artifact-keeper#7226, #6747)
#   Behind a forward proxy that resolves names the backend cannot, a Remote on
#   such a name fetches through the proxy once the backend PR's setting is on,
#   and nothing that needs no DNS to refuse gets through. See the manifest for
#   the gates.
#
# run.sh exported BASE_URL, ADMIN_PASS, RUN_ID, DTF_SLOT, DTF_DIR, COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${DTF_SLOT:?}"; : "${DTF_DIR:?}"; : "${RUN_ID:?}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# shellcheck source=/dev/null
source "$COMMON_SH"
set +e

begin_suite "resolving-forward-proxy-7226"
auth_admin
setup_workdir

SUF="${DTF_SLOT}x${RUN_ID##*-}"
R_NAME="dtf-rproxy-${SUF}"; R_LIT="dtf-rproxy-lit-${SUF}"
HOST="dtf-upstream.ak-proxy.invalid"
LITERAL="172.16.${DTF_SLOT}.95"
PROXY_CTR="ak-dtf${DTF_SLOT}-resolving-proxy"
MOCK_CTR="ak-dtf${DTF_SLOT}-mock-resolving-upstream"
BACKEND_CTR="ak-dtf${DTF_SLOT}-backend"

cleanup_repos() {
  local r
  for r in "$R_NAME" "$R_LIT"; do
    api_delete "/api/v1/repositories/${r}" >/dev/null 2>&1 || true
  done
}
add_exit_handler "cleanup_repos"

# api METHOD PATH [BODY] -> http code, body in $WORK_DIR/api.out
api() {
  curl -s -o "${WORK_DIR}/api.out" -w '%{http_code}' --max-time 30 -X "$1" \
    -H "$(auth_header)" -H 'Content-Type: application/json' ${3:+-d "$3"} \
    "${BASE_URL}$2" 2>/dev/null || echo 000
}
mk_remote() { # key upstream -> http code
  api POST /api/v1/repositories "$(jq -n --arg k "$1" --arg u "$2" \
    '{key:$k, name:$k, format:"generic", repo_type:"remote", is_public:true, upstream_url:$u}')"
}
get() { # PATH OUT -> http code
  curl -s -o "$2" -w '%{http_code}' --max-time 40 -H "$(auth_header)" "${BASE_URL}$1" 2>/dev/null || echo 000
}
squid_log() { docker exec "$PROXY_CTR" pebble logs squid -n 100000 2>/dev/null | grep -E 'TCP_|NONE_' ; }
mock_log() { docker logs "$MOCK_CTR" 2>&1; }
refusals() { docker logs "$BACKEND_CTR" 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | grep -c 'unresolved'; }
body() { head -c 400 "$1" 2>/dev/null; }

# =============================================================================
begin_test "setup: the backend has no DNS entry for ${HOST}"
SETUP_ERR=""
# The backend image has no shell, ask from a throwaway container on its network
docker run --rm --network "ak-dtf${DTF_SLOT}-net" --entrypoint getent nginx:1.29-alpine hosts "$HOST" >/dev/null 2>&1 \
  && SETUP_ERR="${SETUP_ERR} ${HOST}-resolves-on-the-backend-network"
if [ -n "$SETUP_ERR" ]; then infra_fail "topology broken:${SETUP_ERR}"; end_suite; fi
pass

c_create="$(mk_remote "$R_NAME" "http://${HOST}/files/")"
create_body="$(body "${WORK_DIR}/api.out")"

# =============================================================================
F="${WORK_DIR}/a.txt"; st=$(get "/general/${R_NAME}/a.txt" "$F")
begin_test "FIX #7226: a Remote on a name only the proxy resolves downloads through the proxy"
if [ "$st" = "200" ] && [ "$(cat "$F")" = "dtf-7226 /files/a.txt" ] && squid_log | grep -q "http://${HOST}/files/a.txt"; then pass
else fail "create HTTP ${c_create}, GET HTTP ${st}, backend unresolved refusals: $(refusals)" "get: $(body "$F") | squid: $(squid_log | tail -3) | create: ${create_body:0:150}"; fi

st=$(api POST "/api/v1/repositories/${R_NAME}/test-upstream")
begin_test "FIX #6747: test-upstream answers ok through the proxy"
if [ "$st" = "200" ] && jq -e '.status == "ok"' "${WORK_DIR}/api.out" >/dev/null 2>&1; then pass
else fail "HTTP ${st}" "$(body "${WORK_DIR}/api.out")"; fi

# =============================================================================
c_lit="$(mk_remote "$R_LIT" "http://${LITERAL}/files/")"
st_lit="-"
case "$c_lit" in 2??) st_lit=$(get "/general/${R_LIT}/lit.txt" "${WORK_DIR}/lit.txt") ;; esac
begin_test "CONTROL: a Remote on the upstream's private IP literal is refused and never reaches the proxy"
echo "  literal Remote: create HTTP ${c_lit}, GET HTTP ${st_lit}"
if [ "$st_lit" != "200" ] && ! squid_log | grep -q "http://${LITERAL}/" && ! mock_log | grep -q '/files/lit.txt'; then pass
else fail "create HTTP ${c_lit}, GET HTTP ${st_lit}" "squid: $(squid_log | grep "http://${LITERAL}/" | tail -3)"; fi

F="${WORK_DIR}/hop.txt"; st=$(get "/general/${R_NAME}/hop/b.txt" "$F")
begin_test "CONTROL: a redirect from the proxy-only name to the private literal is not followed"
if [ "$st" != "200" ] && ! squid_log | grep -q "http://${LITERAL}/" && ! mock_log | grep -q 'literal-hop'; then pass
else fail "GET HTTP ${st}" "$(body "$F") | squid: $(squid_log | grep "http://${LITERAL}/" | tail -3)"; fi

# =============================================================================
# Last: the backend recreated with the setting off. Same Remote, a path not
# fetched before, so nothing can come from the cache.
PROFILES=""
# shellcheck source=/dev/null
source "${HERE}/manifest"
COMPOSE_ARGS=(-p "ak-dtf${DTF_SLOT}" -f "${DTF_DIR}/compose.base.yml")
for p in $PROFILES; do COMPOSE_ARGS+=(-f "${DTF_DIR}/profiles/${p}.yml"); done
export DTF_RESOLVING_PROXY_SETTING=false
if ! docker compose "${COMPOSE_ARGS[@]}" up -d --no-deps --force-recreate --wait backend >"${WORK_DIR}/recreate.log" 2>&1; then
  begin_test "CONTROL: with the setting off the proxy-only name is refused as unresolved"
  infra_fail "backend recreate failed: $(tail -3 "${WORK_DIR}/recreate.log")"; end_suite
fi
auth_admin
F="${WORK_DIR}/off.txt"; st=$(get "/general/${R_NAME}/off.txt" "$F")
n="$(refusals)"
begin_test "CONTROL: with the setting off the proxy-only name is refused as unresolved"
if [ "$st" != "200" ] && [ "$n" -gt 0 ] && ! squid_log | grep -q '/files/off.txt'; then pass
else fail "GET HTTP ${st}, backend unresolved refusals: ${n}" "$(body "$F")"; fi

end_suite
