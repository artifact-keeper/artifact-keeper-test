#!/usr/bin/env bash
# =============================================================================
# tiers/conda-encoded-slash/oracle.sh  (artifact-keeper#7253)
#   An encoded slash in a Conda subdir or file name is a 400, not a fetch of
#   another upstream path. See the manifest for the gates.
#
# run.sh exported BASE_URL, ADMIN_PASS, RUN_ID, DTF_SLOT, TRIVY_PORT
# (mock-files control port), COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${DTF_SLOT:?}"; : "${RUN_ID:?}"; : "${TRIVY_PORT:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
set +e

begin_suite "conda-encoded-slash-7253"
auth_admin
setup_workdir

SUF="${DTF_SLOT}x${RUN_ID##*-}"
R_REM="dtf-condaslash-${SUF}"; R_VIRT="dtf-condaslashv-${SUF}"
MOCK="http://127.0.0.1:${TRIVY_PORT}"
UP="http://172.16.${DTF_SLOT}.76/conda${SUF}"
HEX=$(printf 'a%.0s' $(seq 64))
SHARD="noarch/shards/${HEX}.msgpack.zst"
PKG="noarch/dtfslash-1.0-0.tar.bz2"

cleanup() {
  local r
  for r in "$R_VIRT" "$R_REM"; do
    api_delete "/api/v1/repositories/${r}" >/dev/null 2>&1 || true
  done
}
add_exit_handler "cleanup"

# api METHOD PATH [BODY] -> http code, body in $WORK_DIR/api.out
api() {
  curl -s -o "${WORK_DIR}/api.out" -w '%{http_code}' --max-time 30 -X "$1" \
    -H "$(auth_header)" -H 'Content-Type: application/json' ${3:+-d "$3"} \
    "${BASE_URL}$2" 2>/dev/null || echo 000
}
get() { # PATH OUT -> http code
  curl -s -o "$2" -w '%{http_code}' --max-time 40 -H "$(auth_header)" "${BASE_URL}$1" 2>/dev/null || echo 000
}
mock_put() { # path file -> http code
  curl -s --max-time 10 -o /dev/null -w '%{http_code}' -X PUT --data-binary "@$2" "${MOCK}/__file?path=$1" 2>/dev/null || echo 000
}
body() { head -c 400 "$1" 2>/dev/null | tr -d '\0'; }

# =============================================================================
begin_test "setup: a file at a shard path and a package on the mock, a Conda Remote and a Virtual over it"
printf 'not the shard %s\n' "$HEX" > "${WORK_DIR}/shard"
head -c 512 /dev/urandom > "${WORK_DIR}/pkg"
ERR=""
[ "$(mock_put "/conda${SUF}/${SHARD}" "${WORK_DIR}/shard")" = 200 ] || ERR="${ERR} mock-shard"
[ "$(mock_put "/conda${SUF}/${PKG}" "${WORK_DIR}/pkg")" = 200 ] || ERR="${ERR} mock-pkg"
c=$(api POST /api/v1/repositories "$(jq -n --arg k "$R_REM" --arg u "$UP" \
  '{key:$k, name:$k, format:"conda", repo_type:"remote", is_public:true, upstream_url:$u}')")
case "$c" in 2??) ;; *) ERR="${ERR} remote:${c}";; esac
c=$(api POST /api/v1/repositories "$(jq -n --arg k "$R_VIRT" \
  '{key:$k, name:$k, format:"conda", repo_type:"virtual", is_public:true}')")
case "$c" in 2??) ;; *) ERR="${ERR} virtual:${c}";; esac
c=$(api POST "/api/v1/repositories/${R_VIRT}/members" "$(jq -nc --arg k "$R_REM" '{member_key:$k,priority:1}')")
case "$c" in 2??) ;; *) ERR="${ERR} member:${c}";; esac
if [ -n "$ERR" ]; then infra_fail "setup failed:${ERR}"; end_suite; fi
pass

# =============================================================================
F="${WORK_DIR}/r.out"; st=$(get "/conda/${R_REM}/noarch/shards%2F${HEX}.msgpack.zst" "$F")
begin_test "FIX #7253: noarch/shards%2F<hex>.msgpack.zst answers 400 on the Remote"
if [ "$st" = "400" ]; then pass
else fail "HTTP ${st} (want 400)" "$(body "$F")"; fi

F="${WORK_DIR}/v.out"; st=$(get "/conda/${R_VIRT}/noarch/shards%2F${HEX}.msgpack.zst" "$F")
begin_test "FIX #7253: noarch/shards%2F<hex>.msgpack.zst answers 400 through the Virtual"
if [ "$st" = "400" ]; then pass
else fail "HTTP ${st} (want 400)" "$(body "$F")"; fi

F="${WORK_DIR}/pkg.got"; st=$(get "/conda/${R_REM}/${PKG}" "$F")
begin_test "CONTROL: a package with a plain subdir and file name answers 200 with the upstream bytes"
if [ "$st" = "200" ] && cmp -s "$F" "${WORK_DIR}/pkg"; then pass
else fail "HTTP ${st}" "$(body "$F")"; fi

end_suite
