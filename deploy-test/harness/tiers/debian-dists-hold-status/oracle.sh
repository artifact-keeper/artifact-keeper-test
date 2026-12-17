#!/usr/bin/env bash
# =============================================================================
# tiers/debian-dists-hold-status/oracle.sh  (artifact-keeper#7252)
#   A Debian file under dists/ that the Package Age Policy holds answers 409,
#   not 502, on a Remote and through a Virtual. See the manifest for the gates.
#
# run.sh exported BASE_URL, ADMIN_PASS, RUN_ID, DTF_SLOT, TRIVY_PORT
# (mock-files control port), COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${DTF_SLOT:?}"; : "${RUN_ID:?}"; : "${TRIVY_PORT:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
set +e

begin_suite "debian-dists-hold-status-7252"
auth_admin
setup_workdir

SUF="${DTF_SLOT}x${RUN_ID##*-}"
R_REM="dtf-debhold-${SUF}"; R_VIRT="dtf-debholdv-${SUF}"
MOCK="http://127.0.0.1:${TRIVY_PORT}"
UP="http://172.16.${DTF_SLOT}.76/debian${SUF}"
MANIFEST="dists/stable/main/installer-amd64/current/images/MANIFEST"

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
begin_test "setup: an InRelease and an installer MANIFEST on the mock, a Debian Remote with a 1440 min hold and a Virtual over it"
printf 'Origin: dtf\nSuite: stable\nCodename: stable\nComponents: main\n' > "${WORK_DIR}/InRelease"
printf 'netboot/mini.iso  -- netboot image\n' > "${WORK_DIR}/MANIFEST"
ERR=""
[ "$(mock_put "/debian${SUF}/dists/stable/InRelease" "${WORK_DIR}/InRelease")" = 200 ] || ERR="${ERR} mock-inrelease"
[ "$(mock_put "/debian${SUF}/${MANIFEST}" "${WORK_DIR}/MANIFEST")" = 200 ] || ERR="${ERR} mock-manifest"
c=$(api POST /api/v1/repositories "$(jq -n --arg k "$R_REM" --arg u "$UP" \
  '{key:$k, name:$k, format:"debian", repo_type:"remote", is_public:true, upstream_url:$u}')")
case "$c" in 2??) ;; *) ERR="${ERR} remote:${c}";; esac
c=$(api PATCH "/api/v1/repositories/${R_REM}" '{"quarantine_enabled":true,"quarantine_duration_minutes":1440}')
case "$c" in 2??) ;; *) ERR="${ERR} policy:${c}:$(head -c 120 "${WORK_DIR}/api.out")";; esac
c=$(api POST /api/v1/repositories "$(jq -n --arg k "$R_VIRT" \
  '{key:$k, name:$k, format:"debian", repo_type:"virtual", is_public:true}')")
case "$c" in 2??) ;; *) ERR="${ERR} virtual:${c}";; esac
c=$(api POST "/api/v1/repositories/${R_VIRT}/members" "$(jq -nc --arg k "$R_REM" '{member_key:$k,priority:1}')")
case "$c" in 2??) ;; *) ERR="${ERR} member:${c}";; esac
if [ -n "$ERR" ]; then infra_fail "setup failed:${ERR}"; end_suite; fi
pass

# =============================================================================
F="${WORK_DIR}/r.out"; st=$(get "/debian/${R_REM}/${MANIFEST}" "$F")
begin_test "FIX #7252: the held installer MANIFEST answers 409 on the Remote"
if [ "$st" = "409" ]; then pass
else fail "HTTP ${st} (want 409)" "$(body "$F")"; fi

F="${WORK_DIR}/v.out"; st=$(get "/debian/${R_VIRT}/${MANIFEST}" "$F")
begin_test "FIX #7252: the held installer MANIFEST answers 409 through the Virtual"
if [ "$st" = "409" ]; then pass
else fail "HTTP ${st} (want 409)" "$(body "$F")"; fi

F="${WORK_DIR}/InRelease.got"; st=$(get "/debian/${R_REM}/dists/stable/InRelease" "$F")
begin_test "CONTROL: dists/stable/InRelease, an index, answers 200 with the upstream bytes"
if [ "$st" = "200" ] && cmp -s "$F" "${WORK_DIR}/InRelease"; then pass
else fail "HTTP ${st}" "$(body "$F")"; fi

end_suite
