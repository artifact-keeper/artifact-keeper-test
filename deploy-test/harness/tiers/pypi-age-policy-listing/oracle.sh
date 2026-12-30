#!/usr/bin/env bash
# =============================================================================
# tiers/pypi-age-policy-listing/oracle.sh  (artifact-keeper#7177)
#   A PyPI simple index leaves out the files the Package Age Policy holds.
#   See the manifest for the gates.
#
# run.sh exported BASE_URL, ADMIN_PASS, RUN_ID, DTF_SLOT, COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${DTF_SLOT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"

begin_suite "pypi-age-policy-listing-7177"
auth_admin
setup_workdir

PKG="heldpkg"
OLD_WHEEL="heldpkg-1.0.0-py3-none-any.whl"
YOUNG_WHEEL="heldpkg-1.1.0-py3-none-any.whl"
SUF="${DTF_SLOT}x${RUN_ID##*-}"
R_HOLD="dtf-pyhold-${SUF}"; V_HOLD="dtf-pyvhold-${SUF}"; R_FREE="dtf-pyfree-${SUF}"
CLIENT="ak-dtf${DTF_SLOT}-client-pypi"

cleanup_repos() {
  local r
  for r in "$V_HOLD" "$R_HOLD" "$R_FREE"; do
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
mk() { # key repo_type [upstream]
  local payload
  payload=$(jq -n --arg k "$1" --arg t "$2" --arg u "${3:-}" \
    '{key:$k, name:$k, format:"pypi", repo_type:$t, is_public:true}
     + (if $u == "" then {} else {upstream_url:$u} end)')
  api POST /api/v1/repositories "$payload"
}
# index REPO ACCEPT OUT -> http code
index() {
  curl -s -o "$3" -w '%{http_code}' --max-time 40 -H "$(auth_header)" -H "Accept: $2" \
    "${BASE_URL}/pypi/$1/simple/${PKG}/" 2>/dev/null || echo 000
}
download() { # REPO FILE -> http code
  curl -s -o "${WORK_DIR}/dl.bin" -w '%{http_code}' --max-time 40 -H "$(auth_header)" \
    "${BASE_URL}/pypi/$1/simple/${PKG}/$2" 2>/dev/null || echo 000
}
has() { grep -qF "$2" "$1" 2>/dev/null; }

# =============================================================================
begin_test "setup: a PyPI Remote with a 1440 min hold, a Virtual over it, a Remote without"
SETUP_ERR=""
c=$(mk "$R_HOLD" remote "http://mock-pypi/"); case "$c" in 2??) ;; *) SETUP_ERR="${SETUP_ERR} hold:${c}";; esac
c=$(mk "$R_FREE" remote "http://mock-pypi/"); case "$c" in 2??) ;; *) SETUP_ERR="${SETUP_ERR} free:${c}";; esac
c=$(mk "$V_HOLD" virtual); case "$c" in 2??) ;; *) SETUP_ERR="${SETUP_ERR} virtual:${c}";; esac
c=$(api POST "/api/v1/repositories/${V_HOLD}/members" "{\"member_key\":\"${R_HOLD}\",\"priority\":1}")
case "$c" in 2??) ;; *) SETUP_ERR="${SETUP_ERR} member:${c}";; esac
c=$(api PATCH "/api/v1/repositories/${R_HOLD}" '{"quarantine_enabled":true,"quarantine_duration_minutes":1440}')
case "$c" in 2??) ;; *) SETUP_ERR="${SETUP_ERR} policy:${c}:$(head -c 120 "${WORK_DIR}/api.out")";; esac
if ! docker exec "$CLIENT" python3 -m pip --version >/dev/null 2>&1; then SETUP_ERR="${SETUP_ERR} pip-client"; fi
if [ -n "$SETUP_ERR" ]; then infra_fail "setup failed:${SETUP_ERR}"; end_suite; fi
pass

# =============================================================================
HTML="${WORK_DIR}/hold.html"
st=$(index "$R_HOLD" "text/html" "$HTML")
begin_test "CONTROL: the held Remote's HTML index answers 200 and lists ${OLD_WHEEL}"
if [ "$st" = "200" ] && has "$HTML" "$OLD_WHEEL"; then pass
else fail "HTTP ${st}" "$(head -c 800 "$HTML" 2>/dev/null)"; fi

begin_test "FIX #7177: the held Remote's HTML index leaves out ${YOUNG_WHEEL}"
if [ "$st" = "200" ] && ! has "$HTML" "$YOUNG_WHEEL"; then pass
else fail "the hour-old 1.1.0 is listed although its download is held (HTTP ${st})" "$(head -c 800 "$HTML" 2>/dev/null)"; fi

JSON="${WORK_DIR}/hold.json"
st=$(index "$R_HOLD" "application/vnd.pypi.simple.v1+json" "$JSON")
files="$(jq -r '.files[]?.filename' "$JSON" 2>/dev/null || true)"
versions="$(jq -r '.versions[]?' "$JSON" 2>/dev/null | tr '\n' ' ' || true)"
begin_test "FIX #7177: the held Remote's PEP 691 index lists only 1.0.0"
if [ "$st" = "200" ] && [ "$files" = "$OLD_WHEEL" ] && [ "$versions" = "1.0.0 " ]; then pass
else fail "HTTP ${st}, files: $(echo $files), versions: ${versions}" "$(head -c 800 "$JSON" 2>/dev/null)"; fi

VHTML="${WORK_DIR}/virtual.html"
st=$(index "$V_HOLD" "text/html" "$VHTML")
begin_test "FIX #7177: a Virtual over the held Remote leaves out ${YOUNG_WHEEL}"
if [ "$st" = "200" ] && has "$VHTML" "$OLD_WHEEL" && ! has "$VHTML" "$YOUNG_WHEEL"; then pass
else fail "HTTP ${st}" "$(head -c 800 "$VHTML" 2>/dev/null)"; fi

begin_test "FIX #7177: pip download ${PKG} through the held Remote gets 1.0.0"
out="$(docker exec "$CLIENT" sh -c "rm -rf /tmp/${R_HOLD} && python3 -m pip download --no-deps --disable-pip-version-check --no-cache-dir --trusted-host backend --index-url http://backend:8080/pypi/${R_HOLD}/simple/ -d /tmp/${R_HOLD} ${PKG} 2>&1; ls /tmp/${R_HOLD} 2>/dev/null" || true)"
if printf '%s' "$out" | grep -qxF "$OLD_WHEEL"; then pass
else fail "pip did not end with ${OLD_WHEEL}" "$(printf '%s' "$out" | tail -n 15)"; fi

begin_test "CONTROL: ${YOUNG_WHEEL} stays held (409) and ${OLD_WHEEL} downloads (200)"
young=$(download "$R_HOLD" "$YOUNG_WHEEL"); old=$(download "$R_HOLD" "$OLD_WHEEL")
if [ "$young" = "409" ] && [ "$old" = "200" ]; then pass
else fail "1.1.0 HTTP ${young} (want 409), 1.0.0 HTTP ${old} (want 200)"; fi

FREE="${WORK_DIR}/free.html"
st=$(index "$R_FREE" "text/html" "$FREE")
begin_test "CONTROL: a Remote without the hold lists both versions"
if [ "$st" = "200" ] && has "$FREE" "$OLD_WHEEL" && has "$FREE" "$YOUNG_WHEEL"; then pass
else fail "HTTP ${st}" "$(head -c 800 "$FREE" 2>/dev/null)"; fi

end_suite
