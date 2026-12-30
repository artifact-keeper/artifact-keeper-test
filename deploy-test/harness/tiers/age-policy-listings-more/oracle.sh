#!/usr/bin/env bash
# =============================================================================
# tiers/age-policy-listings-more/oracle.sh  (artifact-keeper#7237)
#   The Package Age Policy does not hold the Go, Composer, CRAN and Hex
#   listings of a Remote, and still holds a package file. See the manifest.
#
# run.sh exported BASE_URL, ADMIN_PASS, RUN_ID, DTF_SLOT, TRIVY_PORT
# (mock-files control port), COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${DTF_SLOT:?}"; : "${RUN_ID:?}"; : "${TRIVY_PORT:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
set +e

begin_suite "age-policy-listings-more-7237"
auth_admin
setup_workdir

SUF="${DTF_SLOT}x${RUN_ID##*-}"
MOCK="http://127.0.0.1:${TRIVY_PORT}"
UPBASE="http://172.16.${DTF_SLOT}.76"
GOC="ak-dtf${DTF_SLOT}-client-go"
MOD="dtf.example/m"
REPOS=""

cleanup() {
  local r
  for r in $REPOS; do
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

# remote FORMAT KEY PREFIX -> appends to ERR, a public Remote with a 1440 min hold
remote() {
  local c
  REPOS="${REPOS} $2"
  c=$(api POST /api/v1/repositories "$(jq -n --arg k "$2" --arg f "$1" --arg u "${UPBASE}/$3" \
    '{key:$k, name:$k, format:$f, repo_type:"remote", is_public:true, upstream_url:$u}')")
  case "$c" in 2??) ;; *) ERR="${ERR} $1-remote:${c}"; return;; esac
  c=$(api PATCH "/api/v1/repositories/$2" '{"quarantine_enabled":true,"quarantine_duration_minutes":1440}')
  case "$c" in 2??) ;; *) ERR="${ERR} $1-policy:${c}:$(head -c 120 "${WORK_DIR}/api.out")";; esac
}

R_GO="dtf-aplgo-${SUF}"; R_COMP="dtf-aplcomp-${SUF}"; R_CRAN="dtf-aplcran-${SUF}"; R_HEX="dtf-aplhex-${SUF}"

# =============================================================================
begin_test "setup: Go, Composer, CRAN and Hex listings and a module zip on the mock, a Remote of each with a 1440 min hold"
W="$WORK_DIR"
printf 'v1.0.0\nv1.1.0\n' > "$W/list"
printf '{"Version":"v1.1.0","Time":"2026-12-17T00:00:00Z"}' > "$W/latest"
printf 'young zip' > "$W/zip"
printf '{"packages":{"acme/lib":[{"name":"acme/lib","version":"1.1.0","dist":{"type":"zip","url":"%s/dist/acme/lib.zip"}}]},"minified":"composer/2.0"}' "${UPBASE}/comp${SUF}" > "$W/p2"
printf 'Package: dtfpkg\nVersion: 1.1.0\nNeedsCompilation: no\n\n' > "$W/PACKAGES"
printf 'hex names index' > "$W/names"
ERR=""
for pair in "go${SUF}/${MOD}/@v/list:list" "go${SUF}/${MOD}/@latest:latest" "go${SUF}/${MOD}/@v/v1.1.0.zip:zip" \
            "comp${SUF}/p2/acme/lib.json:p2" "cran${SUF}/src/contrib/PACKAGES:PACKAGES" "hex${SUF}/names:names"; do
  [ "$(mock_put "/${pair%%:*}" "$W/${pair##*:}")" = 200 ] || ERR="${ERR} mock:${pair##*:}"
done
remote go "$R_GO" "go${SUF}"
remote composer "$R_COMP" "comp${SUF}"
remote cran "$R_CRAN" "cran${SUF}"
remote hex "$R_HEX" "hex${SUF}"
if [ -n "$ERR" ]; then infra_fail "setup failed:${ERR}"; end_suite; fi
pass

# =============================================================================
F="$W/list.got"; st=$(get "/go/${R_GO}/${MOD}/@v/list" "$F")
begin_test "FIX #7237: Go @v/list answers 200 with both versions"
if [ "$st" = "200" ] && grep -qx v1.0.0 "$F" && grep -qx v1.1.0 "$F"; then pass
else fail "HTTP ${st} (want 200)" "$(body "$F")"; fi

F="$W/latest.got"; st=$(get "/go/${R_GO}/${MOD}/@latest" "$F")
begin_test "FIX #7237: Go @latest answers 200"
if [ "$st" = "200" ] && grep -q '"v1.1.0"' "$F"; then pass
else fail "HTTP ${st} (want 200)" "$(body "$F")"; fi

begin_test "FIX #7237: a real go list -m -retracted -versions through the Remote lists both versions"
# -retracted: without it go reads the newest version's go.mod for retractions,
# and that young file is held
out=$(docker exec -e GOPROXY="http://backend:8080/go/${R_GO}" -e GOFLAGS=-mod=mod -e GOSUMDB=off -e GONOSUMDB='*' \
  -w /tmp "$GOC" go list -m -retracted -versions "$MOD" 2>&1)
if [ "$out" = "${MOD} v1.0.0 v1.1.0" ]; then pass
else fail "go list -m -retracted -versions" "$(printf '%s' "$out" | head -c 400)"; fi

F="$W/p2.got"; st=$(get "/composer/${R_COMP}/p2/acme/lib.json" "$F")
begin_test "FIX #7237: Composer p2/acme/lib.json answers 200 and names the version"
if [ "$st" = "200" ] && grep -q '1.1.0' "$F"; then pass
else fail "HTTP ${st} (want 200)" "$(body "$F")"; fi

F="$W/PACKAGES.got"; st=$(get "/cran/${R_CRAN}/src/contrib/PACKAGES" "$F")
begin_test "FIX #7237: CRAN src/contrib/PACKAGES answers 200 and lists the package"
if [ "$st" = "200" ] && grep -q '^Package: dtfpkg' "$F"; then pass
else fail "HTTP ${st} (want 200)" "$(body "$F")"; fi

F="$W/names.got"; st=$(get "/hex/${R_HEX}/names" "$F")
begin_test "FIX #7237: Hex names answers 200 with the upstream bytes"
if [ "$st" = "200" ] && cmp -s "$F" "$W/names"; then pass
else fail "HTTP ${st} (want 200)" "$(body "$F")"; fi

F="$W/zip.got"; st=$(get "/go/${R_GO}/${MOD}/@v/v1.1.0.zip" "$F")
begin_test "CONTROL: the module zip, a package file, still answers 409"
if [ "$st" = "409" ]; then pass
else fail "HTTP ${st} (want 409)" "$(body "$F")"; fi

end_suite
