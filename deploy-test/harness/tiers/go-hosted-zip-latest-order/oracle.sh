#!/usr/bin/env bash
# =============================================================================
# tiers/go-hosted-zip-latest-order/oracle.sh: hosted Go publishes are module
# files, @latest and @v/list follow semver (#7409)
# =============================================================================
# run.sh has stood up the `filesystem` profile-set with RATE_LIMIT_ENABLED=false
# and exported BASE_URL, ADMIN_USER, ADMIN_PASS, RUN_ID, JUNIT_OUTPUT_DIR and
# COMMON_SH. See the manifest for the gates.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

SUF="${RUN_ID##*-}-$$"
REPO="go7409-${DTF_SLOT:-x}-${SUF}"
VREPO="go7409-v-${DTF_SLOT:-x}-${SUF}"
MOD="example.com/dtf/order${SUF//[^0-9]/}"
LIST_MOD="${MOD}-list"
PRE_MOD="${MOD}-pre"
BAD_MOD="${MOD}-bad"

# mk_zip MODULE VERSION OUT [ENTRY_PREFIX] [DECLARED]: a module zip whose
# entries sit under ENTRY_PREFIX (default MODULE@VERSION) and whose go.mod
# declares DECLARED (default MODULE)
mk_zip() {
  python3 -I - "$1" "$2" "$3" "${4:-$1@$2}" "${5:-$1}" <<'PY'
import sys, zipfile
mod, ver, out, prefix, declared = sys.argv[1:]
with zipfile.ZipFile(out, "w") as z:
    z.writestr(f"{prefix}/go.mod", f"module {declared}\n\ngo 1.21\n")
    z.writestr(f"{prefix}/x.go", f"package x // {mod}@{ver}\n")
PY
}

# put REPO MODULE LEAF FILE -> HTTP status, body in $WORK/put.out
put() {
  curl -s $CURL_TIMEOUT -o "${WORK}/put.out" -w '%{http_code}' -X PUT \
    -H "$(auth_header)" -H 'Content-Type: application/octet-stream' \
    --data-binary "@$4" "${BASE_URL}/go/$1/$2/@v/$3" 2>/dev/null || echo 000
}
# get REPO PATH OUT -> HTTP status
get() {
  curl -s $CURL_TIMEOUT -o "$3" -w '%{http_code}' -H "$(auth_header)" \
    "${BASE_URL}/go/$1/$2" 2>/dev/null || echo 000
}
# publish MODULE VERSION -> 0 when the .mod and the .zip both answer 201
publish() {
  printf 'module %s\n\ngo 1.21\n' "$1" > "${WORK}/p.mod"
  mk_zip "$1" "$2" "${WORK}/p.zip"
  [ "$(put "$REPO" "$1" "$2.mod" "${WORK}/p.mod")" = 201 ] \
    && [ "$(put "$REPO" "$1" "$2.zip" "${WORK}/p.zip")" = 201 ]
}
# latest REPO MODULE -> "<status> <Version>"
latest() {
  local c
  c="$(get "$1" "$2/@latest" "${WORK}/latest")"
  echo "$c $(jq -r '.Version // "-"' "${WORK}/latest" 2>/dev/null || echo -)"
}

begin_suite "go-hosted-zip-latest-order-7409"

auth_admin

begin_test "SETUP: a hosted Go repository and a Virtual over it"
create_repo "$REPO" go local >/dev/null 2>&1
create_repo "$VREPO" go virtual >/dev/null 2>&1
api_post "/api/v1/repositories/${VREPO}/members" "{\"member_key\":\"${REPO}\"}" >/dev/null 2>&1
MEMBERS="$(curl -s $CURL_TIMEOUT -H "$(auth_header)" "${BASE_URL}/api/v1/repositories/${VREPO}/members" 2>/dev/null)"
if command -v python3 >/dev/null 2>&1 && printf '%s' "$MEMBERS" | grep -q "$REPO"; then
  pass
else
  infra_fail "setup failed: python3 $(command -v python3 || echo missing), members: $(printf '%s' "$MEMBERS" | head -c 300)"
  end_suite
fi

begin_test "FIX #7409: a .zip PUT that is not a module zip answers 400 and nothing is served"
printf 'this is not a zip' > "${WORK}/notzip"
mk_zip "$BAD_MOD" v1.9.9 "${WORK}/stray.zip" "other@v1.9.9"
mk_zip "$BAD_MOD" v1.9.9 "${WORK}/othermod.zip" "" "example.com/other"
BAD=""
for f in notzip stray.zip othermod.zip; do
  c="$(put "$REPO" "$BAD_MOD" v1.9.9.zip "${WORK}/$f")"
  g="$(get "$REPO" "${BAD_MOD}/@v/v1.9.9.zip" "${WORK}/got")"
  [ "$c" = 400 ] && [ "$g" = 404 ] || BAD="${BAD}${f}: PUT ${c} $(head -c 150 "${WORK}/put.out"), GET ${g}; "
done
if [ -z "$BAD" ]; then pass; else fail "want 400 and a 404 download for each" "$BAD"; fi

begin_test "FIX #7409: a .mod PUT naming another module answers 400"
printf 'module example.com/other\n\ngo 1.21\n' > "${WORK}/other.mod"
c="$(put "$REPO" "$BAD_MOD" v1.9.9.mod "${WORK}/other.mod")"
if [ "$c" = 400 ]; then pass; else fail "PUT answered ${c}, want 400" "$(head -c 300 "${WORK}/put.out")"; fi

begin_test "CONTROL: a module zip publishes (201) and downloads byte for byte"
mk_zip "$MOD" v1.20.0 "${WORK}/good.zip"
printf 'module %s\n\ngo 1.21\n' "$MOD" > "${WORK}/good.mod"
cz="$(put "$REPO" "$MOD" v1.20.0.zip "${WORK}/good.zip")"
cm="$(put "$REPO" "$MOD" v1.20.0.mod "${WORK}/good.mod")"
g="$(get "$REPO" "${MOD}/@v/v1.20.0.zip" "${WORK}/got")"
if [ "$cz:$cm:$g" = "201:201:200" ] && cmp -s "${WORK}/got" "${WORK}/good.zip"; then pass
else fail "zip ${cz}, mod ${cm}, GET ${g}" "$(head -c 300 "${WORK}/put.out")"; end_suite; fi

begin_test "FIX #7409: after v1.20.0 then v1.3.0, @latest is v1.20.0"
publish "$MOD" v1.3.0 || { fail "publish v1.3.0: $(head -c 200 "${WORK}/put.out")"; end_suite; }
got="$(latest "$REPO" "$MOD")"
if [ "$got" = "200 v1.20.0" ]; then pass; else fail "@latest answered '${got}', want '200 v1.20.0'"; fi

begin_test "FIX #7409: after v1.40.0-beta.1, @latest is still v1.20.0"
publish "$MOD" v1.40.0-beta.1 || { fail "publish v1.40.0-beta.1: $(head -c 200 "${WORK}/put.out")"; end_suite; }
got="$(latest "$REPO" "$MOD")"
if [ "$got" = "200 v1.20.0" ]; then pass; else fail "@latest answered '${got}', want '200 v1.20.0'"; fi

begin_test "FIX #7409: a Virtual over the hosted repository answers @latest v1.20.0"
got="$(latest "$VREPO" "$MOD")"
if [ "$got" = "200 v1.20.0" ]; then pass; else fail "@latest answered '${got}', want '200 v1.20.0'"; fi

begin_test "FIX #7409: @v/list of v1.2.0, v1.10.0 and v1.9.0 is in semver order"
for v in v1.2.0 v1.10.0 v1.9.0; do publish "$LIST_MOD" "$v"; done
c="$(get "$REPO" "${LIST_MOD}/@v/list" "${WORK}/list")"
got="$(tr '\n' ' ' < "${WORK}/list" | sed 's/ *$//')"
if [ "$c" = 200 ] && [ "$got" = "v1.2.0 v1.9.0 v1.10.0" ]; then pass
else fail "@v/list answered ${c} '${got}', want 'v1.2.0 v1.9.0 v1.10.0'"; fi

begin_test "CONTROL: with only prereleases, @latest is the highest"
publish "$PRE_MOD" v1.0.0-alpha && publish "$PRE_MOD" v1.0.0-beta || { fail "publish: $(head -c 200 "${WORK}/put.out")"; end_suite; }
got="$(latest "$REPO" "$PRE_MOD")"
if [ "$got" = "200 v1.0.0-beta" ]; then pass; else fail "@latest answered '${got}', want '200 v1.0.0-beta'"; fi

end_suite
