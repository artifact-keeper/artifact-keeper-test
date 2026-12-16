#!/usr/bin/env bash
# =============================================================================
# tiers/nuget-terraform-age-policy-listing/oracle.sh  (artifact-keeper#7232, #7236)
#   The Package Age Policy holds a NuGet or Terraform Remote's package files,
#   never the listings a client resolves versions from. See the manifest for
#   the gates.
#
# run.sh exported BASE_URL, ADMIN_PASS, RUN_ID, DTF_SLOT, COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${DTF_SLOT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"

begin_suite "nuget-terraform-age-policy-listing-7232"
auth_admin
setup_workdir

SUF="${DTF_SLOT}x${RUN_ID##*-}"
R_NUGET="dtf-nuhold-${SUF}"; R_TF="dtf-tfhold-${SUF}"
MOCK="ak-dtf${DTF_SLOT}-mock-agepolicy"
NU="/nuget/${R_NUGET}/v3"
MIRROR="/terraform/${R_TF}/registry.terraform.io/dtfage/agep"

cleanup_repos() {
  local r
  for r in "$R_NUGET" "$R_TF"; do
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
mk_held() { # key format upstream
  local payload c
  payload=$(jq -n --arg k "$1" --arg f "$2" --arg u "$3" \
    '{key:$k, name:$k, format:$f, repo_type:"remote", is_public:true, upstream_url:$u}')
  c=$(api POST /api/v1/repositories "$payload"); case "$c" in 2??) ;; *) echo "create:${c}"; return;; esac
  c=$(api PATCH "/api/v1/repositories/$1" '{"quarantine_enabled":true,"quarantine_duration_minutes":1440}')
  case "$c" in 2??) ;; *) echo "policy:${c}:$(head -c 120 "${WORK_DIR}/api.out")";; esac
}
get() { # PATH OUT -> http code
  curl -s -o "$2" -w '%{http_code}' --max-time 40 -H "$(auth_header)" "${BASE_URL}$1" 2>/dev/null || echo 000
}
held() { case "$1" in 409|451) return 0;; *) return 1;; esac; }
body() { head -c 600 "$1" 2>/dev/null; }

# =============================================================================
begin_test "setup: a NuGet Remote and a Terraform Remote, both with a 1440 min hold"
e1="$(mk_held "$R_NUGET" nuget "http://mock-agepolicy/v3/index.json")"
e2="$(mk_held "$R_TF" terraform "http://mock-agepolicy/")"
SETUP_ERR="${e1:+ nuget-${e1}}${e2:+ tf-${e2}}"
TF_SHA="$(docker exec "$MOCK" python3 -c "import json,urllib.request; print(json.load(urllib.request.urlopen('http://127.0.0.1/v1/providers/dtfage/agep/1.0.0/download/linux/amd64'))['shasum'])" 2>/dev/null || true)"
[ "${#TF_SHA}" = 64 ] || SETUP_ERR="${SETUP_ERR} mock-shasum"
if [ -n "$SETUP_ERR" ]; then infra_fail "setup failed:${SETUP_ERR}"; end_suite; fi
pass

# =============================================================================
# NuGet. The listings come first: once a version is cached, the flat-container
# list answers from the database too. Every call discovers the flat container
# and registration base from the upstream service index, also dated now.
F="${WORK_DIR}/nu-flat.json"; st=$(get "${NU}/flatcontainer/agepkg/index.json" "$F")
v="$(jq -r '.versions | join(" ")' "$F" 2>/dev/null || true)"
begin_test "FIX #7232: the flat-container version list answers 200 with 1.0.0 and 2.0.0"
if [ "$st" = "200" ] && [ "$v" = "1.0.0 2.0.0" ]; then pass
else fail "HTTP ${st}, versions: ${v}" "$(body "$F")"; fi

F="${WORK_DIR}/nu-reg.json"; st=$(get "${NU}/registration/agepkg/index.json" "$F")
F2="${WORK_DIR}/nu-page.json"; st2=$(get "${NU}/registration/agepkg/page/1.0.0/2.0.0.json" "$F2")
begin_test "FIX #7232: the registration index and its page answer 200"
if [ "$st" = "200" ] && [ "$st2" = "200" ] && grep -q '"1.0.0"' "$F2"; then pass
else fail "index HTTP ${st}, page HTTP ${st2}" "$(body "$F") | $(body "$F2")"; fi

F="${WORK_DIR}/old.nupkg"; st=$(get "${NU}/flatcontainer/agepkg/1.0.0/agepkg.1.0.0.nupkg" "$F")
begin_test "FIX #7232: the 400 day old agepkg 1.0.0 .nupkg downloads"
if [ "$st" = "200" ] && grep -aq 'agepkg.nuspec' "$F"; then pass
else fail "HTTP ${st}" "$(body "$F")"; fi

F="${WORK_DIR}/young.nupkg"; st=$(get "${NU}/flatcontainer/agepkg/2.0.0/agepkg.2.0.0.nupkg" "$F")
begin_test "CONTROL: the hour old agepkg 2.0.0 .nupkg stays held"
if held "$st"; then pass
else fail "HTTP ${st} (want 409 or 451)" "$(body "$F")"; fi

# =============================================================================
# Terraform network mirror.
F="${WORK_DIR}/tf-index.json"; st=$(get "${MIRROR}/index.json" "$F")
v="$(jq -r '.versions | keys | join(" ")' "$F" 2>/dev/null || true)"
begin_test "FIX #7232: the mirror index.json answers 200 with 1.0.0 and 2.0.0"
if [ "$st" = "200" ] && [ "$v" = "1.0.0 2.0.0" ]; then pass
else fail "HTTP ${st}, versions: ${v}" "$(body "$F")"; fi

F="${WORK_DIR}/tf-1.0.0.json"; st=$(get "${MIRROR}/1.0.0.json" "$F")
h="$(jq -r '.archives.linux_amd64.hashes[]?' "$F" 2>/dev/null || true)"
begin_test "FIX #7232: the mirror 1.0.0.json answers 200 with the download document's hash"
if [ "$st" = "200" ] && [ "$h" = "zh:${TF_SHA}" ]; then pass
else fail "HTTP ${st}, hashes: ${h:-none} (want zh:${TF_SHA})" "$(body "$F")"; fi

F="${WORK_DIR}/old.zip"; st=$(get "${MIRROR}/1.0.0/download/linux/amd64" "$F")
got=""; [ "$st" = "200" ] && got="$(sha256sum "$F" | cut -d' ' -f1)"
begin_test "FIX #7232: the 400 day old 1.0.0 provider archive downloads through the mirror"
if [ "$st" = "200" ] && [ "$got" = "$TF_SHA" ]; then pass
else fail "HTTP ${st}, sha256 ${got:-none} (want ${TF_SHA})" "$(body "$F")"; fi

F="${WORK_DIR}/tf-mod.json"; st=$(get "/terraform/${R_TF}/v1/modules/dtfage/agem/aws/versions" "$F")
begin_test "FIX #7232: a module's versions list answers 200"
if [ "$st" = "200" ] && grep -q '1.0.0' "$F"; then pass
else fail "HTTP ${st}" "$(body "$F")"; fi

F="${WORK_DIR}/young.zip"; st=$(get "${MIRROR}/2.0.0/download/linux/amd64" "$F")
begin_test "CONTROL: the hour old 2.0.0 provider archive stays held"
if held "$st"; then pass
else fail "HTTP ${st} (want 409 or 451)" "$(body "$F")"; fi

# Registry protocol route (#7236): the package document points at the Remote's
# own archive route, so the archive carries its own hold, not the document.
REG="/terraform/${R_TF}/v1/providers/dtfage/agep"
F="${WORK_DIR}/tf-registry.json"; st=$(get "${REG}/1.0.0/download/linux/amd64" "$F")
url="$(jq -r '.download_url // empty' "$F" 2>/dev/null || true)"
sha="$(jq -r '.shasum // empty' "$F" 2>/dev/null || true)"
begin_test "FIX #7236: the registry route's 1.0.0 document answers 200 with a local download_url"
if [ "$st" = "200" ] && case "$url" in "/terraform/${R_TF}/"*) true;; *) false;; esac && [ "$sha" = "$TF_SHA" ]; then pass
else fail "HTTP ${st}, download_url ${url:-none}, shasum ${sha:-none}" "$(body "$F")"; fi

F="${WORK_DIR}/reg-old.zip"; st=000; got=""
[ -n "$url" ] && st=$(get "$url" "$F") && [ "$st" = "200" ] && got="$(sha256sum "$F" | cut -d' ' -f1)"
begin_test "FIX #7236: that download_url serves the 1.0.0 archive with the upstream bytes"
if [ "$st" = "200" ] && [ "$got" = "$TF_SHA" ]; then pass
else fail "HTTP ${st}, sha256 ${got:-none} (want ${TF_SHA})" "$(body "$F")"; fi

F="${WORK_DIR}/tf-registry-young.json"; st=$(get "${REG}/2.0.0/download/linux/amd64" "$F")
url="$(jq -r '.download_url // empty' "$F" 2>/dev/null || true)"
F2="${WORK_DIR}/reg-young.zip"; st2=000; [ -n "$url" ] && st2=$(get "$url" "$F2")
begin_test "FIX #7236: the 2.0.0 document answers 200 and the archive it points at stays held"
if [ "$st" = "200" ] && held "$st2"; then pass
else fail "document HTTP ${st}, archive HTTP ${st2} (want 200 then 409 or 451)" "$(body "$F") | $(body "$F2")"; fi

end_suite
