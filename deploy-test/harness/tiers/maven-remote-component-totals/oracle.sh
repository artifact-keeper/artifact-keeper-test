#!/usr/bin/env bash
# =============================================================================
# tiers/maven-remote-component-totals/oracle.sh: a Maven Remote's grouped
# listing totals each version from its cached files, and a Virtual over it
# lists that version (artifact-keeper#7349, artifact-keeper-web#1327)
# =============================================================================
# run.sh has stood up `filesystem + upstreams.mock-maven-agegate +
# client.maven`: the backend, `mock-maven` (the age-gate tier's canned
# upstream) and a Maven 3.9 client container. run.sh exported BASE_URL,
# ADMIN_USER, ADMIN_PASS, RUN_ID, DTF_SLOT, COMMON_SH.
# See the manifest for the gates.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${DTF_SLOT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
# common.sh turns on errexit; every probe below is an assignment or a test.

begin_suite "maven-remote-component-totals-7349"
auth_admin
setup_workdir

SUF="${DTF_SLOT}x${RUN_ID##*-}"
REPO="dtf-mvn-totals-${SUF}"
VREPO="dtf-mvn-totals-v-${SUF}"
MOCK="ak-dtf${DTF_SLOT}-mock-maven"
CLIENT="ak-dtf${DTF_SLOT}-client-maven"
UPSTREAM="http://mock-maven/"
GAV_DIR="com/example/agegate/widget/1.0.0/"
ARTIFACT="com.example.agegate:widget:1.0.0"
MVN_WS="/tmp/dtf-mvn-totals"

cleanup_repos() {
  api_delete "/api/v1/repositories/${VREPO}" >/dev/null 2>&1 || true
  api_delete "/api/v1/repositories/${REPO}" >/dev/null 2>&1 || true
}
add_exit_handler "cleanup_repos"

api_call() { # METHOD PATH [BODY] -> API_STATUS + API_BODY
  local method="$1" path="$2" body="${3:-}" tmp="${WORK_DIR}/api.$$"
  if [ -n "$body" ]; then
    API_STATUS=$(curl -s -o "$tmp" -w '%{http_code}' --max-time 30 -X "$method" \
      -H "$(auth_header)" -H 'Content-Type: application/json' -d "$body" "${BASE_URL}${path}" 2>/dev/null) || API_STATUS=000
  else
    API_STATUS=$(curl -s -o "$tmp" -w '%{http_code}' --max-time 30 -X "$method" \
      -H "$(auth_header)" "${BASE_URL}${path}" 2>/dev/null) || API_STATUS=000
  fi
  API_BODY="$(cat "$tmp" 2>/dev/null || true)"; rm -f "$tmp"
}
in_client() { docker exec "$CLIENT" sh -c "$1"; }
mock_jar_len() {
  docker exec "$MOCK" python3 -c \
    "import urllib.request; print(len(urllib.request.urlopen('http://127.0.0.1/${GAV_DIR}widget-1.0.0.jar').read()))" 2>/dev/null || echo 0
}

# The flat listing's files directly under the GAV directory, one JSON array.
flat_files() {
  api_call GET "/api/v1/repositories/${REPO}/artifacts?path_prefix=${GAV_DIR}&per_page=100"
  printf '%s' "$API_BODY" | jq -c --arg d "$GAV_DIR" \
    '[.items[]? | select((.path | ltrimstr("/") | startswith($d)) and ((.path | ltrimstr("/") | ltrimstr($d)) | contains("/") | not))]' \
    2>/dev/null || echo '[]'
}

# ---------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------
begin_test "Setup: create a REMOTE maven repo over the mock and a VIRTUAL over it"
if create_repo "$REPO" maven remote "$UPSTREAM" && create_repo "$VREPO" maven virtual; then
  api_call POST "/api/v1/repositories/${VREPO}/members" "{\"member_key\":\"${REPO}\",\"priority\":1}"
  if [ "$API_STATUS" -ge 200 ] 2>/dev/null && [ "$API_STATUS" -lt 300 ] 2>/dev/null; then pass
  else fail "virtual member add HTTP ${API_STATUS}" "${API_BODY:0:300}"; end_suite; fi
else
  fail "repository create failed"; end_suite
fi

begin_test "Setup: write a Maven settings.xml for the Remote in the client"
# Maven 3.8.1+ blocks plain-HTTP repositories with its built-in mirror; our
# mirror for the `dtf` id evaluates first and unblocks the cluster-internal
# backend (as in the format-conformance maven plugin).
if in_client "mkdir -p '${MVN_WS}/m2' && cat > '${MVN_WS}/settings.xml' <<EOF
<settings xmlns=\"http://maven.apache.org/SETTINGS/1.0.0\">
  <localRepository>${MVN_WS}/m2</localRepository>
  <mirrors>
    <mirror>
      <id>dtf-allow-http</id>
      <url>http://backend:8080/maven/${REPO}</url>
      <mirrorOf>dtf</mirrorOf>
      <blocked>false</blocked>
    </mirror>
  </mirrors>
  <servers>
    <server><id>dtf</id><username>${ADMIN_USER}</username><password>${ADMIN_PASS}</password></server>
    <server><id>dtf-allow-http</id><username>${ADMIN_USER}</username><password>${ADMIN_PASS}</password></server>
  </servers>
</settings>
EOF"; then pass
else fail "could not write settings.xml in ${CLIENT}"; end_suite; fi

# ---------------------------------------------------------------------------
# Two real resolutions through the Remote. The widget is wiped from the local
# repository in between so the second one downloads the jar and POM again;
# the dependency plugin itself stays cached.
# ---------------------------------------------------------------------------
for n in 1 2; do
  begin_test "Setup: mvn dependency:get ${ARTIFACT} through the Remote (pull ${n})"
  out="$(in_client "rm -rf '${MVN_WS}/m2/com/example/agegate' && mvn -B -q --settings '${MVN_WS}/settings.xml' dependency:get \
    -DremoteRepositories='dtf::default::http://backend:8080/maven/${REPO}' \
    -Dartifact='${ARTIFACT}' -Dtransitive=false 2>&1 \
    && test -s '${MVN_WS}/m2/${GAV_DIR}widget-1.0.0.jar' && test -s '${MVN_WS}/m2/${GAV_DIR}widget-1.0.0.pom'" 2>&1)" && rc=0 || rc=$?
  if [ "$rc" -eq 0 ]; then pass
  else fail "mvn dependency:get failed (pull ${n})" "${out:0:1500}"; end_suite; fi
done

# Download events are recorded off the request path; wait until the flat
# listing shows both pulls of the jar (up to 30 s).
FLAT='[]'
for _ in $(seq 1 30); do
  FLAT="$(flat_files)"
  jar_dl="$(printf '%s' "$FLAT" | jq -r '[.[] | select(.path | endswith("widget-1.0.0.jar")) | .download_count][0] // 0' 2>/dev/null || echo 0)"
  [ "${jar_dl:-0}" -ge 2 ] 2>/dev/null && break
  sleep 1
done
FLAT_SIZE="$(printf '%s' "$FLAT" | jq '[.[].size_bytes] | add // 0' 2>/dev/null || echo 0)"
FLAT_DL="$(printf '%s' "$FLAT" | jq '[.[].download_count] | add // 0' 2>/dev/null || echo 0)"
FLAT_N="$(printf '%s' "$FLAT" | jq 'length' 2>/dev/null || echo 0)"
FLAT_NAMES="$(printf '%s' "$FLAT" | jq -r '[.[].path | split("/") | last] | sort | join(" ")' 2>/dev/null || true)"
echo "  flat listing under ${GAV_DIR}: ${FLAT_N} files [${FLAT_NAMES}], ${FLAT_SIZE} bytes, ${FLAT_DL} downloads"

# ---------------------------------------------------------------------------
# Controls: the flat listing carries the real per-file numbers on any image
# ---------------------------------------------------------------------------
begin_test "CONTROL: the flat listing holds the jar and the POM, the jar at the mock's length and pulled at least twice"
jar_size="$(printf '%s' "$FLAT" | jq -r '[.[] | select(.path | endswith("widget-1.0.0.jar")) | .size_bytes][0] // 0' 2>/dev/null || echo 0)"
want_len="$(mock_jar_len)"
if printf ' %s ' "$FLAT_NAMES" | grep -qF ' widget-1.0.0.jar ' && printf ' %s ' "$FLAT_NAMES" | grep -qF ' widget-1.0.0.pom ' \
   && [ "$jar_size" = "$want_len" ] && [ "${jar_dl:-0}" -ge 2 ] 2>/dev/null; then pass
else fail "flat listing: files [${FLAT_NAMES}], jar ${jar_size} bytes (mock ${want_len}), jar downloads ${jar_dl:-0}" "${FLAT:0:1500}"; fi

# ---------------------------------------------------------------------------
# The grouped listings
# ---------------------------------------------------------------------------
check_component() { # LABEL REPO
  local label="$1" repo="$2" c size dl files
  # Called in this shell, not a subshell, so API_STATUS stays visible.
  api_call GET "/api/v1/repositories/${repo}/artifacts?group_by=maven_component&per_page=100"
  c="$(printf '%s' "$API_BODY" | jq -c \
    '[.components[]? | select(.group_id == "com.example.agegate" and .artifact_id == "widget" and .version == "1.0.0")][0]' \
    2>/dev/null || echo null)"
  size="$(printf '%s' "$c" | jq -r '.size_bytes // "none"' 2>/dev/null || echo none)"
  dl="$(printf '%s' "$c" | jq -r '.download_count // "none"' 2>/dev/null || echo none)"
  files="$(printf '%s' "$c" | jq -r '(.artifact_files // []) | sort | join(" ")' 2>/dev/null || true)"
  echo "  ${label} grouped widget:1.0.0: ${size} bytes, ${dl} downloads, files [${files}] (HTTP ${API_STATUS})"
  if [ "$API_STATUS" = "200" ] && [ "$c" != "null" ] && [ "$size" = "$FLAT_SIZE" ] && [ "$dl" = "$FLAT_DL" ] \
     && [ "$files" = "$FLAT_NAMES" ] && [ "$FLAT_DL" -ge 2 ] 2>/dev/null; then
    pass
  else
    fail "#7349: ${label} grouped widget:1.0.0 reads ${size} bytes / ${dl} downloads / [${files}], the files sum to ${FLAT_SIZE} / ${FLAT_DL} / [${FLAT_NAMES}]" \
      "${API_BODY:0:1500}"
  fi
}

begin_test "FIX #7349: the Remote's grouped widget:1.0.0 totals its files' sizes and download counts"
check_component "Remote" "$REPO"

begin_test "FIX #7349: the Virtual over the Remote lists widget:1.0.0 with the same totals and files"
check_component "Virtual" "$VREPO"

end_suite
