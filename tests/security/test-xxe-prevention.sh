#!/usr/bin/env bash
# test-xxe-prevention.sh - T2-21: XXE payload injection in XML formats
#
# Verifies that XML External Entity (XXE) payloads in Maven POM files are
# rejected or safely processed without resolving entities.
#
# Contract (backend source): the Maven upload handler stores the POM bytes as
# sent and separately parses it for the package catalog. The parser resolves no
# DTD entity, so a POM that uses one keeps its coordinates and loses its
# description. A resolved entity would therefore surface in the package
# description, not in the upload response, and that is what is checked here. A
# plain POM first shows that descriptions do reach the catalog.
#
# The HTTP entity has to point at something that answers the backend. One that
# is refused or answers nothing leaves no description either, which looks the
# same as an entity that was never fetched. The default is the backend's own
# liveness probe, on the port it uses inside its container in both the Helm
# deploy and the compose harness. Set XXE_HTTP_ENTITY_URL where that differs.

source "$(dirname "$0")/../lib/common.sh"

begin_suite "xxe-prevention"
auth_admin
setup_workdir

MAVEN_REPO="sec-xxe-maven-${RUN_ID}"
XXE_HTTP_ENTITY_URL="${XXE_HTTP_ENTITY_URL:-http://127.0.0.1:8080/livez}"

cleanup_repo() {
  api_delete "/api/v1/repositories/${MAVEN_REPO}" >/dev/null 2>&1 || true
}
add_exit_handler cleanup_repo

# write_pom ARTIFACT_ID DESCRIPTION DOCTYPE: writes ${WORK_DIR}/ARTIFACT_ID.pom
write_pom() {
  cat > "${WORK_DIR}/$1.pom" <<XMLEOF
<?xml version="1.0" encoding="UTF-8"?>
$3
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.evil.xxe</groupId>
  <artifactId>$1</artifactId>
  <version>1.0.0</version>
  <description>$2</description>
</project>
XMLEOF
}

pom_url() {
  echo "${BASE_URL}/maven/${MAVEN_REPO}/com/evil/xxe/$1/1.0.0/$1-1.0.0.pom"
}

# upload_pom ARTIFACT_ID: sets UPLOAD_STATUS. 15s bounds entity expansion.
upload_pom() {
  : > "${WORK_DIR}/upload-resp.txt"
  UPLOAD_STATUS=$(curl -s -o "${WORK_DIR}/upload-resp.txt" -w '%{http_code}' \
    --max-time 15 --connect-timeout 10 \
    -X PUT \
    -H "$(auth_header)" \
    -H "Content-Type: application/xml" \
    --data-binary "@${WORK_DIR}/$1.pom" \
    "$(pom_url "$1")") || true
}

# load_catalog_entry ARTIFACT_ID: writes the package row to catalog-entry.json,
# non-zero while the catalog has none.
load_catalog_entry() {
  api_get "/api/v1/packages?repository_key=${MAVEN_REPO}&per_page=100" 2>/dev/null \
    | jq -e --arg n "com.evil.xxe:$1" \
      '[.items[]? | select(.name == $n)][0] // empty' > "${WORK_DIR}/catalog-entry.json"
}

# assert_entity_not_resolved ARTIFACT_ID ENTITY_REFERENCE
assert_entity_not_resolved() {
  local artifact="$1" reference="$2" dl_status description

  upload_pom "$artifact"
  case "$UPLOAD_STATUS" in
    400|422)
      # Refused outright. The plain POM shows this is not a refusal of all POMs.
      pass
      return
      ;;
    200|201) ;;
    *)
      fail "expected the POM to be stored (200/201) or refused (400/422), got HTTP ${UPLOAD_STATUS}" \
        "$(head -c 500 "${WORK_DIR}/upload-resp.txt")"
      return
      ;;
  esac

  dl_status=$(curl -s -o "${WORK_DIR}/stored.pom" -w '%{http_code}' "${CURL_TIMEOUT_ARGS[@]}" \
    -H "$(auth_header)" "$(pom_url "$artifact")") || true
  if [ "$dl_status" != "200" ]; then
    fail "the POM was accepted but could not be downloaded (HTTP ${dl_status})"
    return
  fi
  if ! cmp -s "${WORK_DIR}/${artifact}.pom" "${WORK_DIR}/stored.pom"; then
    fail "the stored POM differs from the uploaded one" "$(head -c 500 "${WORK_DIR}/stored.pom")"
    return
  fi

  assert_eventually "catalog entry for ${artifact}" 30 load_catalog_entry "$artifact" || return 0
  description=$(jq -r '.description // empty' "${WORK_DIR}/catalog-entry.json")
  if [ -z "$description" ] || [ "$description" = "$reference" ]; then
    pass
  else
    fail "the catalog description is not the unresolved entity reference: the entity was resolved" \
      "$(printf '%s' "$description" | head -c 500)"
  fi
}

# ---------------------------------------------------------------------------
# Create a Maven repository
# ---------------------------------------------------------------------------

begin_test "Create Maven local repo"
if create_local_repo "$MAVEN_REPO" "maven"; then
  pass
else
  fail "could not create Maven repo"
fi

begin_test "Plain POM description reaches the package catalog (positive control)"
write_pom "xxe-plain" "plain-${RUN_ID}" ""
upload_pom "xxe-plain"
if [ "$UPLOAD_STATUS" != "200" ] && [ "$UPLOAD_STATUS" != "201" ]; then
  fail "expected 200/201 uploading a plain POM, got HTTP ${UPLOAD_STATUS}" \
    "$(head -c 500 "${WORK_DIR}/upload-resp.txt")"
elif assert_eventually "catalog entry for xxe-plain" 30 load_catalog_entry "xxe-plain"; then
  if [ "$(jq -r '.description // empty' "${WORK_DIR}/catalog-entry.json")" = "plain-${RUN_ID}" ]; then
    pass
  else
    fail "the catalog does not carry the POM description, so it cannot show a resolved entity" \
      "$(head -c 500 "${WORK_DIR}/catalog-entry.json")"
  fi
fi

# ---------------------------------------------------------------------------
# External entities: a local file and an HTTP URL (SSRF via XXE)
# ---------------------------------------------------------------------------

begin_test "POM with XXE file:///etc/passwd payload is not resolved"
write_pom "xxe-file" "&xxe;" '<!DOCTYPE foo [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>'
assert_entity_not_resolved "xxe-file" "&xxe;"

begin_test "POM with HTTP-based XXE payload is not resolved"
write_pom "xxe-http" "&xxe;" "<!DOCTYPE foo [
  <!ENTITY xxe SYSTEM \"${XXE_HTTP_ENTITY_URL}\">
]>"
assert_entity_not_resolved "xxe-http" "&xxe;"

# ---------------------------------------------------------------------------
# Billion laughs (entity expansion DoS)
# ---------------------------------------------------------------------------

begin_test "POM with billion laughs payload is not expanded"
write_pom "xxe-billion" "&lol5;" '<!DOCTYPE lolz [
  <!ENTITY lol "lol">
  <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
  <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
  <!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">
  <!ENTITY lol5 "&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;">
]>'
assert_entity_not_resolved "xxe-billion" "&lol5;"

# ---------------------------------------------------------------------------
# Verify backend health after XXE tests
# ---------------------------------------------------------------------------

begin_test "Backend still healthy after XXE tests"
health_ok=false
if curl -sf --max-time 10 "${BASE_URL}/readyz" >/dev/null 2>&1; then
  health_ok=true
elif curl -sf --max-time 10 "${BASE_URL}/health" >/dev/null 2>&1; then
  health_ok=true
fi

if $health_ok; then
  pass
else
  fail "backend health check failed after XXE tests"
fi

end_suite
