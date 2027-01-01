#!/usr/bin/env bash
# Native package uploads, catalog, metadata checks and SBOMs over HTTP.
set -uo pipefail
: "${COMMON_SH:?}" "${BASE_URL:?}" "${RUN_ID:?}"
# shellcheck source=/dev/null
source "$COMMON_SH"
set +e
begin_suite "hosted-package-evidence"
auth_admin
setup_workdir
require_cmd python3
W="$WORK_DIR"
npm="node-${RUN_ID}"
pypi="wheel-${RUN_ID}"
registry="$BASE_URL/npm/$npm"

setup_failed() { infra_fail "$1"; end_suite; exit 1; }
cleanup_npm() { api_delete "/api/v1/repositories/$npm" >/dev/null 2>&1 || true; }
cleanup_pypi() { api_delete "/api/v1/repositories/$pypi" >/dev/null 2>&1 || true; }
# Resolve by locally computed digest as well as coordinates, never by list order.
artifact_id() {
  api_get "/api/v1/repositories/$1/artifacts" |
    jq -er --slurpfile hashes "$W/digests.json" --arg name "$2" --arg v "$3" '
      [.items[] | select(.name == $name and .version == $v and
          .checksum_sha256 == $hashes[0][$v])] | select(length == 1) | .[0].id'
}

begin_test "CONTROL: native npm and PyPI uploads register the exact tarballs and wheel"
python3 -I "$(dirname "${BASH_SOURCE[0]}")/fixtures.py" "$W" "$registry" || setup_failed "Package fixtures"
create_local_repo "$npm" npm || setup_failed "Create npm repository"
add_exit_handler cleanup_npm
create_local_repo "$pypi" pypi || setup_failed "Create PyPI repository"
add_exit_handler cleanup_pypi
for version in 1.0.0 2.0.0; do
  curl -fsS --max-time 30 -X PUT -H "$(auth_header)" -H 'Content-Type: application/json' \
    --data-binary "@$W/$version.json" "$registry/dtf-node" >/dev/null || setup_failed "npm publish $version"
done
curl -fsS --max-time 30 -H "$(format_auth_header)" -F ':action=file_upload' -F 'name=dtfproof' \
  -F 'version=3.0.0' -F 'home_page=https://example.test/wheel' -F 'filetype=bdist_wheel' \
  -F "content=@$W/dtfproof-3.0.0-py3-none-any.whl" "$BASE_URL/pypi/$pypi/" >/dev/null ||
  setup_failed "PyPI wheel upload"
sparse=$(artifact_id "$npm" dtf-node 1.0.0) || setup_failed "Find older npm file"
node=$(artifact_id "$npm" dtf-node 2.0.0) || setup_failed "Find latest npm file"
wheel=$(artifact_id "$pypi" dtfproof 3.0.0) || setup_failed "Find uploaded wheel"
pass

catalog() {
  local id
  id=$(api_get "/api/v1/packages?repository_key=$1" |
    jq -e --arg name "$2" --arg version "$3" '
      [.items[] | select(.name == $name and .version == $version)] | select(length == 1) | .[0]' |
    tee "$W/list" | jq -er .id) || return 1
  api_get "/api/v1/packages/$id" >"$W/detail" &&
    jq -es --arg id "$id" --arg version "$3" "length == 2 and all(.[]; .id == \$id and .version == \$version and (.metadata | $4))" \
      "$W/list" "$W/detail" >/dev/null
}
begin_test "FIX #7700: npm list and detail use the latest version's public declarations"
if catalog "$npm" dtf-node 2.0.0 '.author == "Node Author" and .license == "MIT" and
    .homepage_url == "https://example.test/node" and .dependencies == {"dtf-lib":"^3.0.0"} and
    (has("scripts") | not) and (tostring | contains("private-script-marker") | not)'; then pass
else fail "npm catalog declarations" "$(cat "$W/list" "$W/detail")"; fi
begin_test "FIX #7700: PyPI list and detail combine wheel metadata and the form homepage"
if catalog "$pypi" dtfproof 3.0.0 '.author == "Wheel Author" and .license == "Apache-2.0" and
    .homepage_url == "https://example.test/wheel" and .requires_dist == ["dtflib>=2"]'; then pass
else fail "PyPI catalog declarations" "$(cat "$W/list" "$W/detail")"; fi

completed_check() {
  api_get "/api/v1/quality/checks?artifact_id=$1" |
    jq -e --arg id "$1" '[.[] | select(.artifact_id == $id and .check_type == "metadata_completeness"
      and .status == "completed")] | max_by(.created_at) // empty' >"$W/check"
}
quality() {
  if api_post /api/v1/quality/checks/trigger "{\"artifact_id\":\"$1\"}" | jq -e '.artifacts_queued == 1' >/dev/null &&
     wait_until "metadata check $1" 30 completed_check "$1" &&
     jq -e --argjson score "$2" --argjson count "$3" '
       .score == $score and .issues_count == $count and .passed == ($count == 0)' "$W/check" >/dev/null; then pass
  else fail "Expected score $2 and $3 issues" "$(cat "$W/check")"; fi
}
begin_test "CONTROL: the sparse npm version earns only version credit"
quality "$sparse" 20 4
begin_test "FIX #7664: npm version_data earns full metadata credit"
quality "$node" 100 0
begin_test "FIX #7664: PyPI pkg_info and upload_metadata earn full metadata credit"
quality "$wheel" 100 0

# No scan is requested. The package declaration must work even when the
# inventory is empty. Follow DESCRIBES instead of assuming package order.
sbom() {
  local id
  begin_test "CONTROL: $2 CycloneDX generation and SPDX conversion"
  if id=$(api_post /api/v1/sbom "{\"artifact_id\":\"$1\",\"format\":\"cyclonedx\",\"force_regenerate\":true}" | jq -er .id) &&
     api_get "/api/v1/sbom/$id" >"$W/cdx" &&
     api_post "/api/v1/sbom/$id/convert" '{"target_format":"spdx"}' >"$W/spdx" &&
     jq -e --arg art "$1" '.artifact_id == $art and .content.bomFormat == "CycloneDX"' "$W/cdx" >/dev/null &&
     jq -e --arg art "$1" '.artifact_id == $art and .content.spdxVersion == "SPDX-2.3"' "$W/spdx" >/dev/null; then pass
  else fail "Could not generate and convert the SBOM for $2"; return; fi

  jq '.content.metadata.component' "$W/cdx" >"$W/component"
  jq '.content | [.relationships[]? | select(.spdxElementId == "SPDXRef-DOCUMENT" and
      .relationshipType == "DESCRIBES") | .relatedSpdxElement] as $ids |
      [.packages[]? | select($ids == [.SPDXID])] | if length == 1 then .[0] else null end' "$W/spdx" >"$W/subject"

  begin_test "FIX #7679: $2 subject identifies the same uploaded bytes in both formats"
  if jq -es --arg name "$3" --arg v "$4" --arg purl "pkg:$2/$3@$4" --slurpfile hashes "$W/digests.json" '
       $hashes[0][$v] as $sha |
       (.[0] | .name == $name and .version == $v and .purl == $purl and
         any(.hashes[]?; .alg == "SHA-256" and .content == $sha)) and
       (.[1] | .name == $name and .versionInfo == $v and
         any(.externalRefs[]?; .referenceType == "purl" and .referenceLocator == $purl) and
         any(.checksums[]?; .algorithm == "SHA256" and .checksumValue == $sha))' \
       "$W/component" "$W/subject" >/dev/null; then pass
  else fail "$2 subject mismatch" "$(cat "$W/component" "$W/subject")"; fi

  begin_test "FIX #7680: $2 declared license survives conversion"
  if jq -es --arg license "$5" '
       .[0].licenses == [{license: {id: $license}}] and .[1].licenseDeclared == $license' \
       "$W/component" "$W/subject" >/dev/null &&
     jq -e --arg license "$5" '.licenses | index($license) != null' "$W/cdx" >/dev/null; then pass
  else fail "Expected $5 on the $2 package" "$(cat "$W/component" "$W/subject")"; fi
}
sbom "$node" npm dtf-node 2.0.0 MIT
sbom "$wheel" pypi dtfproof 3.0.0 Apache-2.0
end_suite
