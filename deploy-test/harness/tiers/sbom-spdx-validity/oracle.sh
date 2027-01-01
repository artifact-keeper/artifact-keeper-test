#!/usr/bin/env bash
# =============================================================================
# tiers/sbom-spdx-validity/oracle.sh  (artifact-keeper#7683)
#   An artifact's SPDX SBOM has a valid `created` timestamp and a DESCRIBES
#   relationship for its packages. See the manifest for the gates.
#
# run.sh exported BASE_URL, DB_CONTAINER, ADMIN_PASS, RUN_ID, DTF_SLOT,
# COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"; : "${DB_CONTAINER:?}"
: "${DTF_SLOT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
set +e

BASE="$BASE_URL"
SFX="${DTF_SLOT}x$(printf '%s' "${RUN_ID##*-}$$" | tr -cd '0-9')"
REPO="spdx7683-${SFX}"
SCAN_WAIT=180

setup_workdir
W="$WORK_DIR"

body(){ head -c 400 "$W/out.json" 2>/dev/null; }
psql_q(){ docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tAc "$1" 2>/dev/null | tr -d '[:space:]' || true; }
# call <method> <path> [json body] -> sets CODE, body in $W/out.json
call(){
  local args=(-s --max-time 60 -o "$W/out.json" -w '%{http_code}' -X "$1" -H "$(auth_header)")
  : > "$W/out.json"
  [ $# -ge 3 ] && args+=(-H 'Content-Type: application/json' -d "$3")
  CODE="$(curl "${args[@]}" "$BASE$2" || true)"
}
setup_failed(){ infra_fail "setup failed: $1" "$(body)"; end_suite; exit 1; }
cleanup(){ call DELETE "/api/v1/repositories/${REPO}"; }

# upload <path> <file> -> sets ART
upload(){
  CODE="$(curl -s --max-time 60 -o "$W/out.json" -w '%{http_code}' -X PUT -H "$(auth_header)" \
    --data-binary "@$2" "$BASE/api/v1/repositories/${REPO}/artifacts/$1" || true)"
  ART="$(jq -r '.id // empty' "$W/out.json" 2>/dev/null)"
  [ -n "$ART" ] || setup_failed "upload of $1 answered ${CODE}"
}
# sbom <artifact> <format> <out file>: generate it and store its document
sbom(){
  local id
  call POST /api/v1/sbom "{\"artifact_id\":\"$1\",\"format\":\"$2\",\"force_regenerate\":true}"
  id="$(jq -r '.id // empty' "$W/out.json" 2>/dev/null)"
  [ -n "$id" ] || setup_failed "generate the $2 SBOM (HTTP ${CODE})"
  call GET "/api/v1/sbom/${id}"
  [ "$CODE" = 200 ] || setup_failed "read the $2 SBOM (HTTP ${CODE})"
  jq '.content // .' "$W/out.json" > "$3" 2>/dev/null
}

# =============================================================================
begin_suite "sbom-spdx-validity"
auth_admin
add_exit_handler "cleanup"

begin_test "setup: a scanned package-lock.json with two packages, a file without any, and their SBOMs"
create_local_repo "$REPO" generic || setup_failed "create ${REPO}"
echo '{"name":"app","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{
  "":{"name":"app","version":"1.0.0"},
  "node_modules/dtf-spdx-a":{"version":"1.0.0","license":"MIT"},
  "node_modules/dtf-spdx-b":{"version":"2.0.0","license":"MIT"}}}' > "$W/package-lock.json"
head -c 512 /dev/urandom > "$W/plain.bin"
upload app/package-lock.json "$W/package-lock.json"; A_LOCK="$ART"
upload app/plain.bin "$W/plain.bin"; A_PLAIN="$ART"
call POST /api/v1/security/scan "{\"artifact_id\":\"${A_LOCK}\"}"
case "$CODE" in 2??) ;; *) setup_failed "scan answered ${CODE}" ;; esac
scanned(){ [ "$(psql_q "SELECT count(*) > 0 FROM scan_results WHERE artifact_id = '${A_LOCK}' AND scan_type = 'grype' AND status = 'completed'")" = t ]; }
WAIT_UNTIL_INTERVAL=2 wait_until "the Grype scan" "$SCAN_WAIT" scanned || setup_failed "the scan did not complete in ${SCAN_WAIT} s"
sbom "$A_LOCK" cyclonedx "$W/lock.cdx.json"
sbom "$A_LOCK" spdx "$W/lock.spdx.json"
sbom "$A_PLAIN" spdx "$W/plain.spdx.json"
pass

begin_test "CONTROL: #7683 both SBOM formats list the lockfile's packages"
SPDX="$(jq -r '"\(.spdxVersion) \([.packages[].name | select(startswith("dtf-spdx-"))] | sort | join(","))"' "$W/lock.spdx.json" 2>/dev/null)"
CDX="$(jq -r '[.components[].name | select(startswith("dtf-spdx-"))] | sort | join(",")' "$W/lock.cdx.json" 2>/dev/null)"
if [ "$SPDX" = "SPDX-2.3 dtf-spdx-a,dtf-spdx-b" ] && [ "$CDX" = "dtf-spdx-a,dtf-spdx-b" ]; then pass
else fail "SPDX '${SPDX}', CycloneDX '${CDX}'" "$(head -c 600 "$W/lock.spdx.json")"; fi

begin_test "FIX #7683: created has the form YYYY-MM-DDThh:mm:ssZ"
CREATED="$(jq -r '.creationInfo.created' "$W/lock.spdx.json" 2>/dev/null)"
if [[ "$CREATED" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]]; then pass
else fail "created is '${CREATED}'"; fi

# Before #7679 the anonymous document described the entire inventory. With
# artifact subjects, the single DESCRIBES target must carry the uploaded SHA.
describes_upload(){
  local sha
  sha=$(sha256sum "$2" | awk '{print $1}') || return 1
  jq -e --arg sha "$sha" --argjson min "$3" '
    [.relationships[]? | select(.spdxElementId == "SPDXRef-DOCUMENT" and
      .relationshipType == "DESCRIBES") | .relatedSpdxElement] as $described |
    if $min == 0 and (.relationships | length) != 1 then false
    elif .name == "artifact-sbom" then
      if $min == 0 then .packages == [] and $described == ["NOASSERTION"]
      else (.packages | length) >= $min and ([.packages[].SPDXID] | sort) == ($described | sort)
      end
    else
      ($min != 0 or (.packages | length) == 1) and
      (.packages | length) >= ($min + 1) and ($described | length) == 1 and
      any(.packages[]; .SPDXID == $described[0] and (.SPDXID | type == "string") and
        any(.checksums[]?; .algorithm == "SHA256" and .checksumValue == $sha))
    end' "$1" >/dev/null
}
begin_test "FIX #7683: DESCRIBES identifies the lockfile or its full legacy inventory"
if describes_upload "$W/lock.spdx.json" "$W/package-lock.json" 2; then pass
else fail "Unexpected lockfile DESCRIBES" "$(head -c 1000 "$W/lock.spdx.json")"; fi

begin_test "FIX #7683: DESCRIBES identifies the plain file or legacy NOASSERTION"
if describes_upload "$W/plain.spdx.json" "$W/plain.bin" 0; then pass
else fail "Unexpected plain file DESCRIBES" "$(head -c 1000 "$W/plain.spdx.json")"; fi

end_suite
