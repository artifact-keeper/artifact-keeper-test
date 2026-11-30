#!/usr/bin/env bash
# =============================================================================
# tiers/mesh-mixed-version/oracle.sh - a main hub and a last-release peer
# replicate push, delete and re-upload in both directions (artifact-keeper#6120).
# See the manifest for the gates.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${DB_CONTAINER:?}"; : "${COMMON_SH:?}"; : "${DTF_SLOT:?}"
: "${TRIVY_PORT:?}"; : "${MESH_C_PORT:?}"; : "${ADMIN_PASS:?}"; : "${RUN_ID:?}"; : "${DTF_DIR:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
# shellcheck source=/dev/null
source "${DTF_DIR}/harness/lib/mesh.sh"

# common.sh enables errexit; every probe guards its own failure so a miss
# records a JUnit case instead of killing the oracle.
set +e

MESH_W="$(mktemp -d -t dtf-mesh-XXXXXX)"
trap 'rm -rf "$MESH_W"' EXIT
R1="meshmix1-${MESH_SLOT}-${MESH_SUF}"   # A is the hub, B and C subscribe
R2="meshmix2-${MESH_SLOT}-${MESH_SUF}"   # C is the hub, A subscribes
P1="mix/a-${MESH_SUF}.bin"
P2="mix/c-${MESH_SUF}.bin"

# push / delete / re-upload from HUB to each of PEERS on REPO, at PATH.
round_trip() { # hub repo path label peer...
  local hub="$1" repo="$2" path="$3" label="$4" x c s1 s2
  shift 4
  mesh_rand_file "$MESH_W/${label}-1.bin"; mesh_rand_file "$MESH_W/${label}-2.bin"
  s1="$(mesh_file_sha "$MESH_W/${label}-1.bin")"; s2="$(mesh_file_sha "$MESH_W/${label}-2.bin")"
  c="$(mesh_put "$hub" "$repo" "$path" "$MESH_W/${label}-1.bin")"; [[ "$c" == 20? ]] || fail_g "PUT on ${hub} -> ${c}"
  for x in "$@"; do
    mesh_wait_sha "$x" "$repo" "$path" "$s1" 120 || { fail_g "${label}: the upload on ${hub} did not reach ${x}"; return 0; }
    [ "$(mesh_download_sha "$x" "$repo" "$path")" = "$s1" ] || fail_g "${label}: ${x} does not serve the uploaded bytes"
  done
  c="$(mesh_delete "$hub" "$repo" "$path")"; [[ "$c" == 20? ]] || fail_g "DELETE on ${hub} -> ${c}"
  for x in "$@"; do
    mesh_wait_sha "$x" "$repo" "$path" "" 120 || fail_g "${label}: the delete on ${hub} was not applied on ${x}"
  done
  c="$(mesh_put "$hub" "$repo" "$path" "$MESH_W/${label}-2.bin")"; [[ "$c" == 20? ]] || fail_g "re-upload on ${hub} -> ${c}"
  for x in "$@"; do
    mesh_wait_sha "$x" "$repo" "$path" "$s2" 120 || fail_g "${label}: the re-upload on ${hub} did not reach ${x} (row '$(mesh_sha "$x" "$repo" "$path")')"
  done
}

begin_suite "mesh-mixed-version"
auth_admin

# =============================================================================
begin_test "SETUP: C runs the last release (MESH_RELEASE_IMAGE), A and B the candidate; both directions wired"
SETUP_ERR=""
[ -n "${MESH_RELEASE_IMAGE:-}" ] || SETUP_ERR="MESH_RELEASE_IMAGE is not set: C would run the candidate;"
img_c="$(docker inspect --format '{{.Config.Image}}' "$MESH_C_CTR" 2>/dev/null)"
[ -z "${MESH_RELEASE_IMAGE:-}" ] || [ "$img_c" = "$MESH_RELEASE_IMAGE" ] || SETUP_ERR="${SETUP_ERR} C runs ${img_c}, not ${MESH_RELEASE_IMAGE};"
VA="$(mesh_version A)"; VC="$(mesh_version C)"
# Main reports the version of its last release until the bump, so the pair is
# judged by image content, not the version string.
id_a="$(docker inspect --format '{{.Image}}' "ak-dtf${MESH_SLOT}-backend" 2>/dev/null)"
id_c="$(docker inspect --format '{{.Image}}' "$MESH_C_CTR" 2>/dev/null)"
[ -n "$id_a" ] && [ -n "$id_c" ] && [ "$id_a" != "$id_c" ] || SETUP_ERR="${SETUP_ERR} A and C run the same image (${id_a:-?}): not a mixed pair;"
[ -n "$VC" ] || SETUP_ERR="${SETUP_ERR} C reports no version;"
if [ -z "$SETUP_ERR" ]; then
  mesh_setup_hub push "" "$R1"
  # The reverse direction: A is a push peer of R2 on C.
  for x in A C; do [ -n "$(mesh_repo_create "$x" "$R2")" ] || SETUP_ERR="${SETUP_ERR} create ${R2} on ${x} failed;"; done
  PEER_A_ON_C="$(mesh_link C A)"
  [ -n "$PEER_A_ON_C" ] || SETUP_ERR="${SETUP_ERR} registering A on C failed: $(head -c 300 "$MESH_W/link-CA" 2>/dev/null);"
  RID_C2="$(curl -sf --max-time 30 -u "$MESH_AUTH" "${MESH_C}/api/v1/repositories/${R2}" 2>/dev/null | jq -r '.id // empty')"
  c="$(mesh_subscribe C "${PEER_A_ON_C:-x}" "${RID_C2:-x}" push)"
  [ "$c" = 200 ] || SETUP_ERR="${SETUP_ERR} subscribe A to ${R2} on C -> ${c};"
fi
if [ -z "$SETUP_ERR" ]; then
  pass
  note "A ${VA} (${id_a:0:19}), B $(mesh_version B), C ${VC} (${img_c}, ${id_c:0:19})"
else
  infra_fail "setup could not complete: ${SETUP_ERR}"; end_suite; exit $?
fi

# =============================================================================
begin_test "MESH: main hub -> release peer (and main peer B): push, delete, re-upload"
reset_case
round_trip A "$R1" "$P1" a-hub C B
finish_case "a candidate hub did not replicate to a last-release peer"

# =============================================================================
begin_test "MESH: release hub -> main peer: push, delete, re-upload"
reset_case
round_trip C "$R2" "$P2" c-hub A
finish_case "a last-release hub did not replicate to a candidate peer"

end_suite
