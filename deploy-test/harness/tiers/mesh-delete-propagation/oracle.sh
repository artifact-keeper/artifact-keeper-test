#!/usr/bin/env bash
# =============================================================================
# tiers/mesh-delete-propagation/oracle.sh - a delete on the hub reaches both
# peers, and a re-upload at the same path replaces it (artifact-keeper#6120).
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
R="meshdel-${MESH_SLOT}-${MESH_SUF}"
X="del/x-${MESH_SUF}.bin"
Y="del/y-${MESH_SUF}.bin"

dl_code() { # peer path
  curl -s -o /dev/null -w '%{http_code}' --max-time 30 -u "$MESH_AUTH" \
    "$(mesh_url "$1")/api/v1/repositories/${R}/download/$2" 2>/dev/null || echo 000
}

begin_suite "mesh-delete-propagation"
auth_admin

# =============================================================================
begin_test "SETUP: A, B and C healthy; B and C push peers of ${R} on A"
mesh_setup_hub push "" "$R"
if [ -z "$SETUP_ERR" ]; then pass; else
  infra_fail "setup could not complete: ${SETUP_ERR}"; end_suite; exit $?
fi

mesh_rand_file "$MESH_W/x1.bin"; mesh_rand_file "$MESH_W/y.bin"; mesh_rand_file "$MESH_W/x2.bin"
X1="$(mesh_file_sha "$MESH_W/x1.bin")"; YS="$(mesh_file_sha "$MESH_W/y.bin")"; X2="$(mesh_file_sha "$MESH_W/x2.bin")"

# =============================================================================
begin_test "CONTROL: X and Y uploaded on A reach B and C"
reset_case
for f in "$X:x1" "$Y:y"; do
  c="$(mesh_put A "$R" "${f%%:*}" "$MESH_W/${f##*:}.bin")"; [[ "$c" == 20? ]] || fail_g "PUT ${f%%:*} on A -> ${c}"
done
for x in B C; do
  mesh_wait_sha "$x" "$R" "$X" "$X1" 120 || fail_g "X did not reach ${x}"
  mesh_wait_sha "$x" "$R" "$Y" "$YS" 120 || fail_g "Y did not reach ${x}"
done
if [ "$MESH_FAILS" -ne 0 ]; then
  infra_fail "the mesh does not replicate, so a delete cannot be judged" "$MESH_DETAIL"; end_suite; exit $?
fi
pass

# =============================================================================
begin_test "MESH: X deleted on A is deleted on B and C (no live row, download 404, delete rows completed)"
reset_case
c="$(mesh_delete A "$R" "$X")"; [[ "$c" == 20? ]] || fail_g "DELETE X on A -> ${c}"
for x in B C; do
  pid="$([ "$x" = B ] && echo "$PEER_B" || echo "$PEER_C")"
  mesh_wait_sha "$x" "$R" "$X" "" 120 \
    || fail_g "X is still live on ${x} 120 s after the delete on A (A's delete row: '$(mesh_task A "$pid" "$R" "$X" delete)')"
  d="$(dl_code "$x" "$X")"; [ "$d" = 404 ] || fail_g "${x} answers ${d} on X's download, want 404"
  t="$(mesh_task A "$pid" "$R" "$X" delete)"
  [[ "$t" == completed\|* ]] || fail_g "A's delete row for X -> ${x} is '${t}', not completed"
done
finish_case "a delete on the hub did not propagate to both peers"

# =============================================================================
begin_test "MESH: the delete is scoped (Y still live on B and C with the same bytes)"
reset_case
for x in B C; do
  [ "$(mesh_sha "$x" "$R" "$Y")" = "$YS" ] || fail_g "Y's live row on ${x} is '$(mesh_sha "$x" "$R" "$Y")'"
  [ "$(mesh_download_sha "$x" "$R" "$Y")" = "$YS" ] || fail_g "${x} does not serve Y's bytes"
done
finish_case "deleting X also removed Y from a peer"

# =============================================================================
begin_test "MESH: new bytes re-uploaded at X's path on A reach B and C, not the deleted ones"
reset_case
c="$(mesh_put A "$R" "$X" "$MESH_W/x2.bin")"; [[ "$c" == 20? ]] || fail_g "re-upload of X on A -> ${c}"
for x in B C; do
  mesh_wait_sha "$x" "$R" "$X" "$X2" 120 || fail_g "the re-uploaded X did not reach ${x} (live row '$(mesh_sha "$x" "$R" "$X")')"
  got="$(mesh_download_sha "$x" "$R" "$X")"
  [ "$got" = "$X2" ] || fail_g "${x} serves ${got:-<error>} for X; new ${X2}, deleted ${X1}"
done
finish_case "a re-upload after a delete did not replace the peers' copy"

end_suite
