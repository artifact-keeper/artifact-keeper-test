#!/usr/bin/env bash
# =============================================================================
# tiers/mesh-replication/oracle.sh - a hub's uploads reach both of its peers
# (nightly mesh lane, artifact-keeper#6120). See the manifest for the gates.
# run.sh exported BASE_URL (A), DB_CONTAINER (A's postgres), TRIVY_PORT (B),
# MESH_C_PORT (C), ADMIN_USER, ADMIN_PASS, RUN_ID, DTF_SLOT, DTF_DIR, COMMON_SH.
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
R="meshrep-${MESH_SLOT}-${MESH_SUF}"

begin_suite "mesh-replication"
auth_admin

# =============================================================================
begin_test "SETUP: A, B and C healthy; B and C push peers of ${R} on A"
mesh_setup_hub push "" "$R"
if [ -z "$SETUP_ERR" ]; then pass; else
  infra_fail "setup could not complete: ${SETUP_ERR}"; end_suite; exit $?
fi
note "A $(mesh_version A), B $(mesh_version B), C $(mesh_version C)"

mesh_rand_file "$MESH_W/small.bin" 4096
mesh_rand_file "$MESH_W/mid.bin" 262144
mesh_rand_file "$MESH_W/big.bin" 6291456
mesh_rand_file "$MESH_W/odd.bin" 1024
PATHS=("rep/small-${MESH_SUF}.bin" "rep/mid-${MESH_SUF}.bin" "rep/big-${MESH_SUF}.bin" "rep/deep/dir/with%20space-${MESH_SUF}.bin")
FILES=("$MESH_W/small.bin" "$MESH_W/mid.bin" "$MESH_W/big.bin" "$MESH_W/odd.bin")

# =============================================================================
begin_test "MESH: four uploads on A reach B and C (row sha256, served bytes, completed push rows)"
reset_case
for i in 0 1 2 3; do
  c="$(mesh_put A "$R" "${PATHS[$i]}" "${FILES[$i]}")"
  [[ "$c" == 20? ]] || fail_g "PUT ${PATHS[$i]} on A -> ${c}"
done
for i in 0 1 2 3; do
  # The row path is the decoded one.
  p="${PATHS[$i]//%20/ }"
  want="$(mesh_file_sha "${FILES[$i]}")"
  for x in B C; do
    pid="$([ "$x" = B ] && echo "$PEER_B" || echo "$PEER_C")"
    mesh_wait_sha "$x" "$R" "$p" "$want" 120 \
      || { fail_g "${p} did not reach ${x} with A's sha256 in 120 s (row on ${x}: '$(mesh_sha "$x" "$R" "$p")'; push row on A: '$(mesh_task A "$pid" "$R" "$p" push)')"; continue; }
    got="$(mesh_download_sha "$x" "$R" "${PATHS[$i]}")"
    [ "$got" = "$want" ] || fail_g "${x} serves different bytes for ${p}: ${got:-<error>} != ${want}"
    t="$(mesh_task A "$pid" "$R" "$p" push)"
    [[ "$t" == completed\|* ]] || fail_g "push row on A for ${p} -> ${x} is '${t}', not completed"
  done
done
finish_case "the hub's uploads did not replicate to both peers"

# =============================================================================
begin_test "MESH: the peers push nothing back to A (no echo)"
reset_case
sleep 15
n="$(mesh_psql A "SELECT count(*) FROM artifacts a JOIN repositories r ON r.id = a.repository_id WHERE r.key = '${R}' AND a.is_deleted = false")"
[ "$n" = "4" ] || fail_g "A holds ${n:-?} live artifacts in ${R}, want exactly the 4 uploads"
for x in B C; do
  k="$(mesh_psql "$x" "SELECT count(*) FROM sync_tasks")"
  [ "${k:-0}" = "0" ] || fail_g "${x} queued ${k} sync tasks of its own: a peer re-pushes what it received"
done
finish_case "a peer echoed the hub's writes"

end_suite
