#!/usr/bin/env bash
# =============================================================================
# tiers/mesh-partition-heal/oracle.sh - partition the hub from one peer,
# change the hub while partitioned, heal, and require the peer to converge
# (artifact-keeper#6120). See the manifest for the gates.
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
heal() {
  docker network inspect "$MESH_NET" --format '{{range .Containers}}{{.Name}} {{end}}' 2>/dev/null \
    | grep -qw "$MESH_C_CTR" && return 0
  docker network connect --alias peer-c-backend "$MESH_NET" "$MESH_C_CTR" >/dev/null 2>&1
}
# C is reconnected on any exit, so a failed run never leaves the slot cut.
trap 'heal; rm -rf "$MESH_W"' EXIT
R="meshpart-${MESH_SLOT}-${MESH_SUF}"
D0="part/d0-${MESH_SUF}.bin"
W1="part/w1-${MESH_SUF}.bin"
W2="part/w2-${MESH_SUF}.bin"
A_CTR="ak-dtf${MESH_SLOT}-backend"

from_a() { # inner-url -> http code from inside A's container
  docker exec "$A_CTR" curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$1/health" 2>/dev/null || echo 000
}

begin_suite "mesh-partition-heal"
auth_admin

# =============================================================================
begin_test "SETUP: A, B and C healthy; B and C push peers of ${R} on A"
mesh_setup_hub push "" "$R"
if [ -z "$SETUP_ERR" ]; then pass; else
  infra_fail "setup could not complete: ${SETUP_ERR}"; end_suite; exit $?
fi
for f in d0 w1 w2; do mesh_rand_file "$MESH_W/$f.bin"; done
S_D0="$(mesh_file_sha "$MESH_W/d0.bin")"; S_W1="$(mesh_file_sha "$MESH_W/w1.bin")"; S_W2="$(mesh_file_sha "$MESH_W/w2.bin")"

# =============================================================================
begin_test "CONTROL: a baseline upload reaches B and C"
c="$(mesh_put A "$R" "$D0" "$MESH_W/d0.bin")"
if [[ "$c" == 20? ]] && mesh_wait_sha B "$R" "$D0" "$S_D0" 120 && mesh_wait_sha C "$R" "$D0" "$S_D0" 120; then
  pass
else
  infra_fail "the mesh does not replicate before any fault (PUT -> ${c}; B '$(mesh_sha B "$R" "$D0")', C '$(mesh_sha C "$R" "$D0")')"
  end_suite; exit $?
fi

# =============================================================================
begin_test "CONTROL: the partition cuts exactly A<->C (C unreachable from A, B still reachable)"
docker network disconnect "$MESH_NET" "$MESH_C_CTR" >/dev/null 2>&1
CUT_AT=$(date +%s)
cc="$(from_a http://peer-c-backend:8080)"; cb="$(from_a http://peer-backend:8080)"
if [ "$cb" = 200 ] && [ "$cc" != 200 ]; then
  pass
else
  infra_fail "the fault is not the one intended: from A, peer-backend -> ${cb}, peer-c-backend -> ${cc}"
  end_suite; exit $?
fi

# =============================================================================
begin_test "MESH: during the partition B converges on W1, D0's delete and W2; C gets none of them"
reset_case
c="$(mesh_put A "$R" "$W1" "$MESH_W/w1.bin")"; [[ "$c" == 20? ]] || fail_g "PUT W1 on A -> ${c}"
c="$(mesh_delete A "$R" "$D0")";               [[ "$c" == 20? ]] || fail_g "DELETE D0 on A -> ${c}"
if mesh_wait_peer_status A "$PEER_C" 'degraded|offline' 150; then
  note "A marked C $(mesh_peer_status A "$PEER_C") $(( $(date +%s) - CUT_AT )) s after the cut"
else
  fail_g "A still has C '$(mesh_peer_status A "$PEER_C")' 150 s after the cut"
fi
c="$(mesh_put A "$R" "$W2" "$MESH_W/w2.bin")"; [[ "$c" == 20? ]] || fail_g "PUT W2 on A -> ${c}"
mesh_wait_sha B "$R" "$W1" "$S_W1" 90 || fail_g "B (connected) did not get W1"
mesh_wait_sha B "$R" "$W2" "$S_W2" 90 || fail_g "B (connected) did not get W2"
mesh_wait_sha B "$R" "$D0" "" 90      || fail_g "B (connected) did not apply D0's delete"
[ -z "$(mesh_sha C "$R" "$W1")" ] || fail_g "C got W1 through a partition: the fault did not hold"
[ -z "$(mesh_sha C "$R" "$W2")" ] || fail_g "C got W2 through a partition: the fault did not hold"
[ "$(mesh_sha C "$R" "$D0")" = "$S_D0" ] || fail_g "C lost D0 through a partition: the fault did not hold"
note "A's rows for C while cut: W1 $(mesh_task A "$PEER_C" "$R" "$W1" push), W2 $(mesh_task A "$PEER_C" "$R" "$W2" push), D0 $(mesh_task A "$PEER_C" "$R" "$D0" delete)"
PART_ROWS="W1 $(mesh_task A "$PEER_C" "$R" "$W1" push), W2 $(mesh_task A "$PEER_C" "$R" "$W2" push), D0 $(mesh_task A "$PEER_C" "$R" "$D0" delete)"
finish_case "the partition was not one-sided (B did not converge, or C saw changes it could not have)"

# =============================================================================
begin_test "MESH: after the heal A has C online and C converges on W1, W2 and D0's delete with no manual sync"
reset_case
heal || fail_g "docker network connect of C failed"
HEAL_AT=$(date +%s)
if mesh_wait_peer_status A "$PEER_C" 'online|syncing' 90; then
  note "A has C $(mesh_peer_status A "$PEER_C") $(( $(date +%s) - HEAL_AT )) s after the heal"
else
  fail_g "A still has C '$(mesh_peer_status A "$PEER_C")' 90 s after the heal"
fi
mesh_wait_sha C "$R" "$W1" "$S_W1" 180 || fail_g "C never got W1 (uploaded right after the cut)"
mesh_wait_sha C "$R" "$W2" "$S_W2" 180 || fail_g "C never got W2 (uploaded while A had C demoted)"
mesh_wait_sha C "$R" "$D0" "" 180      || fail_g "C never applied D0's delete"
note "converged $(( $(date +%s) - HEAL_AT )) s after the heal; rows during the cut: ${PART_ROWS}"
for spec in "$W1:push" "$W2:push" "$D0:delete"; do
  t="$(mesh_task A "$PEER_C" "$R" "${spec%%:*}" "${spec##*:}")"
  [[ "$t" == completed\|* ]] || fail_g "A's ${spec##*:} row for ${spec%%:*} -> C is '${t}', not completed"
done
[ "$(mesh_download_sha C "$R" "$W1")" = "$S_W1" ] || fail_g "C does not serve W1's bytes"
finish_case "the peer did not converge after the partition healed"

end_suite
