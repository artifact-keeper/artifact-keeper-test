#!/usr/bin/env bash
# =============================================================================
# tiers/mesh-schedule/oracle.sh - a mirror subscription's replication_schedule
# fires on both peers, and an unscheduled one does not (artifact-keeper#6120).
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
R_SCHED="meshsch-${MESH_SLOT}-${MESH_SUF}"
R_PLAIN="meshpln-${MESH_SLOT}-${MESH_SUF}"
PRE="pre/payload-${MESH_SUF}.bin"
POST="post/payload-${MESH_SUF}.bin"

last_rep() { # peer_id repo_id
  mesh_psql A "SELECT coalesce(last_replicated_at::text, '') FROM peer_repo_subscriptions \
               WHERE peer_instance_id = '$1' AND repository_id = '$2'"
}

begin_suite "mesh-schedule"
auth_admin

# =============================================================================
begin_test "SETUP: A, B, C healthy; both repos on all three; one artifact in each on A; then B and C subscribe"
SETUP_ERR=""
for x in A B C; do mesh_healthy "$x" || SETUP_ERR="${SETUP_ERR} ${x} not healthy;"; done
for r in "$R_SCHED" "$R_PLAIN"; do
  for x in A B C; do
    id="$(mesh_repo_create "$x" "$r")"
    [ -n "$id" ] || SETUP_ERR="${SETUP_ERR} create ${r} on ${x} failed;"
    if [ "$x" = A ]; then [ "$r" = "$R_SCHED" ] && RID_S="$id" || RID_P="$id"; fi
  done
done
mesh_rand_file "$MESH_W/s.bin"; mesh_rand_file "$MESH_W/p.bin"; mesh_rand_file "$MESH_W/q.bin"
c1="$(mesh_put A "$R_SCHED" "$PRE" "$MESH_W/s.bin")"; c2="$(mesh_put A "$R_PLAIN" "$PRE" "$MESH_W/p.bin")"
[[ "$c1" == 20? && "$c2" == 20? ]] || SETUP_ERR="${SETUP_ERR} pre-existing uploads -> ${c1}/${c2};"
PEER_B="$(mesh_link A B)"; PEER_C="$(mesh_link A C)"
[ -n "$PEER_B" ] && [ -n "$PEER_C" ] || SETUP_ERR="${SETUP_ERR} peer registration failed;"
for pid in "$PEER_B" "$PEER_C"; do
  [ -n "$pid" ] || continue
  c="$(mesh_subscribe A "$pid" "${RID_S:-x}" mirror '* * * * *')"; [ "$c" = 200 ] || SETUP_ERR="${SETUP_ERR} scheduled subscribe -> ${c};"
  c="$(mesh_subscribe A "$pid" "${RID_P:-x}" mirror)";             [ "$c" = 200 ] || SETUP_ERR="${SETUP_ERR} plain subscribe -> ${c};"
done
if [ -z "$SETUP_ERR" ]; then pass; else
  infra_fail "setup could not complete: ${SETUP_ERR}"; end_suite; exit $?
fi

# =============================================================================
begin_test "MESH: the scheduled pass delivers the pre-existing artifact to B and C and stamps last_replicated_at"
reset_case
want="$(mesh_file_sha "$MESH_W/s.bin")"
for x in B C; do
  mesh_wait_sha "$x" "$R_SCHED" "$PRE" "$want" 150 || fail_g "no scheduled pass delivered ${R_SCHED}/${PRE} to ${x} within 150 s"
done
T1_B="$(last_rep "$PEER_B" "$RID_S")"; T1_C="$(last_rep "$PEER_C" "$RID_S")"
note "last_replicated_at: B ${T1_B:-null}, C ${T1_C:-null}"
[ -n "$T1_B" ] || fail_g "B's scheduled subscription has no last_replicated_at"
[ -n "$T1_C" ] || fail_g "C's scheduled subscription has no last_replicated_at"
finish_case "the replication schedule did not run a pass"

# =============================================================================
begin_test "MESH: the unscheduled mirror subscriptions run no pass"
reset_case
for x in B C; do
  s="$(mesh_sha "$x" "$R_PLAIN" "$PRE")"
  [ -z "$s" ] || fail_g "${R_PLAIN}/${PRE} (uploaded before the subscription) reached ${x}: something other than a schedule ran a whole-repository pass"
done
for pid in "$PEER_B" "$PEER_C"; do
  t="$(last_rep "$pid" "$RID_P")"
  [ -z "$t" ] || fail_g "an unscheduled subscription has last_replicated_at=${t}"
done
finish_case "an unscheduled subscription replicated the whole repository"

# =============================================================================
begin_test "CONTROL: an upload after the subscriptions exist reaches both peers through the unscheduled mirror"
reset_case
c="$(mesh_put A "$R_PLAIN" "$POST" "$MESH_W/q.bin")"
[[ "$c" == 20? ]] || fail_g "PUT ${POST} on A -> ${c}"
for x in B C; do
  mesh_wait_sha "$x" "$R_PLAIN" "$POST" "$(mesh_file_sha "$MESH_W/q.bin")" 90 || fail_g "${R_PLAIN}/${POST} did not reach ${x} in 90 s"
done
finish_case "the unscheduled mirror's upload hook did not deliver"

# =============================================================================
begin_test "MESH: the schedule recurs (last_replicated_at on B's scheduled subscription advances)"
reset_case
if [ -z "$T1_B" ]; then
  fail_g "no first pass to compare against"
else
  deadline=$(( $(date +%s) + 150 )); T2="$T1_B"
  while [ "$(date +%s)" -lt "$deadline" ]; do
    T2="$(last_rep "$PEER_B" "$RID_S")"
    [ -n "$T2" ] && [ "$(mesh_psql A "SELECT ('${T2}'::timestamptz > '${T1_B}'::timestamptz)::text")" = true ] && break
    sleep 5
  done
  note "${T1_B} -> ${T2}"
  [ "$(mesh_psql A "SELECT ('${T2:-epoch}'::timestamptz > '${T1_B}'::timestamptz)::text")" = true ] \
    || fail_g "last_replicated_at stayed at ${T1_B} for 150 s with a '* * * * *' schedule"
fi
finish_case "the replication schedule fired once and never again"

end_suite
