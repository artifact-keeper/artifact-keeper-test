#!/usr/bin/env bash
# =============================================================================
# tiers/replication-metrics/oracle.sh
#   #6550 peer replication metrics on /metrics
# See the manifest for THE GAP, THE PEERS and the gates.
#
# run.sh exported BASE_URL (instance A), DB_CONTAINER (A's postgres),
# ADMIN_USER, ADMIN_PASS, RUN_ID, DTF_SLOT, TRIVY_PORT (instance B's published
# HTTP port, profiles/peer.second-instance.yml), COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${DB_CONTAINER:?}"; : "${COMMON_SH:?}"; : "${DTF_SLOT:?}"
: "${TRIVY_PORT:?}"; : "${ADMIN_PASS:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"

# common.sh enables errexit; every probe below guards its own failure so a
# miss records a JUnit case instead of killing the oracle.
set +e

SLOT="${DTF_SLOT}"
SUF="${RUN_ID##*-}-$$"
A="${BASE_URL}"
B="http://127.0.0.1:${TRIVY_PORT}"
B_DB="ak-dtf${SLOT}-peer-db"
A_CONTAINER="ak-dtf${SLOT}-backend"
AUTH="${ADMIN_USER:-admin}:${ADMIN_PASS}"

R_GEN="replmet-${SLOT}-${SUF}"

W="$(mktemp -d -t dtf-replmet-XXXXXX)"
trap 'rm -rf "$W"' EXIT

# --- helpers -----------------------------------------------------------------
psql_a() { docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -Atc "$1" 2>/dev/null || true; }
psql_b() { docker exec "$B_DB" psql -U registry -d artifact_registry -Atc "$1" 2>/dev/null || true; }
code() { curl -s -o "$W/last" -w '%{http_code}' --max-time 60 "$@" 2>/dev/null || echo 000; }
sha() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }

repo_create() { # base key -> id
  local body
  body="$(jq -nc --arg k "$2" '{key:$k,name:$k,format:"generic",repo_type:"local",is_public:false}')"
  curl -sf --max-time 60 -u "$AUTH" -X POST -H 'Content-Type: application/json' \
    -d "$body" "$1/api/v1/repositories" 2>/dev/null | jq -r '.id // empty' 2>/dev/null || true
}
mint_key() { # base -> token
  curl -s --max-time 30 -u "$AUTH" -X POST -H 'Content-Type: application/json' \
    -d "{\"name\":\"dtf-replmet-${SUF}-$RANDOM\",\"scopes\":[\"*\"]}" "$1/api/v1/auth/tokens" 2>/dev/null \
    | jq -r '.token // empty' 2>/dev/null || true
}
register_peer() { # base name endpoint key -> id
  curl -s --max-time 60 -u "$AUTH" -X POST -H 'Content-Type: application/json' \
    -d "{\"name\":\"$2\",\"endpoint_url\":\"$3\",\"api_key\":\"$4\"}" \
    "$1/api/v1/peers" 2>/dev/null | tee "$W/peer-$2" | jq -r '.id // empty' 2>/dev/null || true
}
subscribe() { # base peer repo_id -> http code
  code -u "$AUTH" -X POST -H 'Content-Type: application/json' \
    -d "{\"repository_id\":\"$3\",\"sync_enabled\":true,\"replication_mode\":\"push\"}" \
    "$1/api/v1/peers/$2/repositories"
}
sha_b() { psql_b "SELECT a.checksum_sha256 FROM artifacts a JOIN repositories r ON r.id = a.repository_id \
                  WHERE r.key = '${R_GEN}' AND a.path = '$1' AND a.is_deleted = false"; }
wait_sha_b() { # path want secs
  local deadline=$(( $(date +%s) + $3 ))
  while [ "$(sha_b "$1")" != "$2" ] && [ "$(date +%s)" -lt "$deadline" ]; do sleep 3; done
}
scrape() { curl -s --max-time 30 -u "$AUTH" "${A}/api/v1/admin/metrics" > "$W/metrics" 2>/dev/null || : > "$W/metrics"; }
# Value of the first exposition line that starts with <series> (name and
# labels exactly as exported), or empty.
value() { awk -v s="$1" 'index($0, s" ") == 1 { print $2; exit }' "$W/metrics"; }
at_least() { [ -n "$1" ] && awk -v v="$1" -v m="$2" 'BEGIN { exit !(v + 0 >= m + 0) }'; }
# Scrape until <series> reaches <min> or <secs> pass.
wait_value() { # series min secs
  local deadline=$(( $(date +%s) + $3 ))
  scrape
  until at_least "$(value "$1")" "$2" || [ "$(date +%s)" -ge "$deadline" ]; do sleep 3; scrape; done
}

begin_suite "replication-metrics"
auth_admin

# =============================================================================
# SETUP
# =============================================================================
begin_test "SETUP: B up, the same generic repo on A and B, B and an unreachable D push peers of A"
SETUP_ERR=""
curl -sf --max-time 10 "${B}/health" >/dev/null 2>&1 || SETUP_ERR="instance B not healthy at ${B};"
REST_F="$W/rest.bin"; head -c 4096 /dev/urandom > "$REST_F"

RID_A="$(repo_create "$A" "$R_GEN")"; RID_B="$(repo_create "$B" "$R_GEN")"
[ -n "$RID_A" ] || SETUP_ERR="${SETUP_ERR} create ${R_GEN} on A failed;"
[ -n "$RID_B" ] || SETUP_ERR="${SETUP_ERR} create ${R_GEN} on B failed;"
B_KEY="$(mint_key "$B")"
[ -n "$B_KEY" ] || SETUP_ERR="${SETUP_ERR} could not mint an API key on B;"
PEER_B_NAME="dtf-replmet-b-${SLOT}-${SUF}"
PEER_B="$(register_peer "$A" "$PEER_B_NAME" "http://peer-backend:8080" "$B_KEY")"
PEER_D="$(register_peer "$A" "dtf-replmet-d-${SLOT}-${SUF}" "http://ak-dtf${SLOT}-nowhere-${SUF}:8080" "unused")"
if [ -z "$PEER_B" ] || [ -z "$PEER_D" ]; then
  SETUP_ERR="${SETUP_ERR} peer registration failed (B '${PEER_B}', D '${PEER_D}': $(cat "$W"/peer-* 2>/dev/null | tr '\n' ' ' | cut -c1-300));"
else
  psql_a "UPDATE peer_instances SET status = 'online', last_heartbeat_at = NOW(), backoff_until = NULL \
          WHERE id IN ('${PEER_B}', '${PEER_D}')" >/dev/null
  for p in "$PEER_B" "$PEER_D"; do
    c="$(subscribe "$A" "$p" "${RID_A:-x}")"
    [ "$c" = "200" ] || SETUP_ERR="${SETUP_ERR} subscribe ${p} to ${R_GEN} on A -> ${c};"
  done
fi
if [ -z "$SETUP_ERR" ]; then pass; else
  infra_fail "setup could not complete: ${SETUP_ERR}"; end_suite; exit $?
fi

REST_P="ctl/rest-${SUF}.bin"

# =============================================================================
# CONTROL: the push reaches B
# =============================================================================
begin_test "CONTROL: a REST PUT of a generic artifact on A reaches B (sha256 equal)"
c_rest="$(code -u "$AUTH" -X PUT -H 'Content-Type: application/octet-stream' --data-binary @"$REST_F" \
  "${A}/api/v1/repositories/${R_GEN}/artifacts/${REST_P}")"
wait_sha_b "$REST_P" "$(sha "$REST_F")" 90
if [[ "$c_rest" == 20? ]] && [ "$(sha_b "$REST_P")" = "$(sha "$REST_F")" ]; then
  pass
else
  infra_fail "the peer wiring itself does not deliver: REST PUT on A -> ${c_rest}, B sha=$(sha_b "$REST_P")" \
    "$(psql_a "SELECT status || ' ' || coalesce(error_message,'') FROM sync_tasks WHERE peer_instance_id = '${PEER_B}'")"
  end_suite; exit $?
fi

# =============================================================================
# FIX: transfer counters (live, per replica)
# =============================================================================
begin_test "FIX #6550-1: A counts the delivery to B as a success and its bytes"
OK_SERIES="ak_replication_transfers_total{peer_id=\"${PEER_B}\",result=\"success\"}"
BYTES_SERIES="ak_replication_transferred_bytes_total{peer_id=\"${PEER_B}\"}"
wait_value "$OK_SERIES" 1 30
ok="$(value "$OK_SERIES")"; bytes="$(value "$BYTES_SERIES")"
if at_least "$ok" 1 && at_least "$bytes" 4096; then
  pass
else
  fail "success=${ok:-missing} bytes=${bytes:-missing}" "$(grep -E '^ak_(replication|peer)_' "$W/metrics" | head -20)"
fi

begin_test "FIX #6550-2: A counts a failed transfer to the unreachable peer D"
FAIL_SERIES="ak_replication_transfers_total{peer_id=\"${PEER_D}\",result=\"failure\"}"
wait_value "$FAIL_SERIES" 1 90
failed="$(value "$FAIL_SERIES")"
if at_least "$failed" 1; then
  pass
else
  fail "failure=${failed:-missing}" \
    "$(psql_a "SELECT status || ' ' || coalesce(error_message,'') FROM sync_tasks WHERE peer_instance_id = '${PEER_D}'")"
fi

# =============================================================================
# FIX: gauges read from the database (refreshed 10 s after boot, then 5 min)
# =============================================================================
begin_test "FIX #6550-3: after a restart of A, ak_peer_up and ak_peer_info show B and the subscription has a last success"
psql_a "UPDATE peer_instances SET status = 'online', last_heartbeat_at = NOW() WHERE id = '${PEER_B}'" >/dev/null
docker restart "$A_CONTAINER" >/dev/null 2>&1
deadline=$(( $(date +%s) + 120 ))
until curl -sf --max-time 5 "${A}/health" >/dev/null 2>&1 || [ "$(date +%s)" -ge "$deadline" ]; do sleep 2; done
auth_admin
UP_SERIES="ak_peer_up{peer_id=\"${PEER_B}\"}"
INFO_SERIES="ak_peer_info{peer_id=\"${PEER_B}\",peer=\"${PEER_B_NAME}\"}"
LAST_SERIES="ak_replication_last_success_timestamp_seconds{peer_id=\"${PEER_B}\",repository=\"${R_GEN}\"}"
wait_value "$INFO_SERIES" 1 60
up="$(value "$UP_SERIES")"; info="$(value "$INFO_SERIES")"; last="$(value "$LAST_SERIES")"
if [ "$up" = "1" ] && [ "$info" = "1" ] && at_least "$last" 1; then
  pass
else
  fail "up=${up:-missing} info=${info:-missing} last_success=${last:-missing}" \
    "$(grep -E '^ak_(replication|peer)_' "$W/metrics" | head -20)"
fi

end_suite
