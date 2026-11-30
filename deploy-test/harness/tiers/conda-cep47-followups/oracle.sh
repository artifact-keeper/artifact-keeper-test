#!/usr/bin/env bash
# =============================================================================
# tiers/conda-cep47-followups/oracle.sh
#   #6561 follow-ups of conda CEP 47 indexed_timestamp (#6525, #6527):
#         a non-admin replication header is ignored (control); a trusted PUT
#         writes the replicated time in the upload's own transaction; the push
#         of a package rejected while held is cancelled; a re-mark that fails
#         after a failed first-listing stamp is counted.
# See the manifest for the bugs. Helpers and setup follow
# conda-cep47-indexed-timestamp, whose cases this tier does not repeat.
#
# run.sh exported BASE_URL (instance A), DB_CONTAINER (A's postgres),
# ADMIN_USER, ADMIN_PASS, RUN_ID, DTF_SLOT, DTF_DIR, TRIVY_PORT (instance B's
# published HTTP port), RELEASE_GATE=1, COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${DB_CONTAINER:?}"; : "${COMMON_SH:?}"; : "${DTF_SLOT:?}"
: "${DTF_DIR:?}"; : "${TRIVY_PORT:?}"; : "${ADMIN_PASS:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
# common.sh enables errexit; every probe guards its own failure.
set +e

SLOT="${DTF_SLOT}"
SUF="${RUN_ID##*-}-$$"
A="${BASE_URL}"
B="http://127.0.0.1:${TRIVY_PORT}"
B_DB="ak-dtf${SLOT}-peer-db"
AUTH="${ADMIN_USER:-admin}:${ADMIN_PASS}"
CEP16="${DTF_DIR}/harness/tiers/conda-sharded-remote-virtual/fixtures/cep16.py"
DECODER_IMAGE="docker.io/library/python:3.14-slim"
BUILD="${DTF_DIR}/fixtures/conda/build.sh"

R_Q="ixfq-${SLOT}-${SUF}"    # upload quarantine, push-replicated to B
R_U="ixfu-${SLOT}-${SUF}"    # generic PUT with the replication time header
R_M="ixfm-${SLOT}-${SUF}"    # held, released, its listing stamp fails

FN_U3="dtfix-hdr-nonadmin-1.0-0.tar.bz2"   # non-admin, both headers
FN_U4="dtfix-hdr-onetx-1.0-0.tar.bz2"      # stamp written in one transaction
FN_RJ="dtfix-rejected-1.0-0.tar.bz2"       # rejected while held
FN_RM="dtfix-remark-1.0-0.tar.bz2"         # failed re-mark counted
NA_USER="dtfixna${SLOT}${SUF//[^a-z0-9]/}"
NA_PASS="Dtf-ix-na-${SUF}-Pw1!"
# The time a trusted replication PUT carries (and its milliseconds).
HDR_AT="2026-01-02T03:04:05.678901Z"
HDR_MS=1767323045678


W="$(mktemp -d -t dtf-cep47fu-XXXXXX)"
trap 'rm -rf "$W"' EXIT

# --- helpers -----------------------------------------------------------------
psql_a() { docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -Atc "$1" 2>/dev/null || true; }
psql_b() { docker exec "$B_DB" psql -U registry -d artifact_registry -Atc "$1" 2>/dev/null || true; }
db_now_ms() { psql_a "SELECT (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::bigint"; }

# HTTP code of a request; the body goes to $W/last, headers to $W/last.hdr.
code() { curl -s -D "$W/last.hdr" -o "$W/last" -w '%{http_code}' --max-time 60 "$@" 2>/dev/null || echo 000; }
hdr() { grep -i "^$1:" "$W/last.hdr" 2>/dev/null | tail -1 | cut -d: -f2- | tr -d '\r' | sed 's/^ *//'; }

repo_create() { # base key -> id
  local body
  body="$(jq -nc --arg k "$2" '{key:$k,name:$k,format:"conda",repo_type:"local",is_public:false}')"
  curl -sf --max-time 60 -u "$AUTH" -X POST -H 'Content-Type: application/json' \
    -d "$body" "$1/api/v1/repositories" 2>/dev/null | jq -r '.id // empty' 2>/dev/null || true
}
build_pkg() { # name [timestamp_ms]
  CONDA_PKG_TIMESTAMP="${2:-}" bash "$BUILD" "$W" "$1" 1.0 0 noarch >/dev/null 2>&1
}
conda_put() { # base repo filename -> status (headers in $W/last.hdr)
  code -u "$AUTH" -X PUT --data-binary "@$W/$3" "$1/conda/$2/noarch/$3"
}
artifact_id() { # repo filename (on A)
  psql_a "SELECT a.id FROM artifacts a JOIN repositories r ON r.id = a.repository_id \
          WHERE r.key = '$1' AND a.path = 'noarch/$2' ORDER BY a.created_at DESC LIMIT 1"
}
created_ms() { # psql-fn repo filename
  "$1" "SELECT (EXTRACT(EPOCH FROM a.created_at) * 1000)::bigint FROM artifacts a \
        JOIN repositories r ON r.id = a.repository_id \
        WHERE r.key = '$2' AND a.path = 'noarch/$3' AND a.is_deleted = false"
}

# indexed_timestamp of FILENAME in BASE's repodata.json ("none" when absent).
rd_ts() { # base repo filename
  local c
  c="$(code -u "$AUTH" "$1/conda/$2/noarch/repodata.json")"
  [ "$c" = "200" ] || { echo "http-$c"; return; }
  jq -r --arg f "$3" '((.packages // {})[$f] // (."packages.conda" // {})[$f] // {}).indexed_timestamp // "none"' \
    "$W/last" 2>/dev/null || echo "bad-json"
}
decode() { # file -> file.json
  docker run --rm -i --security-opt label=disable -v "${CEP16}:/app/cep16.py:ro" \
    "$DECODER_IMAGE" python3 -I /app/cep16.py < "$1" > "$1.json" 2>/dev/null \
    && jq -e 'has("doc")' "$1.json" >/dev/null 2>&1
}
# indexed_timestamp of FILENAME in the CEP-16 shard of package NAME at BASE
# ("none" when the index does not list the name).
shard_ts() { # base repo name filename
  local c addr
  c="$(curl -s -o "$W/idx" -w '%{http_code}' --max-time 60 -u "$AUTH" \
        "$1/conda/$2/noarch/repodata_shards.msgpack.zst" 2>/dev/null || echo 000)"
  [ "$c" = "200" ] || { echo "idx-http-$c"; return; }
  decode "$W/idx" || { echo "idx-undecodable"; return; }
  addr="$(jq -r --arg n "$3" '.doc.shards[$n] // empty | if type == "object" then .bin else . end' "$W/idx.json")"
  [ -n "$addr" ] || { echo "none"; return; }
  c="$(curl -s -o "$W/shard" -w '%{http_code}' --max-time 60 -u "$AUTH" \
        "$1/conda/$2/noarch/shards/${addr}.msgpack.zst" 2>/dev/null || echo 000)"
  [ "$c" = "200" ] || { echo "shard-http-$c"; return; }
  decode "$W/shard" || { echo "shard-undecodable"; return; }
  jq -r --arg f "$4" '((.doc.packages // {})[$f] // (.doc."packages.conda" // {})[$f] // {}).indexed_timestamp // "none"' \
    "$W/shard.json"
}
is_int() { [[ "$1" =~ ^[0-9]+$ ]]; }
# sha256 of the live row for FILENAME in REPO on B (empty when there is none).
sha_b_of() { psql_b "SELECT a.checksum_sha256 FROM artifacts a JOIN repositories r ON r.id = a.repository_id \
                     WHERE r.key = '$1' AND a.path = 'noarch/$2' AND a.is_deleted = false"; }
wait_b_row() { # repo filename -> 0 when B holds a live row within ~90 s
  local _
  for _ in $(seq 1 30); do [ -n "$(sha_b_of "$1" "$2")" ] && return 0; sleep 3; done
  return 1
}

begin_suite "conda-cep47-followups (#6561)"
auth_admin

# =============================================================================
# SETUP
# =============================================================================
begin_test "SETUP: instance B up, three hosted channels on A (one also on B), a non-admin writer, packages built, B a push peer of A"
SETUP_ERR=""
curl -sf --max-time 10 "${B}/health" >/dev/null 2>&1 || SETUP_ERR="instance B not healthy at ${B};"
declare -A RID=()
for k in "$R_Q" "$R_U" "$R_M"; do
  RID[$k]="$(repo_create "$A" "$k")"
  [ -n "${RID[$k]}" ] || SETUP_ERR="${SETUP_ERR} create ${k} on A failed;"
done
[ -n "$(repo_create "$B" "$R_Q")" ] || SETUP_ERR="${SETUP_ERR} create ${R_Q} on B failed;"
for k in "$R_Q" "$R_M"; do
  c="$(code -u "$AUTH" -X PATCH -H 'Content-Type: application/json' \
    -d '{"quarantine_enabled":true,"quarantine_duration_minutes":60}' "${A}/api/v1/repositories/${k}")"
  [[ "$c" == 20? ]] || SETUP_ERR="${SETUP_ERR} enable quarantine on ${k} -> ${c};"
done
code -u "$AUTH" -X POST -H 'Content-Type: application/json' \
  -d "$(jq -nc --arg u "$NA_USER" --arg p "$NA_PASS" '{username:$u,password:$p,email:($u+"@dtf.invalid"),is_admin:false}')" \
  "${A}/api/v1/users" >/dev/null
NA_ID="$(psql_a "SELECT id FROM users WHERE username = '${NA_USER}' AND NOT is_admin")"
[ -n "$NA_ID" ] || SETUP_ERR="${SETUP_ERR} non-admin user;"
c="$(code -u "$AUTH" -X POST -H 'Content-Type: application/json' \
  -d "{\"principal_type\":\"user\",\"principal_id\":\"${NA_ID:-x}\",\"target_type\":\"repository\",\"target_id\":\"${RID[$R_U]:-x}\",\"actions\":[\"read\",\"write\"]}" \
  "${A}/api/v1/permissions")"
[[ "$c" == 20? ]] || SETUP_ERR="${SETUP_ERR} grant write on ${R_U} -> ${c};"
for n in hdr-nonadmin hdr-onetx rejected remark; do
  build_pkg "dtfix-$n" || SETUP_ERR="${SETUP_ERR} build dtfix-$n;"
done
B_KEY="$(curl -s --max-time 30 -u "$AUTH" -X POST -H 'Content-Type: application/json' \
  -d "{\"name\":\"dtf-cep47fu-a-${SUF}\",\"scopes\":[\"*\"]}" "${B}/api/v1/auth/tokens" 2>/dev/null \
  | jq -r '.token // empty' 2>/dev/null || true)"
[ -n "$B_KEY" ] || SETUP_ERR="${SETUP_ERR} could not mint an API key on B;"
PEER_ID="$(curl -sf --max-time 60 -u "$AUTH" -X POST -H 'Content-Type: application/json' \
  -d "{\"name\":\"dtf-cep47fu-b-${SLOT}-${SUF}\",\"endpoint_url\":\"http://peer-backend:8080\",\"api_key\":\"${B_KEY}\"}" \
  "${A}/api/v1/peers" 2>/dev/null | jq -r '.id // empty' 2>/dev/null || true)"
if [ -z "$PEER_ID" ]; then
  SETUP_ERR="${SETUP_ERR} peer registration on A failed;"
else
  psql_a "UPDATE peer_instances SET status = 'online', last_heartbeat_at = NOW(), backoff_until = NULL \
          WHERE id = '${PEER_ID}'" >/dev/null
  c="$(code -u "$AUTH" -X POST -H 'Content-Type: application/json' \
    -d "{\"repository_id\":\"${RID[$R_Q]:-x}\",\"sync_enabled\":true,\"replication_mode\":\"push\"}" \
    "${A}/api/v1/peers/${PEER_ID}/repositories")"
  [ "$c" = "200" ] || SETUP_ERR="${SETUP_ERR} subscribe ${R_Q} -> ${c};"
fi
if [ -z "$SETUP_ERR" ]; then pass; else
  infra_fail "setup could not complete: ${SETUP_ERR}"; end_suite; exit $?
fi

# =============================================================================
# #6561: replication header from a non-admin, and the one-transaction stamp
# =============================================================================
# #6561: a caller that is not an administrator sending both the replication
# header and X-Artifact-Indexed-At is an ordinary write; the time is ignored.
U3_START_MS="$(db_now_ms)"
c_u3="$(code -u "${NA_USER}:${NA_PASS}" -X PUT -H "X-Artifact-Keeper-Replication: true" \
  -H "X-Artifact-Indexed-At: ${HDR_AT}" --data-binary "@$W/$FN_U3" \
  "${A}/api/v1/repositories/${R_U}/artifacts/noarch/${FN_U3}")"
u3="$(rd_ts "$A" "$R_U" "$FN_U3")"

begin_test "CONTROL #6561: a non-admin caller sending the replication header and X-Artifact-Indexed-At cannot set its own indexed_timestamp"
if [[ "$c_u3" == 20? ]] && is_int "$u3" && [ "$u3" != "$HDR_MS" ] && [ "$u3" -ge "$((U3_START_MS - 1000))" ]; then
  pass
else
  fail "a non-admin caller dated its own package" "PUT ${c_u3}: $(head -c 200 "$W/last"); served ${u3}, header ${HDR_MS}"
fi

# #6561: the replicated time is written in the upload's own transaction. A
# throwaway trigger logs each transaction that writes a non-null indexed_at
# on this one path; the row must get it in exactly one.
cat > "$W/ixlog.sql" <<'SQL'
CREATE TABLE IF NOT EXISTS dtf_ix_log (path text, txid bigint, indexed_at timestamptz);
CREATE OR REPLACE FUNCTION dtf_ix_log_fn() RETURNS trigger LANGUAGE plpgsql AS $f$
BEGIN
  IF NEW.indexed_at IS NOT NULL AND NEW.path = 'noarch/dtfix-hdr-onetx-1.0-0.tar.bz2' THEN
    INSERT INTO dtf_ix_log VALUES (NEW.path, txid_current(), NEW.indexed_at);
  END IF;
  RETURN NEW;
END
$f$;
DROP TRIGGER IF EXISTS dtf_ix_log_trg ON artifacts;
CREATE TRIGGER dtf_ix_log_trg AFTER INSERT OR UPDATE ON artifacts
  FOR EACH ROW EXECUTE FUNCTION dtf_ix_log_fn();
SQL
docker exec -i "$DB_CONTAINER" psql -U registry -d artifact_registry -q -v ON_ERROR_STOP=1 < "$W/ixlog.sql" >/dev/null 2>&1
ixlog_ok=$?
c_u4="$(code -u "$AUTH" -X PUT -H "X-Artifact-Keeper-Replication: true" -H "X-Artifact-Indexed-At: ${HDR_AT}" \
  --data-binary "@$W/$FN_U4" "${A}/api/v1/repositories/${R_U}/artifacts/noarch/${FN_U4}")"
sleep 1
u4="$(rd_ts "$A" "$R_U" "$FN_U4")"
u4_tx="$(psql_a "SELECT count(DISTINCT txid) FROM dtf_ix_log")"
u4_log="$(psql_a "SELECT string_agg(txid || '=' || (EXTRACT(EPOCH FROM indexed_at) * 1000)::bigint, ' ') FROM dtf_ix_log")"
psql_a "DROP TRIGGER IF EXISTS dtf_ix_log_trg ON artifacts; DROP FUNCTION IF EXISTS dtf_ix_log_fn(); DROP TABLE IF EXISTS dtf_ix_log" >/dev/null

begin_test "FIX #6561: a trusted replication PUT writes the source's indexed_timestamp in the upload's own transaction (the receiver's time is never committed first)"
if [ "$ixlog_ok" = 0 ] && [[ "$c_u4" == 20? ]] && [ "$u4" = "$HDR_MS" ] && [ "$u4_tx" = "1" ]; then
  pass
else
  fail "the row was committed with the receiver's time and rewritten after" \
    "trigger ${ixlog_ok}, PUT ${c_u4}, served ${u4} (header ${HDR_MS}); transactions writing indexed_at: ${u4_tx} [${u4_log}]"
fi

# =============================================================================
# #6561: the push of a package rejected while held is cancelled
# =============================================================================
c_up="$(conda_put "$A" "$R_Q" "$FN_RJ")"
RJ_ID="$(artifact_id "$R_Q" "$FN_RJ")"
rj_task() { psql_a "SELECT status FROM sync_tasks WHERE artifact_id = '${RJ_ID:-00000000-0000-0000-0000-000000000000}' AND peer_instance_id = '${PEER_ID:-00000000-0000-0000-0000-000000000000}' AND task_type <> 'delete'"; }
rj_before="$(rj_task)"
c_rej="$(code -u "$AUTH" -X POST -H 'Content-Type: application/json' -d '{"reason":"dtf #6561"}' \
  "${A}/api/v1/quarantine/${RJ_ID:-x}/reject")"
rj_status="$(psql_a "SELECT quarantine_status FROM artifacts WHERE id = '${RJ_ID:-00000000-0000-0000-0000-000000000000}'")"

begin_test "CONTROL: a package rejected while held has a pending push to B and is rejected"
if [[ "$c_up" == 20? ]] && [ "$rj_before" = "pending" ] && [[ "$c_rej" == 20? ]] && [ "$rj_status" = "rejected" ]; then
  pass
else
  infra_fail "the rejection precondition does not hold" "upload ${c_up}, task before [${rj_before}], reject ${c_rej}: $(head -c 200 "$W/last"), status ${rj_status}"
fi

# The sync worker's stale check runs every 6 ticks of 10 s.
rj_after=""
for _ in $(seq 1 30); do
  rj_after="$(rj_task)"
  [ "$rj_after" = "cancelled" ] && break
  sleep 3
done

begin_test "FIX #6561: the push of a package rejected before it was listed is cancelled instead of staying pending for good"
if [ "$rj_after" = "cancelled" ] && [ -z "$(sha_b_of "$R_Q" "$FN_RJ")" ]; then
  pass
else
  fail "the rejected package's push stays pending" "task [${rj_after}] after ~90 s; on B [$(sha_b_of "$R_Q" "$FN_RJ")]"
fi

# =============================================================================
# #6561: a failed re-mark after a failed first-listing stamp is counted
# =============================================================================
# Last in the run: for a few seconds the shard dirty-mark function is renamed,
# so the delayed re-mark that follows a failed stamp fails too. The package
# then stays out of the stored build until the channel next changes (with or
# without the fix: #6561 asks that it is seen, not retried).
metric_remark() {
  curl -s --max-time 30 -u "$AUTH" "${A}/api/v1/admin/metrics" 2>/dev/null \
    | awk '$1 == "ak_conda_index_remark_failures_total" {v = $2} END {print (v == "" ? 0 : v)}'
}
c_up="$(conda_put "$A" "$R_M" "$FN_RM")"
RM_ID="$(artifact_id "$R_M" "$FN_RM")"
c_rel="$(code -u "$AUTH" -X POST -H 'Content-Type: application/json' -d '{}' "${A}/api/v1/quarantine/${RM_ID:-x}/release")"
rm_pending="$(psql_a "SELECT index_pending FROM artifacts WHERE id = '${RM_ID:-00000000-0000-0000-0000-000000000000}'")"
m0="$(metric_remark)"
# Hold the row for 7 s so the listing's stamp (500 ms lock timeout) fails.
docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -q -c \
  "BEGIN; SELECT 1 FROM artifacts WHERE id = '${RM_ID:-00000000-0000-0000-0000-000000000000}' FOR UPDATE; SELECT pg_sleep(7); COMMIT;" >/dev/null 2>&1 &
lock_pid=$!
sleep 1
# Restore the function however the oracle leaves this window (an error, a
# signal): a no-op once it is back under its own name.
restore_dirty_mark() {
  psql_a "DO \$\$ BEGIN
            IF to_regprocedure('conda_mark_artifact_dirty_dtf6561(uuid, uuid, text, text)') IS NOT NULL THEN
              ALTER FUNCTION conda_mark_artifact_dirty_dtf6561(uuid, uuid, text, text) RENAME TO conda_mark_artifact_dirty;
            END IF;
          END \$\$" >/dev/null
}
trap 'restore_dirty_mark; rm -rf "$W"' EXIT
trap 'restore_dirty_mark; exit 130' INT TERM
psql_a "ALTER FUNCTION conda_mark_artifact_dirty(uuid, uuid, text, text) RENAME TO conda_mark_artifact_dirty_dtf6561" >/dev/null
rm_rd="$(rd_ts "$A" "$R_M" "$FN_RM")"
sleep 4
restore_dirty_mark
restored="$(psql_a "SELECT count(*) FROM pg_proc WHERE proname = 'conda_mark_artifact_dirty'")"
wait "$lock_pid"
m1="$(metric_remark)"
rm_after="$(rd_ts "$A" "$R_M" "$FN_RM")"

begin_test "CONTROL: the released package was still waiting for its first listing and was left out while its stamp could not run"
if [[ "$c_up" == 20? ]] && [[ "$c_rel" == 20? ]] && [ "$rm_pending" = "t" ] && [ "$rm_rd" = "none" ] \
   && [ "$restored" = "1" ]; then
  pass
else
  infra_fail "the re-mark precondition does not hold" \
    "upload ${c_up}, release ${c_rel}, pending ${rm_pending}, listed while locked ${rm_rd}, function restored ${restored}, listed after ${rm_after}"
fi

begin_test "FIX #6561: a re-mark that fails after a failed stamp is counted in ak_conda_index_remark_failures_total"
if awk -v a="$m0" -v b="$m1" 'BEGIN { exit !(b > a) }'; then
  pass
else
  fail "the failed re-mark was dropped silently" \
    "ak_conda_index_remark_failures_total ${m0} -> ${m1}; the package is still unlisted afterwards: ${rm_after}"
fi

end_suite
