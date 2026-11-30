#!/usr/bin/env bash
# =============================================================================
# tiers/lifecycle-oci-edges-retire-fanout/oracle.sh: a lifecycle sweep unwinds
# the OCI index of the manifests it leaves untagged, and the rows the
# migration worker and the Debian backfill retire get the per-artifact
# delete's steps (artifact-keeper#6581, split from #6489). See the manifest.
#
# run.sh exports BASE_URL, DB_CONTAINER, ADMIN_PASS, DTF_SLOT, DTF_DIR,
# RUN_ID, COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${DB_CONTAINER:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"
: "${DTF_SLOT:?}"; : "${DTF_DIR:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
# common.sh turns on errexit; every probe here records its outcome instead.
set +e

BASE="$BASE_URL"
SFX="${DTF_SLOT}-${RUN_ID##*-}-$$"
SFX="${SFX//[^a-zA-Z0-9]/}"
OS_CTR="ak-dtf${DTF_SLOT}-mock-opensearch"
MOCK="ak-dtf${DTF_SLOT}-mock-artifactory"
CAT_DIR="${DTF_DIR}/harness/tiers/migration-package-catalog/fixtures"
setup_workdir
W="$WORK_DIR"

jqr(){ jq -r "$@" 2>/dev/null || true; }
psql_q(){ docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tAqc "$1" 2>/dev/null | tr -d '[:space:]'; }
sha_of(){ sha256sum "$1" 2>/dev/null | awk '{print $1}'; }

FAILS=0
DETAIL=""
fail_g(){ echo "   !!! GATE-FAIL: $1"; FAILS=$((FAILS+1)); DETAIL="${DETAIL}GATE-FAIL: $1
"; }
note(){ echo "   $1"; DETAIL="${DETAIL}$1
"; }
reset_case(){ FAILS=0; DETAIL=""; }
finish_case(){ if [ "$FAILS" -eq 0 ]; then pass; else fail "$1" "$DETAIL"; fi; }

req(){
  local m="$1" p="$2" d="${3:-}"
  local -a ca=(-s --path-as-is -o "${W}/body" -w '%{http_code}' --max-time 120 -X "$m" -H "Authorization: Bearer ${TOK}")
  [ -n "$d" ] && ca+=(-H 'Content-Type: application/json' --data-binary "$d")
  : >"${W}/body"
  CODE="$(curl "${ca[@]}" "${BASE}${p}" 2>/dev/null)"; [ -n "$CODE" ] || CODE=000
  BODY="$(cat "${W}/body" 2>/dev/null || true)"
}
is_2xx(){ case "$1" in 2??) return 0;; *) return 1;; esac; }

# Delete-step probes for one artifact id.
tasks_for(){ psql_q "SELECT count(*) FROM sync_tasks WHERE peer_instance_id = '${PEER_ID}' AND task_type = 'delete' AND artifact_id = '$1'"; }
audit_for(){ psql_q "SELECT count(*) FROM audit_log WHERE action = 'ARTIFACT_DELETED' AND resource_id = '$1'"; }
search_for(){ # <id> -> bulk deletes + single DELETEs of the document
  local log; log="$(docker exec "$OS_CTR" cat /tmp/os/requests.log 2>/dev/null)"
  echo $(( $(grep -c "^BULK delete .* $1\$" <<<"$log") + $(grep -c "^DELETE /.*/_doc/$1 " <<<"$log") ))
}
steps_of(){ echo "task $(tasks_for "$1") audit $(audit_for "$1") search $(search_for "$1")"; }
subscribe(){ # <repo id> -> 1 when the push peer now subscribes the repository
  psql_q "WITH i AS (INSERT INTO peer_repo_subscriptions (peer_instance_id, repository_id, sync_enabled, replication_mode) VALUES ('${PEER_ID}', '$1', true, 'push') RETURNING 1) SELECT count(*) FROM i"
}
# gate_steps <label> <id> [<"tasks audit search" read earlier>]: the retired
# row got a delete task, an audit row and a search delete
gate_steps(){
  local t a s
  if [ -n "${3:-}" ]; then read -r t a s <<<"$3"; else t="$(tasks_for "$2")"; a="$(audit_for "$2")"; s="$(search_for "$2")"; fi
  note "$1 ($2): task ${t} audit ${a} search ${s}"
  [ "$t" = 1 ] || fail_g "$1: no delete sync task for the push peer"
  [ "$a" = 1 ] || fail_g "$1: no ARTIFACT_DELETED audit row"
  [ "$s" -ge 1 ] 2>/dev/null || fail_g "$1: the search document was never deleted"
}

begin_suite "lifecycle-oci-edges-retire-fanout"

begin_test "setup: admin login, push peer, docker repository"
TOK="$(curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"${ADMIN_PASS}\"}" | jqr '.access_token // .token // empty')"
[ -n "$TOK" ] || { infra_fail "admin login failed at $BASE"; end_suite; exit 1; }
PEER_ID="$(docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tAc \
  "INSERT INTO peer_instances (name, endpoint_url, region, cache_size_bytes, api_key) \
   VALUES ('loe-peer-${SFX}', 'http://127.0.0.1:9', 'dtf', 1024, 'k') RETURNING id" 2>/dev/null | head -n1 | tr -d '[:space:]')"
REPO="loe${SFX}"
req POST /api/v1/repositories "$(jq -nc --arg k "$REPO" '{key:$k,name:$k,format:"docker",repo_type:"local",is_public:false}')"
REPO_ID="$(jqr '.id // empty' <<<"$BODY")"
echo "-- peer ${PEER_ID:-?} docker ${REPO_ID:-?}"
if [ -z "$PEER_ID" ] || [ -z "$REPO_ID" ]; then infra_fail "setup incomplete"; end_suite; exit 1; fi
docker exec "$OS_CTR" true >/dev/null 2>&1 || { infra_fail "mock OpenSearch container ${OS_CTR} not found (profile search.mock-opensearch)"; end_suite; exit 1; }
pass

# =============================================================================
# 1. OCI: the sweep unwinds the OCI index of the manifests it leaves untagged
# =============================================================================
OCI_AUTH=(-u "admin:${ADMIN_PASS}")
MT='application/vnd.oci.image.manifest.v1+json'
IT='application/vnd.oci.image.index.v1+json'
ERR=""
blob_push(){ # <file>
  local c
  c="$(curl -s -o /dev/null -w '%{http_code}' "${OCI_AUTH[@]}" -X POST -H 'Content-Type: application/octet-stream' \
    --data-binary "@$1" "$BASE/v2/$REPO/app/blobs/uploads/?digest=sha256:$(sha_of "$1")")"
  [ "$c" = 201 ] || ERR="${ERR} blob $(basename "$1")=${c};"
}
man_push(){ # <reference> <media type> <name>
  local c
  c="$(curl -s -o /dev/null -w '%{http_code}' "${OCI_AUTH[@]}" -X PUT -H "Content-Type: $2" \
    --data-binary "@$W/$3.man.json" "$BASE/v2/$REPO/app/manifests/$1")"
  [ "$c" = 201 ] || ERR="${ERR} PUT app:$1 ($3)=${c};"
}
image(){ # <name> [subject digest]: config + one layer; body in $W/<name>.man.json
  local n="$1" subj="${2:-}"
  printf '{"dtf":"%s","img":"%s"}' "$SFX" "$n" >"$W/$n.cfg"
  printf 'loe-layer-%s-%s\n' "$n" "$SFX" >"$W/$n.layer"
  blob_push "$W/$n.cfg"; blob_push "$W/$n.layer"
  jq -nc --arg cd "sha256:$(sha_of "$W/$n.cfg")" --argjson cs "$(wc -c <"$W/$n.cfg" | tr -d ' ')" \
         --arg ld "sha256:$(sha_of "$W/$n.layer")" --argjson ls "$(wc -c <"$W/$n.layer" | tr -d ' ')" --arg subj "$subj" \
    '{schemaVersion:2,mediaType:"application/vnd.oci.image.manifest.v1+json",
      config:{mediaType:"application/vnd.oci.image.config.v1+json",digest:$cd,size:$cs},
      layers:[{mediaType:"application/vnd.oci.image.layer.v1.tar",digest:$ld,size:$ls}]}
     + (if $subj != "" then {artifactType:"application/vnd.example.sig",subject:{mediaType:"application/vnd.oci.image.manifest.v1+json",digest:$subj,size:10}} else {} end)' \
    | tr -d '\n' >"$W/$n.man.json"
}
dig(){ echo "sha256:$(sha_of "$W/$1.man.json")"; }

image amd; image arm; D_AMD="$(dig amd)"; D_ARM="$(dig arm)"
man_push "$D_AMD" "$MT" amd; man_push "$D_ARM" "$MT" arm
printf '%s\n' "$D_AMD" "$D_ARM" | jq -R . | jq -sc '{schemaVersion:2,mediaType:"application/vnd.oci.image.index.v1+json",
  manifests:[.[] | {mediaType:"application/vnd.oci.image.manifest.v1+json",digest:.,size:10,platform:{architecture:"amd64",os:"linux"}}]}' \
  | tr -d '\n' >"$W/multi.man.json"
D_MULTI="$(dig multi)"; man_push multi "$IT" multi
image solo; D_SOLO="$(dig solo)"; man_push solo "$MT" solo
image sig "$D_SOLO"; D_SIG="$(dig sig)"; man_push "$D_SIG" "$MT" sig
image keep; D_KEEP="$(dig keep)"; man_push keep "$MT" keep
# held: an image pushed by digest (aged with the rest) that a FRESH index,
# app:live, references; the sweep trashes its row, but the live index keeps it.
image held; D_HELD="$(dig held)"; man_push "$D_HELD" "$MT" held
printf '%s\n' "$D_HELD" | jq -R . | jq -sc '{schemaVersion:2,mediaType:"application/vnd.oci.image.index.v1+json",
  manifests:[.[] | {mediaType:"application/vnd.oci.image.manifest.v1+json",digest:.,size:10,platform:{architecture:"amd64",os:"linux"}}]}' \
  | tr -d '\n' >"$W/live.man.json"
man_push live "$IT" live
SWEPT_DIGESTS="$D_MULTI $D_AMD $D_ARM $D_SOLO $D_SIG"
in_list="'$(sed "s/ /','/g" <<<"$SWEPT_DIGESTS")'"
# idx: the OCI index rows of the swept digests, and of the fresh image
idx(){ # <digest list in SQL> -> "records refs blobrefs subjects"
  echo "$(psql_q "SELECT count(*) FROM oci_manifests WHERE repository_id='${REPO_ID}' AND digest IN ($1)") \
$(psql_q "SELECT count(*) FROM oci_manifest_refs WHERE repository_id='${REPO_ID}' AND (parent_digest IN ($1) OR child_digest IN ($1))") \
$(psql_q "SELECT count(*) FROM manifest_blob_refs WHERE repository_id='${REPO_ID}' AND manifest_digest IN ($1)") \
$(psql_q "SELECT count(*) FROM oci_manifest_subjects WHERE repository_id='${REPO_ID}' AND manifest_digest IN ($1)")"
}
gc_dry(){ req POST /api/v1/admin/storage-gc '{"dry_run":true}'; jqr '.artifacts_removed // empty' <<<"$BODY"; }
IDX_BEFORE="$(idx "$in_list")"; KEEP_BEFORE="$(idx "'${D_KEEP}'")"; HELD_BEFORE="$(idx "'${D_HELD}'")"
GC0="$(gc_dry)"; GC0_CODE="$CODE"
AGED_O="$(psql_q "WITH u AS (UPDATE artifacts SET created_at = NOW() - INTERVAL '60 days' WHERE repository_id = '${REPO_ID}' AND path NOT IN ('v2/app/manifests/keep', 'v2/app/manifests/live') AND is_deleted = false RETURNING 1) SELECT count(*) FROM u")"
psql_q "UPDATE oci_tags SET created_at = NOW() - INTERVAL '60 days', updated_at = NOW() - INTERVAL '60 days' WHERE repository_id = '${REPO_ID}' AND tag NOT IN ('keep', 'live')" >/dev/null

# sweep <repo id> <label>: a max_age_days 30 policy on that repository, run once.
sweep(){
  req POST /api/v1/admin/lifecycle "$(jq -nc --arg n "loe-$2-${SFX}" --arg r "$1" \
    '{name:$n,policy_type:"max_age_days",config:{days:30},repository_ids:[$r],enabled:true}')"
  local id; id="$(jqr '.id // empty' <<<"$BODY")"
  req POST "/api/v1/admin/lifecycle/${id}/execute"
  EX_CODE="$CODE"; REMOVED="$(jqr '.artifacts_removed // empty' <<<"$BODY")"
  req DELETE "/api/v1/admin/lifecycle/${id}"
}
sweep "$REPO_ID" oci
IDX_AFTER="$(idx "$in_list")"; KEEP_AFTER="$(idx "'${D_KEEP}'")"; HELD_AFTER="$(idx "'${D_HELD}'")"
GC1="$(gc_dry)"; GC1_CODE="$CODE"
KEEP_PULL="$(curl -s -o /dev/null -w '%{http_code}' "${OCI_AUTH[@]}" -H "Accept: $MT" "$BASE/v2/$REPO/app/manifests/keep")"
LIVE_PULL="$(curl -s -o /dev/null -w '%{http_code}' "${OCI_AUTH[@]}" -H "Accept: $IT" "$BASE/v2/$REPO/app/manifests/live")"
HELD_PULL="$(curl -s -o /dev/null -w '%{http_code}' "${OCI_AUTH[@]}" -H "Accept: $MT" "$BASE/v2/$REPO/app/manifests/${D_HELD}")"
# artifact-keeper#6588: from its fix on, the sweep spares the held child's row
# (5 removed); before it, the sweep trashed it too (6). Tier
# lifecycle-oci-held-child gates that. Until it joins the required gate (after
# artifact-keeper#6609 merges), this control accepts either, and only either:
# the held child's row is trashed 0 or 1 times. Then pin WANT_REMOVED to 5.
HELD_TRASHED="$(psql_q "SELECT count(*) FROM artifacts WHERE repository_id='${REPO_ID}' AND is_deleted = true AND storage_key = 'oci-manifests/${D_HELD}'")"
case "$HELD_TRASHED" in 0|1) WANT_REMOVED=$((5 + HELD_TRASHED)) ;; *) WANT_REMOVED="" ;; esac

begin_test "CONTROL: the OCI fixture is pushed and indexed, and the sweep removes exactly the five aged manifests (and the held child before artifact-keeper#6588)"
reset_case
note "push errors: ${ERR:-none}; swept digests' rows before (records refs blobrefs subjects): ${IDX_BEFORE}; aged ${AGED_O}; execute ${EX_CODE} removed ${REMOVED}"
[ -z "$ERR" ] || fail_g "a push failed:${ERR}"
[ "$IDX_BEFORE" = "5 2 8 1" ] || fail_g "the swept digests' OCI index rows before the sweep are [${IDX_BEFORE}], want [5 2 8 1]"
[ "$AGED_O" = 6 ] || fail_g "aging touched ${AGED_O} rows, want 6 (five, and the held child)"
[ -n "$WANT_REMOVED" ] || fail_g "the held child's trashed rows are '${HELD_TRASHED}', want 0 or 1"
{ is_2xx "$EX_CODE" && [ "$REMOVED" = "$WANT_REMOVED" ]; } || fail_g "the sweep answered ${EX_CODE}, removed '${REMOVED}' (want ${WANT_REMOVED}: five, plus the held child when the sweep trashed it)"
finish_case "the OCI fixture or sweep is not as expected"

begin_test "CONTROL: the fresh image keeps its OCI index rows and is still pulled"
reset_case
note "keep rows before [${KEEP_BEFORE}] after [${KEEP_AFTER}]; GET app:keep ${KEEP_PULL}"
[ "$KEEP_BEFORE" = "1 0 2 0" ] && [ "$KEEP_AFTER" = "1 0 2 0" ] || fail_g "the fresh image's rows changed: [${KEEP_BEFORE}] -> [${KEEP_AFTER}]"
[ "$KEEP_PULL" = 200 ] || fail_g "GET app:keep answered ${KEEP_PULL}"
finish_case "the sweep touched a live image"

begin_test "CONTROL: an expired child pushed by digest and held by a fresh tagged index keeps its record, edge and blob refs, and the index still pulls"
reset_case
note "held child rows before [${HELD_BEFORE}] after [${HELD_AFTER}]; GET app:live ${LIVE_PULL}; GET app@${D_HELD} ${HELD_PULL}"
# Not gated here: before artifact-keeper#6588 the sweep trashed the child's
# row, so it answered 404 by digest; tier lifecycle-oci-held-child gates the
# pull. The unwind must not make it worse: its record, edge and blob refs stay.
[ "$HELD_BEFORE" = "1 1 2 0" ] && [ "$HELD_AFTER" = "1 1 2 0" ] || fail_g "the held child's rows changed: [${HELD_BEFORE}] -> [${HELD_AFTER}] (want [1 1 2 0] both)"
[ "$LIVE_PULL" = 200 ] || fail_g "GET app:live answered ${LIVE_PULL}"
finish_case "the sweep unwound a child a live index still references"

begin_test "FIX #6581: the swept manifests lose their oci_manifests records and their ref, blob-ref and subject edges"
reset_case
note "swept digests' rows after the sweep (records refs blobrefs subjects): [${IDX_AFTER}]"
[ "$IDX_AFTER" = "0 0 0 0" ] || fail_g "the OCI index still holds [${IDX_AFTER}] for manifests the sweep trashed (want [0 0 0 0]; a /v2 or REST delete removes them)"
finish_case "a sweep leaves the OCI index rows of the manifests it removed"

begin_test "FIX #6581: right after the sweep, storage GC can reclaim the five swept manifests (not the held child)"
reset_case
note "storage-gc dry run: before the sweep ${GC0_CODE} artifacts_removed=${GC0}; after ${GC1_CODE} artifacts_removed=${GC1}"
{ [ "$GC0_CODE" = 200 ] && [ "$GC1_CODE" = 200 ]; } || fail_g "storage-gc dry run answered ${GC0_CODE}/${GC1_CODE}"
[ "$(( ${GC1:-0} - ${GC0:-0} ))" = 5 ] 2>/dev/null || fail_g "the dry run gained $(( ${GC1:-0} - ${GC0:-0} )) reclaimable rows, want 5 (the oci_manifests records keep swept manifests out of the orphan set until the reconcile runs)"
finish_case "swept manifests stay unreclaimable until the oci_manifests reconcile"

# =============================================================================
# 2. migration_worker and debian_backfill: the rows they retire
# =============================================================================
DEBC="dtfcat-debc"
LETTER_SRC="pool/d/dtfletter/dtfletter_1.0_amd64.deb"
LETTER_DST="pool/main/d/dtfletter/dtfletter_1.0_amd64.deb"
UNIV_DST="pool/universe/d/dtfuniv/dtfuniv_1.0_amd64.deb"
SRC="${W}/catalog"
MIG_OK=1
if ! python3 -I "${CAT_DIR}/build_catalog.py" "$SRC" "${DTF_DIR}/fixtures/rpm" >"${W}/build.err" 2>&1 \
   || ! docker cp "${SRC}/." "${MOCK}:/srv/catalog/" >"${W}/cp.err" 2>&1; then
  MIG_OK=0; MIG_WHY="fixture build or copy failed: $(cat "${W}/build.err" "${W}/cp.err" 2>/dev/null | head -c 400)"
fi
req POST /api/v1/migrations/connections "$(jq -nc --arg n "loe-${SFX}" '{name:$n,url:"http://mock-artifactory",auth_type:"basic_auth",source_type:"artifactory",credentials:{username:"dtf",password:"dtf"}}')"
CONN_ID="$(jqr '.id // empty' <<<"$BODY")"
[ -n "$CONN_ID" ] || { MIG_OK=0; MIG_WHY="no migration connection: ${CODE} ${BODY:0:300}"; }
run_job(){ # -> job id once terminal, status in JOB_ST
  req POST /api/v1/migrations "$(jq -nc --arg cid "$CONN_ID" --arg repo "$DEBC" '{source_connection_id:$cid,job_type:"full",
    config:{include_repos:[$repo],dry_run:false,conflict_resolution:"overwrite",verify_checksums:true,
            include_users:false,include_groups:false,include_permissions:false,concurrent_transfers:1,throttle_delay_ms:0}}')"
  local id; id="$(jqr '.id // empty' <<<"$BODY")"; JOB_ST="none"
  [ -n "$id" ] || return 0
  req POST "/api/v1/migrations/${id}/start"
  for _ in $(seq 1 120); do
    req GET "/api/v1/migrations/${id}"; JOB_ST="$(jqr '.status // empty' <<<"$BODY")"
    case "$JOB_ST" in completed|completed_with_errors|failed|cancelled) break;; esac; sleep 1
  done
}
row_id(){ psql_q "SELECT id FROM artifacts WHERE repository_id = '${DEB_ID}' AND path = '$1' AND is_deleted = $2"; }

[ "$MIG_OK" = 1 ] && run_job; JOB1="$JOB_ST"
DEB_ID="$(psql_q "SELECT id FROM repositories WHERE key = '${DEBC}'")"
SUB_D="$( [ -n "$DEB_ID" ] && subscribe "$DEB_ID")"
# What a pre-#4740 run left: dtfletter's row at its source path. The row was
# indexed for search when the first run imported it.
OLD_ID="$(row_id "$LETTER_DST" false)"
MOVED="$(psql_q "WITH m AS (UPDATE artifacts SET path = '${LETTER_SRC}' WHERE id = '${OLD_ID:-00000000-0000-0000-0000-000000000000}' RETURNING 1) SELECT count(*) FROM m")"
[ "$MIG_OK" = 1 ] && run_job; JOB2="$JOB_ST"
OLD_DELETED="$(psql_q "SELECT is_deleted FROM artifacts WHERE id = '${OLD_ID:-00000000-0000-0000-0000-000000000000}'")"
NEW_ID="$(row_id "$LETTER_DST" false)"
# Read now: purging the tombstone below cascades to its sync_tasks rows.
OLD_STEPS="$(tasks_for "${OLD_ID:-none}") $(audit_for "${OLD_ID:-none}") $(search_for "${OLD_ID:-none}")"

# Backfill: purge the tombstone at the source path, then stage a live copy of
# dtfletter there with no control document (a misfiled copy whose bytes the
# pool/main row already holds) and a migration-origin dists/ copy.
psql_q "DELETE FROM artifacts WHERE repository_id = '${DEB_ID}' AND path = '${LETTER_SRC}' AND is_deleted = true" >/dev/null
DUP_ID="$(psql_q "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, checksum_sha256, content_type, storage_key, origin)
  SELECT repository_id, '${LETTER_SRC}', name, version, size_bytes, checksum_sha256, content_type, storage_key, origin
  FROM artifacts WHERE id = '${NEW_ID:-00000000-0000-0000-0000-000000000000}' RETURNING id")"
DISTS_ID="$(psql_q "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, content_type, storage_key, origin)
  SELECT repository_id, 'dists/dtfsrc/Release', 'dists-index', 1, repeat('0', 64), 'text/plain', 'loe-dists-${SFX}', origin
  FROM artifacts WHERE id = '${NEW_ID:-00000000-0000-0000-0000-000000000000}' RETURNING id")"
req POST "/api/v1/admin/repositories/${DEBC}/backfill-debian" '{"dry_run":false}'
BF_CODE="$CODE"; BF_DISTS="$(jqr '.dists_removed // empty' <<<"$BODY")"; BF_FAILED="$(jqr '.artifacts_failed // empty' <<<"$BODY")"
DUP_DELETED="$(psql_q "SELECT is_deleted FROM artifacts WHERE id = '${DUP_ID:-00000000-0000-0000-0000-000000000000}'")"
DISTS_DELETED="$(psql_q "SELECT is_deleted FROM artifacts WHERE id = '${DISTS_ID:-00000000-0000-0000-0000-000000000000}'")"
# CONTROL delete: the dtfuniv row through the REST API.
UNIV_ID="$(row_id "$UNIV_DST" false)"
req DELETE "/api/v1/repositories/${DEBC}/artifacts/${UNIV_DST}"; RDEL="$CODE"
for _ in $(seq 1 30); do [ "$(audit_for "$UNIV_ID")" -ge 1 ] 2>/dev/null && break; sleep 1; done
sleep 2

begin_test "CONTROL: dtfcat-debc migrates, the staged misfiled row is retired by the re-run, the backfill retires its two rows, and a REST delete is seen by every probe"
reset_case
note "jobs ${JOB1}/${JOB2}; peer subscription ${SUB_D}; old row ${OLD_ID:-?} moved ${MOVED} deleted ${OLD_DELETED}; new row ${NEW_ID:-?}"
note "backfill ${BF_CODE} dists_removed=${BF_DISTS} failed=${BF_FAILED}; dup ${DUP_ID:-?} deleted ${DUP_DELETED}; dists ${DISTS_ID:-?} deleted ${DISTS_DELETED}"
note "REST DELETE dtfuniv ${RDEL}: $(steps_of "${UNIV_ID:-none}")"
[ "$MIG_OK" = 1 ] || fail_g "migration setup: ${MIG_WHY}"
{ [ "$JOB1" = completed ] && [ "$JOB2" = completed ]; } || fail_g "the migrations ended ${JOB1}/${JOB2}"
[ "$SUB_D" = 1 ] || fail_g "the push peer could not subscribe dtfcat-debc"
{ [ "$MOVED" = 1 ] && [ "$OLD_DELETED" = t ] && [ -n "$NEW_ID" ] && [ "$NEW_ID" != "$OLD_ID" ]; } || fail_g "the re-run did not retire the staged misfiled row"
{ [ "$BF_CODE" = 200 ] && [ "$BF_DISTS" = 1 ] && [ "$DUP_DELETED" = t ] && [ "$DISTS_DELETED" = t ]; } || fail_g "the backfill did not retire the staged copy and dists/ row"
is_2xx "$RDEL" || fail_g "the REST delete answered ${RDEL}"
{ [ "$(tasks_for "${UNIV_ID:-none}")$(audit_for "${UNIV_ID:-none}")" = 11 ] \
  && [ "$(search_for "${UNIV_ID:-none}")" -ge 1 ] 2>/dev/null; } || fail_g "the REST delete was not seen by every probe (want task 1 audit 1 search >= 1)"
finish_case "the migration or backfill fixture, or the probes, are not as expected"

begin_test "CONTROL: the rows that keep the package get no delete steps"
reset_case
note "new dtfletter row ${NEW_ID:-?}: $(steps_of "${NEW_ID:-none}")"
[ "$(tasks_for "${NEW_ID:-none}")$(audit_for "${NEW_ID:-none}")$(search_for "${NEW_ID:-none}")" = 000 ] || fail_g "the live dtfletter row was treated as deleted"
finish_case "a retirement touched the derived state of a live row"

begin_test "FIX #6581: the row a migration re-run retires gets a peer delete task, an audit row and a search delete"
reset_case
gate_steps "re-run retirement" "${OLD_ID:-none}" "$OLD_STEPS"
finish_case "the migration worker's retirement skips the per-artifact delete's steps"

begin_test "FIX #6581: the misfiled copy the Debian backfill merges gets a peer delete task, an audit row and a search delete"
reset_case
gate_steps "backfill merge" "${DUP_ID:-none}"
finish_case "the Debian backfill's merge skips the per-artifact delete's steps"

begin_test "FIX #6581: the dists/ copy the Debian backfill removes gets a peer delete task, an audit row and a search delete"
reset_case
gate_steps "backfill dists/" "${DISTS_ID:-none}"
finish_case "the Debian backfill's dists/ removal skips the per-artifact delete's steps"

end_suite
