#!/usr/bin/env bash
# =============================================================================
# tiers/lifecycle-oci-held-child/oracle.sh: no lifecycle policy trashes a child
# manifest that a live (tagged) image index still references
# (artifact-keeper#6588). See the manifest.
#
# run.sh exports BASE_URL, DB_CONTAINER, ADMIN_PASS, DTF_SLOT, RUN_ID,
# COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${DB_CONTAINER:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"
: "${DTF_SLOT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
# common.sh turns on errexit; every probe here records its outcome instead.
set +e

BASE="$BASE_URL"
SFX="${DTF_SLOT}-${RUN_ID##*-}-$$"
SFX="${SFX//[^a-zA-Z0-9]/}"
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

OCI_AUTH=(-u "admin:${ADMIN_PASS}")
MT='application/vnd.oci.image.manifest.v1+json'
IT='application/vnd.oci.image.index.v1+json'
ERR=""
blob_push(){ # <file>  (into $REPO)
  local c
  c="$(curl -s -o /dev/null -w '%{http_code}' "${OCI_AUTH[@]}" -X POST -H 'Content-Type: application/octet-stream' \
    --data-binary "@$1" "$BASE/v2/$REPO/app/blobs/uploads/?digest=sha256:$(sha_of "$1")")"
  [ "$c" = 201 ] || ERR="${ERR} ${REPO} blob $(basename "$1")=${c};"
}
man_push(){ # <reference> <media type> <name>
  local c
  c="$(curl -s -o /dev/null -w '%{http_code}' "${OCI_AUTH[@]}" -X PUT -H "Content-Type: $2" \
    --data-binary "@$W/$3.man.json" "$BASE/v2/$REPO/app/manifests/$1")"
  [ "$c" = 201 ] || ERR="${ERR} PUT ${REPO}/app:$1 ($3)=${c};"
}
image(){ # <name>: config + one layer; body in $W/<name>.man.json
  local n="$1"
  printf '{"dtf":"%s","img":"%s"}' "$SFX" "$n" >"$W/$n.cfg"
  printf 'loh-layer-%s-%s\n' "$n" "$SFX" >"$W/$n.layer"
  blob_push "$W/$n.cfg"; blob_push "$W/$n.layer"
  jq -nc --arg cd "sha256:$(sha_of "$W/$n.cfg")" --argjson cs "$(wc -c <"$W/$n.cfg" | tr -d ' ')" \
         --arg ld "sha256:$(sha_of "$W/$n.layer")" --argjson ls "$(wc -c <"$W/$n.layer" | tr -d ' ')" \
    '{schemaVersion:2,mediaType:"application/vnd.oci.image.manifest.v1+json",
      config:{mediaType:"application/vnd.oci.image.config.v1+json",digest:$cd,size:$cs},
      layers:[{mediaType:"application/vnd.oci.image.layer.v1.tar",digest:$ld,size:$ls}]}' \
    | tr -d '\n' >"$W/$n.man.json"
}
index(){ # <name> <child media type> <child digest>...: body in $W/<name>.man.json
  local n="$1" ct="$2"; shift 2
  printf '%s\n' "$@" | jq -R . | jq -sc --arg ct "$ct" '{schemaVersion:2,mediaType:"application/vnd.oci.image.index.v1+json",
    manifests:[.[] | {mediaType:$ct,digest:.,size:10,platform:{architecture:"amd64",os:"linux"}}]}' \
    | tr -d '\n' >"$W/$n.man.json"
}
dig(){ echo "sha256:$(sha_of "$W/$1.man.json")"; }
pull(){ # <reference> <accept> -> status (from $REPO)
  curl -s -o /dev/null -w '%{http_code}' "${OCI_AUTH[@]}" -H "Accept: $2" "$BASE/v2/$REPO/app/manifests/$1"
}
live_rows(){ # <repo id> <digest> -> live manifest artifact rows for it
  psql_q "SELECT count(*) FROM artifacts WHERE repository_id='$1' AND is_deleted = false AND storage_key = 'oci-manifests/$2'"
}
mkrepo(){ # <key> -> id
  req POST /api/v1/repositories "$(jq -nc --arg k "$1" '{key:$k,name:$k,format:"docker",repo_type:"local",is_public:false}')"
  jqr '.id // empty' <<<"$BODY"
}
# age <repo id> <fresh tag>...: backdate every row but the fresh tags' (and
# every download) 60 days
age(){
  local id="$1"; shift
  local keep; keep="$(printf "'v2/app/manifests/%s'," "$@")"; keep="${keep%,}"
  local tags; tags="$(printf "'%s'," "$@")"; tags="${tags%,}"
  # The pulls before the sweep count as downloads; backdate them too.
  psql_q "UPDATE download_statistics SET downloaded_at = NOW() - INTERVAL '60 days' WHERE artifact_id IN (SELECT id FROM artifacts WHERE repository_id = '${id}')" >/dev/null
  psql_q "UPDATE oci_tags SET created_at = NOW() - INTERVAL '60 days', updated_at = NOW() - INTERVAL '60 days' WHERE repository_id = '${id}' AND tag NOT IN (${tags})" >/dev/null
  psql_q "WITH u AS (UPDATE artifacts SET created_at = NOW() - INTERVAL '60 days' WHERE repository_id = '${id}' AND path NOT IN (${keep}) AND is_deleted = false RETURNING 1) SELECT count(*) FROM u"
}
# policy <repo id> <type> <label> -> id
policy(){
  req POST /api/v1/admin/lifecycle "$(jq -nc --arg n "loh-$3-${SFX}" --arg r "$1" --arg t "$2" \
    '{name:$n,policy_type:$t,config:{days:30},repository_ids:[$r],enabled:true}')"
  jqr '.id // empty' <<<"$BODY"
}
# execute <policy id> [dry]: sets EX_CODE, MATCHED, REMOVED
execute(){
  local verb=execute; [ "${2:-}" = dry ] && verb=preview
  req POST "/api/v1/admin/lifecycle/$1/${verb}"
  EX_CODE="$CODE"; MATCHED="$(jqr '.artifacts_matched // empty' <<<"$BODY")"; REMOVED="$(jqr '.artifacts_removed // empty' <<<"$BODY")"
}

begin_suite "lifecycle-oci-held-child"

begin_test "setup: admin login, two docker repositories, the image fixture"
TOK="$(curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"${ADMIN_PASS}\"}" | jqr '.access_token // .token // empty')"
[ -n "$TOK" ] || { infra_fail "admin login failed at $BASE"; end_suite; exit 1; }
REPO_A="loha${SFX}"; REPO_B="lohb${SFX}"
ID_A="$(mkrepo "$REPO_A")"; ID_B="$(mkrepo "$REPO_B")"
echo "-- repositories ${ID_A:-?} ${ID_B:-?}"
if [ -z "$ID_A" ] || [ -z "$ID_B" ]; then infra_fail "repository setup failed"; end_suite; exit 1; fi

# Repository A: app:live -> amd, arm; app:top -> mid -> leaf; orphan; app:gone -> gonechild.
REPO="$REPO_A"
image amd; image arm; D_AMD="$(dig amd)"; D_ARM="$(dig arm)"
man_push "$D_AMD" "$MT" amd; man_push "$D_ARM" "$MT" arm
index live "$MT" "$D_AMD" "$D_ARM"
image leaf; D_LEAF="$(dig leaf)"; man_push "$D_LEAF" "$MT" leaf
index mid "$MT" "$D_LEAF"; D_MID="$(dig mid)"; man_push "$D_MID" "$IT" mid
index top "$IT" "$D_MID"
image orphan; D_ORPHAN="$(dig orphan)"; man_push "$D_ORPHAN" "$MT" orphan
image gonechild; D_GONECHILD="$(dig gonechild)"; man_push "$D_GONECHILD" "$MT" gonechild
index gone "$MT" "$D_GONECHILD"; man_push gone "$IT" gone
# The fresh indexes go last: every child exists before its index, as a real
# multi-arch push does.
man_push live "$IT" live; man_push top "$IT" top
HELD_A="$D_AMD $D_ARM $D_MID $D_LEAF"
PRE_A=""; for d in $HELD_A $D_ORPHAN $D_GONECHILD; do PRE_A="${PRE_A}$(pull "$d" "$MT,$IT") "; done
PRE_A="${PRE_A}$(pull gone "$IT")"

# Repository B: app:live -> one child pushed by digest.
REPO="$REPO_B"
image solo; D_SOLO="$(dig solo)"; man_push "$D_SOLO" "$MT" solo
index liveb "$MT" "$D_SOLO"; man_push live "$IT" liveb
PRE_B="$(pull "$D_SOLO" "$MT")"

sleep 2 # download rows are written after the response
AGED_A="$(age "$ID_A" live top)"; AGED_B="$(age "$ID_B" live)"
POL_A="$(policy "$ID_A" max_age_days a)"; POL_B="$(policy "$ID_B" no_downloads_days b)"
note "push errors: ${ERR:-none}; pulls before A [${PRE_A}] B [${PRE_B}]; aged A ${AGED_A} B ${AGED_B}; policies ${POL_A:-?} ${POL_B:-?}"
if [ -n "$ERR" ] || [ -z "$POL_A" ] || [ -z "$POL_B" ]; then infra_fail "fixture incomplete: ${ERR} policies '${POL_A}' '${POL_B}'"; end_suite; exit 1; fi
pass

begin_test "CONTROL: every manifest pulls before the sweep, and the aging touched every row but the two fresh indexes"
reset_case
note "A [${PRE_A}] B [${PRE_B}]; aged A ${AGED_A} (want 7) B ${AGED_B} (want 1)"
[ "$PRE_A" = "200 200 200 200 200 200 200" ] || fail_g "repository A pulls before the sweep: [${PRE_A}]"
[ "$PRE_B" = 200 ] || fail_g "repository B's child answered ${PRE_B} before the sweep"
[ "$AGED_A" = 7 ] || fail_g "aging touched ${AGED_A} rows of A, want 7"
[ "$AGED_B" = 1 ] || fail_g "aging touched ${AGED_B} rows of B, want 1"
finish_case "the fixture is not as expected"

# ---- run 1 of the max_age_days policy on A (dry run first) -----------------
REPO="$REPO_A"
execute "$POL_A" dry; DRY_CODE="$EX_CODE"; DRY_MATCHED="$MATCHED"
execute "$POL_A"; RUN1_CODE="$EX_CODE"; RUN1_MATCHED="$MATCHED"; RUN1_REMOVED="$REMOVED"
POST_A=""; for d in $HELD_A; do POST_A="${POST_A}$(pull "$d" "$MT,$IT") "; done; POST_A="${POST_A% }"
ROWS_A=""; for d in $HELD_A; do ROWS_A="${ROWS_A}$(live_rows "$ID_A" "$d") "; done; ROWS_A="${ROWS_A% }"
LIVE_PULL="$(pull live "$IT")"; TOP_PULL="$(pull top "$IT")"
ORPHAN_PULL="$(pull "$D_ORPHAN" "$MT")"; GONE_PULL="$(pull gone "$IT")"
GONECHILD_ROWS1="$(live_rows "$ID_A" "$D_GONECHILD")"

begin_test "FIX #6588: the max_age_days dry run and run spare the held children (3 removed: the orphan, the aged index and its child)"
reset_case
note "dry run ${DRY_CODE} matched ${DRY_MATCHED}; run ${RUN1_CODE} matched ${RUN1_MATCHED} removed ${RUN1_REMOVED} (main also takes amd, arm, mid and leaf: 7)"
is_2xx "$DRY_CODE" && is_2xx "$RUN1_CODE" || fail_g "execute answered ${DRY_CODE} / ${RUN1_CODE}"
[ "$DRY_MATCHED" = 3 ] || fail_g "the dry run matched ${DRY_MATCHED}, want 3"
[ "$RUN1_REMOVED" = 3 ] || fail_g "the run removed ${RUN1_REMOVED}, want 3"
finish_case "the sweep selected manifests a live index still references"

begin_test "FIX #6588: every child of a live index (two platforms, a nested index and its leaf) still pulls by digest after the sweep"
reset_case
note "amd arm mid leaf: GET by digest [${POST_A}], live rows [${ROWS_A}]"
[ "$POST_A" = "200 200 200 200" ] || fail_g "a held child answers by digest: [${POST_A}] (want all 200)"
[ "$ROWS_A" = "1 1 1 1" ] || fail_g "a held child's row was trashed: [${ROWS_A}]"
finish_case "a pull of the multi-arch image fails on a platform the sweep trashed"

begin_test "CONTROL: the fresh indexes pull; the orphan and the aged index are trashed"
reset_case
note "GET app:live ${LIVE_PULL}, app:top ${TOP_PULL}, orphan by digest ${ORPHAN_PULL}, app:gone ${GONE_PULL}"
[ "$LIVE_PULL" = 200 ] && [ "$TOP_PULL" = 200 ] || fail_g "a fresh index answered ${LIVE_PULL} / ${TOP_PULL}"
[ "$ORPHAN_PULL" = 404 ] || fail_g "the expired orphan answered ${ORPHAN_PULL}, want 404"
[ "$GONE_PULL" = 404 ] || fail_g "the expired index app:gone answered ${GONE_PULL}, want 404"
finish_case "the sweep did not do its ordinary work"

# ---- run 2: nothing is left to take -----------------------------------------
execute "$POL_A"; RUN2_CODE="$EX_CODE"; RUN2_REMOVED="$REMOVED"
GONECHILD_PULL="$(pull "$D_GONECHILD" "$MT")"

begin_test "CONTROL: the child of the aged index goes with it in the same run, and a second run removes nothing"
reset_case
note "gonechild live rows after run 1 ${GONECHILD_ROWS1}; GET by digest ${GONECHILD_PULL}; run 2 ${RUN2_CODE} removed ${RUN2_REMOVED}"
is_2xx "$RUN2_CODE" || fail_g "the second run answered ${RUN2_CODE}"
[ "$GONECHILD_ROWS1" = 0 ] || fail_g "the child of the removed index survived the run that removed its index"
[ "$GONECHILD_PULL" = 404 ] || fail_g "the child of the removed index answered ${GONECHILD_PULL}, want 404"
[ "$RUN2_REMOVED" = 0 ] || fail_g "the second run removed ${RUN2_REMOVED}, want 0"
finish_case "an index removed by a sweep does not take its children with it"

# ---- repository B: no_downloads_days --------------------------------------
REPO="$REPO_B"
execute "$POL_B"; B_CODE="$EX_CODE"; B_REMOVED="$REMOVED"
B_PULL="$(pull "$D_SOLO" "$MT")"; B_LIVE="$(pull live "$IT")"; B_ROWS="$(live_rows "$ID_B" "$D_SOLO")"

begin_test "FIX #6588: a no_downloads_days sweep spares the idle child of a live index"
reset_case
note "run ${B_CODE} removed ${B_REMOVED} (main 1); child live rows ${B_ROWS}; GET child by digest ${B_PULL}; GET app:live ${B_LIVE}"
is_2xx "$B_CODE" || fail_g "execute answered ${B_CODE}"
[ "$B_REMOVED" = 0 ] || fail_g "the sweep removed ${B_REMOVED}, want 0"
[ "$B_PULL" = 200 ] || fail_g "the held child answered ${B_PULL} by digest"
[ "$B_LIVE" = 200 ] || fail_g "app:live answered ${B_LIVE}"
finish_case "a no_downloads_days sweep trashed a child a live index references"

# ---- the documented repair for children trashed before the fix ------------
# docs/operations/oci-manifests-reconcile.md, "Children trashed before
# 1.13.0", scoped to repository B. On main it brings back the child the sweep
# trashed; on the fix there is nothing to restore. Either way the child pulls.
REPAIR="$(docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tAqc "
WITH held AS (
    SELECT DISTINCT c.id, c.repository_id, pt.name AS image, c.version AS digest
    FROM artifacts c
    JOIN oci_manifest_refs r ON r.repository_id = c.repository_id AND r.child_digest = c.version
    JOIN oci_tags pt ON pt.repository_id = r.repository_id AND pt.manifest_digest = r.parent_digest
                    AND c.path = 'v2/' || pt.name || '/manifests/' || c.version
    JOIN artifacts pa ON pa.repository_id = pt.repository_id
                     AND pa.path = 'v2/' || pt.name || '/manifests/' || pt.tag
                     AND pa.version = pt.tag AND pa.is_deleted = false
    WHERE c.is_deleted AND c.storage_key = 'oci-manifests/' || c.version
    AND c.repository_id = '${ID_B}'
), restored AS (
    UPDATE artifacts a SET is_deleted = false FROM held WHERE a.id = held.id
    RETURNING held.repository_id, held.image, held.digest
), refs AS (
    INSERT INTO oci_tags (repository_id, name, tag, manifest_digest, manifest_content_type)
    SELECT r.repository_id, r.image, r.digest, r.digest, m.content_type
    FROM restored r JOIN oci_manifests m ON m.repository_id = r.repository_id AND m.digest = r.digest
    ON CONFLICT (repository_id, name, tag) DO NOTHING
), links AS (
    INSERT INTO oci_image_manifests (repository_id, image, digest)
    SELECT r.repository_id, r.image, r.digest
    FROM restored r JOIN oci_manifests m ON m.repository_id = r.repository_id AND m.digest = r.digest
    ON CONFLICT DO NOTHING
)
SELECT count(*) FROM restored" 2>&1 | tr -d '[:space:]')"
R_PULL="$(pull "$D_SOLO" "$MT")"

begin_test "CONTROL: the documented repair query runs, and afterwards the child of the live index pulls by digest"
reset_case
note "repair restored ${REPAIR} row(s) (main 1, fix 0); GET child by digest ${R_PULL}"
case "$REPAIR" in 0|1) ;; *) fail_g "the repair query failed or restored '${REPAIR}' rows" ;; esac
[ "$R_PULL" = 200 ] || fail_g "after the repair the child answered ${R_PULL}"
finish_case "the documented repair for children trashed before #6588 does not work"

req DELETE "/api/v1/admin/lifecycle/${POL_A}"; req DELETE "/api/v1/admin/lifecycle/${POL_B}"
end_suite
