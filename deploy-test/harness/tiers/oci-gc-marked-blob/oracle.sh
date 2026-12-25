#!/usr/bin/env bash
# =============================================================================
# tiers/oci-gc-marked-blob/oracle.sh
#   artifact-keeper#6970: a blob the GC marked for its sweep is not reported
#   present (HEAD) and not mounted, so a push never relies on bytes the sweep
#   is about to delete. See the manifest for the profiles and the gates.
#
# run.sh exported BASE_URL, DB_CONTAINER, ADMIN_PASS, RUN_ID, DTF_SLOT,
# JUNIT_OUTPUT_DIR, COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${DB_CONTAINER:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"
: "${DTF_SLOT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"

BASE="$BASE_URL"
DBC="$DB_CONTAINER"
BACKEND_CTR="${DB_CONTAINER%-db}-backend"
MARK_WAIT_SECS=480   # GC scheduler start (120 to 150 s after boot) plus ticks, with room

setup_workdir
W="$WORK_DIR"

# Every probe swallows its own failure; the assertion that reads the value judges it.
jqr(){ jq -r "$1" 2>/dev/null || true; }
psql_q(){ docker exec "$DBC" psql -U registry -d artifact_registry -tAc "$1" 2>/dev/null | tr -d '[:space:]' || true; }
psql_x(){ docker exec "$DBC" psql -U registry -d artifact_registry -v ON_ERROR_STOP=1 -tAc "$1" >/dev/null 2>&1; }
sha_of(){ sha256sum "$1" 2>/dev/null | awk '{print $1}' || true; }

FAILS=0
DETAIL=""
fail_g(){ echo "   !!! GATE-FAIL: $1"; FAILS=$((FAILS+1)); DETAIL="${DETAIL}GATE-FAIL: $1
"; }
note(){ echo "   $1"; DETAIL="${DETAIL}$1
"; }
reset_case(){ FAILS=0; DETAIL=""; }
finish_case(){ if [ "$FAILS" -eq 0 ]; then pass; else fail "$1" "$DETAIL"; fi; }

OCI_AUTH=()
code(){ curl -s --max-time 60 -o /dev/null -w '%{http_code}' "${OCI_AUTH[@]}" "$@" || true; }
blob_push(){ # <repo> <image> <file> -> HTTP code
  code -X POST -H 'Content-Type: application/octet-stream' --data-binary "@$3" \
    "$BASE/v2/$1/$2/blobs/uploads/?digest=sha256:$(sha_of "$3")"
}
# push_image <repo> <image> <tag> <layer-file> -> "<cfg> <layer> <manifest>" codes
push_image(){
  local repo="$1" img="$2" tag="$3" layer="$4" cfg="$W/$2.cfg.json" man="$W/$2.man.json" c1 c2 c3
  printf '{"dtf":"%s","img":"%s"}' "$SUF" "$img" > "$cfg"
  c1="$(blob_push "$repo" "$img" "$cfg")"
  c2="$(blob_push "$repo" "$img" "$layer")"
  jq -nc --arg cd "sha256:$(sha_of "$cfg")" --argjson cs "$(wc -c < "$cfg" | tr -d ' ')" \
         --arg ld "sha256:$(sha_of "$layer")" --argjson ls "$(wc -c < "$layer" | tr -d ' ')" \
    '{schemaVersion:2,mediaType:"application/vnd.oci.image.manifest.v1+json",
      config:{mediaType:"application/vnd.oci.image.config.v1+json",digest:$cd,size:$cs},
      layers:[{mediaType:"application/vnd.oci.image.layer.v1.tar",digest:$ld,size:$ls}]}' > "$man"
  c3="$(code -X PUT -H 'Content-Type: application/vnd.oci.image.manifest.v1+json' \
    --data-binary "@$man" "$BASE/v2/$repo/$img/manifests/$tag")"
  echo "$c1 $c2 $c3"
}
blob_head(){ code -I "$BASE/v2/$1/$2/blobs/$3"; }
blob_get(){ code "$BASE/v2/$1/$2/blobs/$3"; }
mount(){ # <target repo/image> <digest> <source repo/image> -> HTTP code
  code -X POST "$BASE/v2/$1/blobs/uploads/?mount=$2&from=$3"
}
marked(){ # <repo id> <digest> -> t | f | "" (no row)
  psql_q "SELECT pending_delete_at IS NOT NULL FROM oci_blobs WHERE repository_id='$1' AND digest='$2';"
}
rows(){ psql_q "SELECT count(*) FROM oci_blobs WHERE repository_id='$1' AND digest='$2';"; }

# =============================================================================
begin_suite "oci-gc-marked-blob"

begin_test "setup: admin login, two docker repositories on MinIO, a deleted image and a live one; the GC marks the deleted image's layer"
TOK="$(curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"${ADMIN_PASS}\"}" | jqr '.access_token // .token // empty')"
if [ -z "$TOK" ]; then infra_fail "admin login failed at $BASE"; end_suite; fi
OCI_AUTH=(-u "admin:${ADMIN_PASS}")
SUF="${RUN_ID##*-}-$$"
R_SRC="gcm-src-${DTF_SLOT}-${SUF}"; R_DST="gcm-dst-${DTF_SLOT}-${SUF}"
mk(){ # <key> -> id
  curl -s -X POST "$BASE/api/v1/repositories" -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' \
    -d "$(jq -nc --arg k "$1" '{key:$k,name:$k,format:"docker",repo_type:"local",is_public:false}')" \
    | jqr '.id // empty'
}
ID_SRC="$(mk "$R_SRC")"; ID_DST="$(mk "$R_DST")"
if [ -z "$ID_SRC" ] || [ -z "$ID_DST" ]; then infra_fail "could not create the docker repositories"; end_suite; fi
printf 'gcm-marked-%s\n' "$SUF" > "$W/marked.bin"; printf 'gcm-live-%s\n' "$SUF" > "$W/live.bin"
L="sha256:$(sha_of "$W/marked.bin")"; K="sha256:$(sha_of "$W/live.bin")"
pa="$(push_image "$R_SRC" gone v1 "$W/marked.bin")"; pb="$(push_image "$R_SRC" live v1 "$W/live.bin")"
case "$pa $pb" in "201 201 201 201 201 201") ;; *) infra_fail "OCI pushes were (cfg layer manifest) ${pa} / ${pb}"; end_suite;; esac
d="$(code -X DELETE "$BASE/v2/${R_SRC}/gone/manifests/v1")"
case "$d" in 202|200|204) ;; *) infra_fail "deleting gone:v1 was HTTP ${d}"; end_suite;; esac
# Only the age floor is skipped with SQL: marking is left to the scheduled tick.
psql_x "UPDATE oci_blobs SET created_at = NOW() - interval '1 hour' WHERE repository_id='${ID_SRC}' AND digest='${L}';" \
  || { infra_fail "could not age the layer row"; end_suite; }
T0="$(date +%s)"; m=""
while [ $(( $(date +%s) - T0 )) -lt "$MARK_WAIT_SECS" ]; do
  m="$(marked "$ID_SRC" "$L")"
  [ "$m" = "t" ] && break
  sleep 3
done
echo "-- repos ${R_SRC} ${R_DST}; marked layer ${L} after $(( $(date +%s) - T0 ))s: '${m}'"
if [ "$m" != "t" ]; then
  NOTREADY="$(docker logs "$BACKEND_CTR" 2>&1 | grep -a -c 'Blob GC: manifest_blob_refs is incomplete\|Blob GC: could not verify' || true)"
  TICKS="$(docker logs "$BACKEND_CTR" 2>&1 | grep -a -c 'Running scheduled storage garbage collection' || true)"
  infra_fail "the GC did not mark the layer within ${MARK_WAIT_SECS}s (row state '${m}', GC ticks ${TICKS:-0}, readiness warnings ${NOTREADY:-0})"
  end_suite
fi
pass

begin_test "CONTROL: the marked layer is still stored and downloads (GET 200), it is marked, not swept"
reset_case
g="$(blob_get "$R_SRC" gone "$L")"
note "GET marked layer: HTTP ${g}, row marked '$(marked "$ID_SRC" "$L")'"
[ "$g" = "200" ] || fail_g "the marked layer does not download (HTTP ${g}), the sweep may have run"
finish_case "the marked layer is not stored"

begin_test "FIX #6970: HEAD on a blob marked for the sweep answers 404, so a client uploads it instead of relying on it"
reset_case
h="$(blob_head "$R_SRC" gone "$L")"
note "HEAD marked layer: HTTP ${h}"
[ "$h" = "404" ] || fail_g "HEAD on the marked layer answered ${h}: a client skips the upload and the sweep then deletes the bytes"
finish_case "#6970: HEAD reports a blob marked for the sweep as present"

begin_test "FIX #6970: a mount of the marked layer into another image of the same repository opens an upload session (202)"
reset_case
s="$(mount "${R_SRC}/other" "$L" "${R_SRC}/gone")"
note "same-repository mount: HTTP ${s}"
[ "$s" = "202" ] || fail_g "the same-repository mount of the marked layer answered ${s}, expected 202"
finish_case "#6970: a same-repository mount relies on a blob marked for the sweep"

begin_test "FIX #6970: a cross-repository mount of the marked layer opens an upload session (202) and registers nothing in the target"
reset_case
c="$(mount "${R_DST}/gone" "$L" "${R_SRC}/gone")"; r="$(rows "$ID_DST" "$L")"
note "cross-repository mount: HTTP ${c}, target oci_blobs rows ${r}"
[ "$c" = "202" ] || fail_g "the cross-repository mount of the marked layer answered ${c}, expected 202"
[ "$r" = "0" ] || fail_g "the target recorded ${r} oci_blobs row(s) for a blob the sweep is about to delete"
finish_case "#6970: a cross-repository mount relies on a blob marked for the sweep"

begin_test "CONTROL: a live layer answers HEAD 200 and mounts across repositories (201)"
reset_case
h="$(blob_head "$R_SRC" live "$K")"; c="$(mount "${R_DST}/live" "$K" "${R_SRC}/live")"; r="$(rows "$ID_DST" "$K")"
note "live layer: HEAD ${h}, cross-repository mount ${c}, target rows ${r}, source marked '$(marked "$ID_SRC" "$K")'"
[ "$h" = "200" ] || fail_g "HEAD on the live layer answered ${h}"
[ "$c" = "201" ] || fail_g "the cross-repository mount of the live layer answered ${c}"
[ "$r" = "1" ] || fail_g "the mount recorded ${r} target row(s), expected 1"
finish_case "live layers are no longer reported or mounted"

begin_test "CONTROL: re-uploading the marked layer is 201 and clears the mark, HEAD answers 200 again"
reset_case
u="$(blob_push "$R_SRC" gone "$W/marked.bin")"; m="$(marked "$ID_SRC" "$L")"; h="$(blob_head "$R_SRC" gone "$L")"
note "re-upload HTTP ${u}, marked after '${m}', HEAD ${h}"
[ "$u" = "201" ] || fail_g "re-uploading the marked layer answered ${u}"
[ "$m" = "f" ] || fail_g "the re-upload left the mark ('${m}')"
[ "$h" = "200" ] || fail_g "HEAD after the re-upload answered ${h}"
finish_case "a re-upload does not resurrect a marked blob"

end_suite
