#!/usr/bin/env bash
# =============================================================================
# tiers/oci-image-under-two-names/oracle.sh  (artifact-keeper#6845, #7246)
#   One image under two names in one OCI repository is sized once, each name
#   counts its own pulls, and a deleted name leaves the Packages listing. See
#   the manifest for the gates.
# =============================================================================
# run.sh has stood up `storage.filesystem` and exported BASE_URL, ADMIN_USER,
# ADMIN_PASS, RUN_ID, DTF_SLOT, COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"; : "${DTF_SLOT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
# common.sh turns on `set -e`, every probe below is judged explicitly.
set +e

SUF="${RUN_ID##*-}-$$"
REPO="oin-${DTF_SLOT}-${SUF}"
A="size-repro/a"
B="size-repro/b"
MT='application/vnd.oci.image.manifest.v1+json'
IT='application/vnd.oci.image.index.v1+json'

WORK="$(mktemp -d -t dtf-oin-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

jqr() { jq -r "$1" 2>/dev/null || true; }
sha_of() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1 || true; }
size_of() { wc -c < "$1" 2>/dev/null | tr -d '[:space:]' || true; }
snip() { head -c 300 "$1" 2>/dev/null | tr -d '\n'; }
code_to_file() { # URL OUTFILE [curl args...]
  local url="$1" out="$2"; shift 2
  curl -s -o "$out" -w '%{http_code}' "${CURL_TIMEOUT_ARGS[@]}" --path-as-is "$@" "$url" 2>/dev/null || echo 000
}
api() { # PATH OUTFILE [curl args...] (admin bearer)
  local p="$1" out="$2"; shift 2
  code_to_file "${BASE_URL}$p" "$out" -H "Authorization: Bearer ${ADMIN_TOKEN}" "$@"
}
v2() { # IMAGE SUBPATH OUTFILE [curl args...] (HTTP Basic, as a docker client)
  local img="$1" sub="$2" out="$3"; shift 3
  code_to_file "${BASE_URL}/v2/${REPO}/${img}/${sub}" "$out" -u "admin:${ADMIN_PASS}" "$@"
}

ERR=""
MOUNTED=0
blob_push() { # IMAGE FILE
  local c; c="$(v2 "$1" "blobs/uploads/?digest=sha256:$(sha_of "$2")" "$WORK/up" -X POST \
    -H 'Content-Type: application/octet-stream' --data-binary "@$2")"
  [ "$c" = "201" ] || ERR="${ERR} blob $(basename "$2") under $1=${c};"
}
blob_mount() { # IMAGE FROM_IMAGE FILE: crane's cross-name mount, an upload when declined
  local c; c="$(v2 "$1" "blobs/uploads/?mount=sha256:$(sha_of "$3")&from=${REPO}/$2" "$WORK/up" -X POST)"
  if [ "$c" = "201" ]; then MOUNTED=$((MOUNTED + 1)); else blob_push "$1" "$3"; fi
}
man_put() { # IMAGE REFERENCE MEDIA_TYPE FILE
  local c; c="$(v2 "$1" "manifests/$2" "$WORK/put" -X PUT -H "Content-Type: $3" --data-binary "@$4")"
  [ "$c" = "201" ] || ERR="${ERR} PUT $1:$2=${c} $(snip "$WORK/put");"
}

# The image: per platform a config and a layer, a manifest over them, and an
# index over both manifests. IMG_SIZE is the children's configs and layers,
# each counted once.
IMG_SIZE=0
CHILDREN=()
BLOB_FILES=()
for arch in amd64 arm64; do
  printf '{"architecture":"%s","os":"linux","dtf":"%s","issue":6845}' "$arch" "$SUF" > "$WORK/$arch.cfg"
  for _ in $(seq 1 64); do printf '6845 layer bytes for %s %s\n' "$arch" "$SUF"; done > "$WORK/$arch.layer"
  jq -nc --arg cd "sha256:$(sha_of "$WORK/$arch.cfg")" --argjson cs "$(size_of "$WORK/$arch.cfg")" \
         --arg ld "sha256:$(sha_of "$WORK/$arch.layer")" --argjson ls "$(size_of "$WORK/$arch.layer")" \
    '{schemaVersion:2,mediaType:"application/vnd.oci.image.manifest.v1+json",
      config:{mediaType:"application/vnd.oci.image.config.v1+json",digest:$cd,size:$cs},
      layers:[{mediaType:"application/vnd.oci.image.layer.v1.tar",digest:$ld,size:$ls}]}' \
    | tr -d '\n' > "$WORK/$arch.man"
  IMG_SIZE=$((IMG_SIZE + $(size_of "$WORK/$arch.cfg") + $(size_of "$WORK/$arch.layer")))
  CHILDREN+=("sha256:$(sha_of "$WORK/$arch.man")")
  BLOB_FILES+=("$WORK/$arch.cfg" "$WORK/$arch.layer")
done
jq -nc --arg d0 "${CHILDREN[0]}" --argjson s0 "$(size_of "$WORK/amd64.man")" \
       --arg d1 "${CHILDREN[1]}" --argjson s1 "$(size_of "$WORK/arm64.man")" \
  '{schemaVersion:2,mediaType:"application/vnd.oci.image.index.v1+json",manifests:[
     {mediaType:"application/vnd.oci.image.manifest.v1+json",digest:$d0,size:$s0,platform:{architecture:"amd64",os:"linux"}},
     {mediaType:"application/vnd.oci.image.manifest.v1+json",digest:$d1,size:$s1,platform:{architecture:"arm64",os:"linux"}}]}' \
  | tr -d '\n' > "$WORK/index.man"
IDX="sha256:$(sha_of "$WORK/index.man")"

push_a() {
  local f arch
  for f in "${BLOB_FILES[@]}"; do blob_push "$A" "$f"; done
  for arch in amd64 arm64; do man_put "$A" "sha256:$(sha_of "$WORK/$arch.man")" "$MT" "$WORK/$arch.man"; done
  man_put "$A" 1 "$IT" "$WORK/index.man"
}
copy_to_b() {
  local f arch
  for f in "${BLOB_FILES[@]}"; do blob_mount "$B" "$A" "$f"; done
  for arch in amd64 arm64; do man_put "$B" "sha256:$(sha_of "$WORK/$arch.man")" "$MT" "$WORK/$arch.man"; done
  man_put "$B" 1 "$IT" "$WORK/index.man"
}
# "name=size ..." of the packages listed in the repository, sorted
packages() {
  local c; c="$(api "/api/v1/packages?repository_key=${REPO}&search=size-repro&per_page=100" "$WORK/pk.json")"
  [ "$c" = "200" ] || { echo "HTTP${c}"; return; }
  jqr '[.items[] | "\(.name)=\(.size_bytes)"] | sort | join(" ")' < "$WORK/pk.json"
}
# "name=downloads ..." of the packages listed in the repository, sorted
downloads() {
  local c; c="$(api "/api/v1/packages?repository_key=${REPO}&search=size-repro&per_page=100" "$WORK/dl.json")"
  [ "$c" = "200" ] || { echo "HTTP${c}"; return; }
  jqr '[.items[] | "\(.name)=\(.download_count)"] | sort | join(" ")' < "$WORK/dl.json"
}
# "image:tag=size ..." of the tags the Artifacts tab lists grouped by tag, sorted
grouped() {
  local c; c="$(api "/api/v1/repositories/${REPO}/artifacts?group_by=docker_tag&per_page=100" "$WORK/gt.json")"
  [ "$c" = "200" ] || { echo "HTTP${c}"; return; }
  jqr '[.docker_tags[] | "\(.image):\(.tag)=\(.total_size_bytes)"] | sort | join(" ")' < "$WORK/gt.json"
}

begin_suite "oci-image-under-two-names"

# ===========================================================================
# SETUP
# ===========================================================================
begin_test "setup: a docker repository, a two-platform image pushed as size-repro/a:1 and copied to size-repro/b:1"
auth_admin
c="$(api /api/v1/repositories "$WORK/mk.json" -X POST -H 'Content-Type: application/json' \
  -d "{\"key\":\"${REPO}\",\"name\":\"${REPO}\",\"format\":\"docker\",\"repo_type\":\"local\",\"is_public\":false}")"
case "$c" in 2??) ;; *) infra_fail "create ${REPO}=${c} $(snip "$WORK/mk.json")"; end_suite ;; esac
push_a
[ -z "$ERR" ] || { infra_fail "push of ${A}:1 failed:${ERR}"; end_suite; }
copy_to_b
[ -z "$ERR" ] || { infra_fail "copy to ${B}:1 failed:${ERR}"; end_suite; }
echo "   repo ${REPO}, index ${IDX}, children ${CHILDREN[*]}, image size ${IMG_SIZE}, ${MOUNTED} of ${#BLOB_FILES[@]} blobs mounted from a"
pass

WANT_BOTH="${A}=${IMG_SIZE} ${B}=${IMG_SIZE}"
WANT_A="${A}=${IMG_SIZE}"

# ===========================================================================
# #6845
# ===========================================================================
begin_test "FIX #6845: Packages sizes size-repro/a and size-repro/b once each, the children's configs and layers counted once"
got="$(packages)"
if [ "$got" = "$WANT_BOTH" ]; then pass; else
  fail "Packages: '${got}', want '${WANT_BOTH}' (main records b at twice the image size)"
fi

begin_test "FIX #6845: group_by=docker_tag sizes a:1 and b:1 once each"
want="${A}:1=${IMG_SIZE} ${B}:1=${IMG_SIZE}"
got="$(grouped)"
if [ "$got" = "$want" ]; then pass; else
  fail "grouped tags: '${got}', want '${want}' (main counts each child once per name holding it)"
fi

# ===========================================================================
# #7246
# ===========================================================================
begin_test "FIX #7246: after three pulls of size-repro/a:1 and one of size-repro/b:1, Packages counts a=3 and b=1"
PULLS=""
for img in "$A" "$A" "$A" "$B"; do
  PULLS="${PULLS} $(v2 "$img" manifests/1 "$WORK/pull.got" -H "Accept: ${IT}, ${MT}")"
done
want="${A}=3 ${B}=1"
# The download rows are written off the request path
for _ in $(seq 1 40); do
  got="$(downloads)"
  [ "$got" = "$want" ] && break
  sleep 0.25
done
if [ "${PULLS// 200/}" = "" ] && [ "$got" = "$want" ]; then pass; else
  fail "pulls:${PULLS} (want 200 each), Packages downloads: '${got}', want '${want}' (main gives each name the pulls of both)"
fi

begin_test "FIX #6845: after every artifact of size-repro/b is deleted, Packages lists only size-repro/a, at the image size"
c="$(api "/api/v1/repositories/${REPO}/artifacts?path_prefix=v2/${B}/&per_page=100" "$WORK/bl.json")"
B_PATHS="$(jqr '.items[].path' < "$WORK/bl.json" | sort)"
N="$(printf '%s\n' "$B_PATHS" | grep -c . || true)"
DEL=""
for p in $B_PATHS; do
  d="$(api "/api/v1/repositories/${REPO}/artifacts/${p}" "$WORK/del.json" -X DELETE)"
  DEL="${DEL} ${d}"
  [ "$d" = "200" ] || DEL="${DEL}($(snip "$WORK/del.json"))"
done
echo "   b's artifacts (list HTTP ${c}): $(printf '%s' "$B_PATHS" | tr '\n' ' '), DELETE:${DEL}"
left="$(api "/api/v1/repositories/${REPO}/artifacts?path_prefix=v2/${B}/&per_page=100" "$WORK/bl2.json" >/dev/null; jqr '.items | length' < "$WORK/bl2.json")"
got="$(packages)"
if [ "$N" = "3" ] && [ "${DEL// 200/}" = "" ] && [ "$left" = "0" ] && [ "$got" = "$WANT_A" ]; then pass; else
  fail "b's artifacts=${N} (want the index and two children), DELETE:${DEL} (want 200 each), left=${left}, Packages: '${got}', want '${WANT_A}' (main keeps the deleted name listed while a holds the index digest)"
fi

begin_test "FIX #6845: after the image is pushed again under size-repro/a, size-repro/b stays out of Packages"
ERR=""
push_a
got="$(packages)"
if [ -z "$ERR" ] && [ "$got" = "$WANT_A" ]; then pass; else
  fail "re-push:${ERR:- ok}, Packages: '${got}', want '${WANT_A}'"
fi

# ===========================================================================
# CONTROL
# ===========================================================================
begin_test "CONTROL: size-repro/a:1 still pulls (index by tag, children by digest, blobs byte-identical) and stays grouped at the image size"
ERR=""
c="$(v2 "$A" manifests/1 "$WORK/idx.got" -D "$WORK/idx.h" -H "Accept: ${IT}, ${MT}")"
dcd="$(grep -i '^docker-content-digest:' "$WORK/idx.h" 2>/dev/null | head -1 | cut -d' ' -f2- | tr -d '\r' || true)"
{ [ "$c" = "200" ] && [ "$dcd" = "$IDX" ] && cmp -s "$WORK/idx.got" "$WORK/index.man"; } || ERR="${ERR} index by tag=${c} digest=${dcd};"
for d in "${CHILDREN[@]}"; do
  c="$(v2 "$A" "manifests/$d" "$WORK/ch.got" -H "Accept: ${MT}")"
  { [ "$c" = "200" ] && [ "sha256:$(sha_of "$WORK/ch.got")" = "$d" ]; } || ERR="${ERR} child ${d}=${c};"
done
for f in "${BLOB_FILES[@]}"; do
  c="$(v2 "$A" "blobs/sha256:$(sha_of "$f")" "$WORK/blob.got" -L)"
  { [ "$c" = "200" ] && cmp -s "$WORK/blob.got" "$f"; } || ERR="${ERR} blob $(basename "$f")=${c};"
done
want="${A}:1=${IMG_SIZE}"
got="$(grouped)"
if [ -z "$ERR" ] && [ "$got" = "$want" ]; then pass; else
  fail "pull:${ERR:- ok}, grouped tags: '${got}', want '${want}'"
fi

end_suite
