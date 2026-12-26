#!/usr/bin/env bash
# =============================================================================
# tiers/oci-index-platform-count/oracle.sh  (artifact-keeper-web#1339)
# =============================================================================
# run.sh has stood up `storage.filesystem` with RATE_LIMIT_ENABLED=false and
# exported BASE_URL, ADMIN_USER, ADMIN_PASS, RUN_ID, DTF_SLOT, RELEASE_GATE=1,
# JUNIT_OUTPUT_DIR and COMMON_SH.
#
# The Docker tag listing counts an index's image platforms without its
# attestation manifests. See the manifest for the bug.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${DTF_SLOT:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
set +e

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

SUF="${RUN_ID##*-}-$$"
SLUG="${DTF_SLOT}${SUF//[^0-9a-z]/}"
REPO="oipc-${SLUG}"
IMG="aktest/app"
MT_OCI='application/vnd.oci.image.manifest.v1+json'
MT_INDEX='application/vnd.oci.image.index.v1+json'

# code OUT CURL_ARGS... -> HTTP status, body in OUT
code() {
  local out="$1"; shift
  curl -s $CURL_TIMEOUT --path-as-is -o "$out" -w '%{http_code}' "$@" 2>/dev/null || echo 000
}
admin() { code "$@" -H "Authorization: Bearer ${ADMIN_TOKEN}"; }
sha_of() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }
size_of() { wc -c < "$1" | tr -d '[:space:]'; }

begin_suite "oci-index-platform-count"
auth_admin

admin "${WORK}/repo" -X POST -H 'Content-Type: application/json' \
  -d "{\"key\":\"${REPO}\",\"name\":\"${REPO}\",\"format\":\"docker\",\"repo_type\":\"local\",\"is_public\":false}" \
  "${BASE_URL}/api/v1/repositories" >/dev/null
if [ -z "$(jq -r '.id // empty' "${WORK}/repo" 2>/dev/null)" ]; then
  begin_test "setup: create the repository"
  infra_fail "$(head -c 300 "${WORK}/repo")"
  end_suite
fi

PUSH=""
put_blob() { # FILE
  local c
  c="$(admin /dev/null -X POST -H 'Content-Type: application/octet-stream' --data-binary "@$1" \
    "${BASE_URL}/v2/${REPO}/${IMG}/blobs/uploads/?digest=sha256:$(sha_of "$1")")"
  [[ "$c" == 2?? ]] || PUSH="${PUSH} blob=${c}"
}
put_manifest() { # FILE MEDIA_TYPE REF
  local c
  c="$(admin "${WORK}/put" -X PUT -H "Content-Type: $2" --data-binary "@$1" \
    "${BASE_URL}/v2/${REPO}/${IMG}/manifests/$3")"
  [[ "$c" == 2?? ]] || PUSH="${PUSH} $3=${c}"
}
# image NAME -> pushes a one-layer image manifest by digest, writes its
# descriptor fields to ${WORK}/NAME.{digest,size}
image() {
  printf '{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]},"note":"%s-%s"}' "$1" "$SLUG" > "${WORK}/$1.cfg"
  printf 'dtf-oipc-%s-%s' "$1" "$SLUG" > "${WORK}/$1.layer"
  put_blob "${WORK}/$1.cfg"
  put_blob "${WORK}/$1.layer"
  printf '{"schemaVersion":2,"mediaType":"%s","config":{"mediaType":"application/vnd.oci.image.config.v1+json","size":%s,"digest":"sha256:%s"},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","size":%s,"digest":"sha256:%s"}]}' \
    "$MT_OCI" "$(size_of "${WORK}/$1.cfg")" "$(sha_of "${WORK}/$1.cfg")" "$(size_of "${WORK}/$1.layer")" "$(sha_of "${WORK}/$1.layer")" > "${WORK}/$1"
  echo "sha256:$(sha_of "${WORK}/$1")" > "${WORK}/$1.digest"
  size_of "${WORK}/$1" > "${WORK}/$1.size"
  put_manifest "${WORK}/$1" "$MT_OCI" "$(cat "${WORK}/$1.digest")"
}
# entries ARCH... -> ${WORK}/entries, the index `manifests` of one image per
# arch, each with its BuildKit attestation manifest (no subshell, so a failed
# push reaches PUSH)
entries() {
  local arch out=""
  for arch in "$@"; do
    image "img-${arch}"
    image "att-${arch}"
    out="${out}${out:+,}$(jq -cn --arg d "$(cat "${WORK}/img-${arch}.digest")" --argjson s "$(cat "${WORK}/img-${arch}.size")" --arg a "$arch" --arg m "$MT_OCI" \
      '{mediaType:$m,digest:$d,size:$s,platform:{architecture:$a,os:"linux"}}')"
    out="${out},$(jq -cn --arg d "$(cat "${WORK}/att-${arch}.digest")" --argjson s "$(cat "${WORK}/att-${arch}.size")" --arg r "$(cat "${WORK}/img-${arch}.digest")" --arg m "$MT_OCI" \
      '{mediaType:$m,digest:$d,size:$s,platform:{architecture:"unknown",os:"unknown"},annotations:{"vnd.docker.reference.type":"attestation-manifest","vnd.docker.reference.digest":$r}}')"
  done
  echo "$out" > "${WORK}/entries"
}
index() { # TAG ARCH...
  local tag="$1"; shift
  entries "$@"
  printf '{"schemaVersion":2,"mediaType":"%s","manifests":[%s]}' "$MT_INDEX" "$(cat "${WORK}/entries")" > "${WORK}/index-${tag}"
  put_manifest "${WORK}/index-${tag}" "$MT_INDEX" "$tag"
}

image plain
put_manifest "${WORK}/plain" "$MT_OCI" plain
index single amd64
index multi amd64 arm64
if [ -n "$PUSH" ]; then
  begin_test "setup: push the images"
  infra_fail "push failed:${PUSH} $(head -c 300 "${WORK}/put")"
  end_suite
fi

c="$(admin "${WORK}/list" "${BASE_URL}/api/v1/repositories/${REPO}/artifacts?group_by=docker_tag&per_page=100")"
if [ "$c" != "200" ]; then
  begin_test "setup: list the tags"
  infra_fail "listing ${c}: $(head -c 300 "${WORK}/list")"
  end_suite
fi
# field TAG KEY -> the listed tag's KEY, `missing` when absent
field() {
  jq -r --arg t "$1" --arg k "$2" \
    '[.docker_tags[] | select(.tag == $t)][0] | if . == null then "no tag" elif has($k) then (.[$k] | tostring) else "missing" end' \
    "${WORK}/list" 2>/dev/null
}
expect() { # TAG KEY WANT
  local got
  got="$(field "$1" "$2")"
  if [ "$got" = "$3" ]; then pass
  else fail "$1 $2 '${got}' (want '$3')" "$(head -c 600 "${WORK}/list")"; fi
}

begin_test "CONTROL: a plain image manifest is not an index"
expect plain is_index false

begin_test "CONTROL: both BuildKit pushes are indexes"
if [ "$(field single is_index)" = true ] && [ "$(field multi is_index)" = true ]; then pass
else fail "single '$(field single is_index)', multi '$(field multi is_index)' (want true, true)"; fi

begin_test "FIX #7519: a plain image manifest lists one platform"
expect plain platform_count 1

begin_test "FIX #7519: a single-arch index with its attestation lists one platform"
expect single platform_count 1

begin_test "FIX #7519: two platforms with their attestations list two platforms"
expect multi platform_count 2

end_suite
