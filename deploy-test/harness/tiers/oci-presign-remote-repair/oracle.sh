#!/usr/bin/env bash
# =============================================================================
# tiers/oci-presign-remote-repair/oracle.sh
#   a presigned blob redirect on a Remote OCI repository gets its corrupt
#   stored copy repaired in the background (artifact-keeper#5217).
# =============================================================================
# run.sh has stood up `storage.s3 storage.s3-presigned
# upstreams.mock-oci-classify` with UPSTREAM_ALLOW_PRIVATE_IPS=true and
# exported BASE_URL, DB_CONTAINER, ADMIN_USER, ADMIN_PASS, RUN_ID, DTF_SLOT,
# S3_PORT, TRIVY_PORT (the mock's control port), RELEASE_GATE=1,
# JUNIT_OUTPUT_DIR, COMMON_SH. See the manifest for the bug and the gates.
#
# Every probe is the OCI distribution wire protocol (curl of /v2 routes) or
# the presigned URL it redirects to. psql reads the staged blob's storage
# key; a transient mc client reads and rewrites that object in MinIO: both
# only stage and observe the precondition.
# Setup failures use infra_fail(): the candidate is unjudged (exit 11).
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${DB_CONTAINER:?}"; : "${COMMON_SH:?}"; : "${TRIVY_PORT:?}"
: "${DTF_SLOT:?}"; : "${S3_PORT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
# common.sh turns on `set -e`; every probe below is judged explicitly.
set +e

SLOT="${DTF_SLOT}"
SUF="${RUN_ID##*-}-$$"
MOCK_CTL="http://127.0.0.1:${TRIVY_PORT}"
UPSTREAM="http://172.16.${SLOT}.83/"
PUBLIC_HOSTPORT="127.0.0.1:${S3_PORT}"
MINIO_CTR="ak-dtf${SLOT}-minio"
MC_IMAGE="${OPR_MC_IMAGE:-ghcr.io/artifact-keeper/ci-mirror/mc:RELEASE.2025-08-13T08-35-41Z}"
MC_CTR="l2-s${SLOT}-mc"
BUCKET="ak-artifacts"
REPAIR_WAIT_SECS="${OPR_REPAIR_WAIT_SECS:-90}"

REMOTE="oprr-${SLOT}-${SUF}"   # Remote over the mock, scan-on-proxy fail_closed

MT_OCI='application/vnd.oci.image.manifest.v1+json'
MT_INDEX='application/vnd.oci.image.index.v1+json'
MT_DOCKER='application/vnd.docker.distribution.manifest.v2+json'
ACCEPT_ALL="${MT_OCI}, ${MT_INDEX}, ${MT_DOCKER}"

WORK="$(mktemp -d -t dtf-opr-XXXXXX)"
trap 'rm -rf "$WORK"; docker rm -f "$MC_CTR" >/dev/null 2>&1' EXIT

# --- helpers ----------------------------------------------------------------
code_to_file() { # URL OUTFILE [curl args...]
  local url="$1" out="$2"; shift 2
  curl -s -o "$out" -w '%{http_code}' "${CURL_TIMEOUT_ARGS[@]}" --path-as-is "$@" "$url" 2>/dev/null || echo 000
}
is_2xx() { case "$1" in 2??) return 0 ;; *) return 1 ;; esac; }
sha_of() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1 || true; }
size_of() { wc -c < "$1" 2>/dev/null | tr -d '[:space:]'; }
digest_of() { echo "sha256:$(sha_of "$1")"; }
db() { { docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tAc "$1" 2>/dev/null || true; } | tr -d '[:space:]'; }
jqr() { jq -r "$1" 2>/dev/null || true; }
snip() { head -c 200 "$1" 2>/dev/null | tr -d '\n'; }
hdr() { grep -i "^${2}:" "$1" 2>/dev/null | head -1 | cut -d' ' -f2- | tr -d '\r' || true; }
loc_hostport() { printf '%s' "$1" | sed -E 's#^[a-z]+://([^/]+)/.*#\1#'; }

# mcx <script>: run an mc command in a transient client on MinIO's network.
mcx() {
  docker rm -f "$MC_CTR" >/dev/null 2>&1
  docker run --rm -i --name "$MC_CTR" --network "container:${MINIO_CTR}" --entrypoint sh "$MC_IMAGE" -c \
    "mc alias set local http://localhost:9000 minioadmin minioadmin >/dev/null 2>&1 && $1"
}
obj_put() { mcx "mc pipe 'local/${BUCKET}/$1' >/dev/null" < "$2"; }   # <key> <file>
obj_sha() { mcx "mc cat 'local/${BUCKET}/$1'" 2>/dev/null | sha256sum | awk '{print $1}'; }
# corrupt <key> <original>: rewrite the stored object with one byte flipped
# (same length), and confirm MinIO now holds different bytes.
corrupt() {
  local bad="${WORK}/bad.bin" off b
  cp "$2" "$bad"
  off=$(( $(size_of "$bad") / 2 ))
  b="$(od -An -tu1 -j "$off" -N1 "$bad" | tr -d '[:space:]')"
  if [ "$b" = "0" ]; then printf '\001'; else printf '\000'; fi | dd of="$bad" bs=1 seek="$off" conv=notrunc 2>/dev/null
  obj_put "$1" "$bad" || return 1
  local now; now="$(obj_sha "$1")"
  [ -n "$now" ] && [ "$now" = "$(sha_of "$bad")" ] && [ "$now" != "$(sha_of "$2")" ]
}

AUTHZ=()
blob_get() { # DIGEST TAG -> code; headers in $WORK/TAG.h, body in $WORK/TAG.b
  code_to_file "${BASE_URL}/v2/${REMOTE}/app/blobs/${1}" "${WORK}/${2}.b" -D "${WORK}/${2}.h" "${AUTHZ[@]}"
}
follow() { # LOCATION OUTFILE -> code (no registry credentials)
  local c; c="$(curl -s -o "$2" -w '%{http_code}' --max-time 60 "$1" 2>/dev/null)"
  echo "${c:-000}"
}

begin_suite "oci-presign-remote-repair"

# ===========================================================================
# SETUP
# ===========================================================================
begin_test "setup: a scan-on-proxy Remote over the mock stages the runnable image's layer in oci_blobs, in MinIO"
auth_admin
AUTHZ=(-H "Authorization: Bearer ${ADMIN_TOKEN}")
ERR=""
[ "$(curl -s --max-time 5 "${MOCK_CTL}/__readyz" || true)" = "ok" ] || ERR="${ERR} mock upstream not ready on ${MOCK_CTL}"
mcx "mc ls local/${BUCKET} >/dev/null" || ERR="${ERR} mc client cannot reach ${MINIO_CTR}"
c="$(code_to_file "${BASE_URL}/api/v1/repositories" "${WORK}/mk.json" -X POST "${AUTHZ[@]}" \
  -H 'Content-Type: application/json' \
  -d "{\"key\":\"${REMOTE}\",\"name\":\"${REMOTE}\",\"format\":\"docker\",\"repo_type\":\"remote\",\"is_public\":false,\"upstream_url\":\"${UPSTREAM}\"}")"
is_2xx "$c" || ERR="${ERR} create ${REMOTE}=${c} $(snip "${WORK}/mk.json")"
c="$(code_to_file "${BASE_URL}/api/v1/repositories/${REMOTE}/security" "${WORK}/sec.json" -X PUT "${AUTHZ[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"scan_enabled":true,"scan_on_proxy":true,"proxy_scan_action":"fail_closed","block_on_policy_violation":true}')"
[ "$c" = "200" ] || ERR="${ERR} remote security=${c} $(snip "${WORK}/sec.json")"
if [ -n "${ERR// /}" ]; then infra_fail "setup failed:${ERR}"; end_suite; fi

c="$(code_to_file "${BASE_URL}/v2/${REMOTE}/app/manifests/runnable" "${WORK}/man" --max-time 180 "${AUTHZ[@]}" -H "Accept: ${ACCEPT_ALL}")"
[ "$c" = "200" ] || ERR="${ERR} manifest pull=${c} $(snip "${WORK}/man")"
LD="$(jqr '.layers[0].digest // empty' < "${WORK}/man")"
[ -n "$LD" ] || ERR="${ERR} no layer digest in the manifest"
c="$(code_to_file "${MOCK_CTL}/v2/app/blobs/${LD}" "${WORK}/layer.orig")"
{ [ "$c" = "200" ] && [ "$(digest_of "${WORK}/layer.orig")" = "$LD" ]; } || ERR="${ERR} upstream layer read=${c}"
LKEY="$(db "SELECT ob.storage_key FROM oci_blobs ob JOIN repositories r ON r.id = ob.repository_id
  WHERE r.key = '${REMOTE}' AND ob.digest = '${LD}';")"
[ -n "$LKEY" ] || ERR="${ERR} no oci_blobs row for the staged layer"
if [ -n "${ERR// /}" ]; then infra_fail "Remote staging failed:${ERR}"; end_suite; fi
now="$(obj_sha "$LKEY")"
if [ "sha256:${now}" != "$LD" ]; then
  infra_fail "the staged layer is not in MinIO at ${BUCKET}/${LKEY} (sha ${now:0:16}, want ${LD:7:16})"; end_suite
fi
echo "   staged layer ${LD} ($(size_of "${WORK}/layer.orig") bytes) at ${BUCKET}/${LKEY}"
pass

# ===========================================================================
# #5217
# ===========================================================================
begin_test "CONTROL: after one byte of the stored layer is flipped in MinIO, the blob GET still answers 307 with Docker-Content-Digest and a Location on the public endpoint"
if ! corrupt "$LKEY" "${WORK}/layer.orig"; then
  infra_fail "could not corrupt ${BUCKET}/${LKEY} in MinIO"; end_suite
fi
c="$(blob_get "$LD" first)"
LOC="$(hdr "${WORK}/first.h" location)"; GD="$(hdr "${WORK}/first.h" docker-content-digest)"
if [ "$c" = "307" ] && [ "$GD" = "$LD" ] && [ "$(loc_hostport "$LOC")" = "$PUBLIC_HOSTPORT" ]; then pass
else fail "blob GET: code=${c} (want 307) digest header=${GD} (want ${LD}) Location host=$(loc_hostport "$LOC") (want ${PUBLIC_HOSTPORT})" "$(snip "${WORK}/first.b")"; fi

begin_test "FIX #5217: the redirect starts a background check that repairs the stored layer from upstream: within ${REPAIR_WAIT_SECS}s the object in MinIO hashes to the digest again"
repaired=0; now=""
for _ in $(seq 1 $(( REPAIR_WAIT_SECS / 3 ))); do
  now="$(obj_sha "$LKEY")"
  if [ "sha256:${now}" = "$LD" ]; then repaired=1; break; fi
  sleep 3
done
if [ "$repaired" = "1" ]; then pass
else fail "after ${REPAIR_WAIT_SECS}s the stored object hashes to ${now:0:16}, want ${LD:7:16}. Pre-#5217 a presigned redirect never read the object, so nothing found or repaired the corruption"; fi

begin_test "FIX #5217: a later pull of the layer delivers the digest's bytes"
c="$(blob_get "$LD" again)"
LOC="$(hdr "${WORK}/again.h" location)"
if [ "$c" = "307" ]; then
  fc="$(follow "$LOC" "${WORK}/again.out")"; got="$(digest_of "${WORK}/again.out")"
else
  fc="-"; cp "${WORK}/again.b" "${WORK}/again.out" 2>/dev/null; got="$(digest_of "${WORK}/again.out")"
fi
if { [ "$c" = "307" ] && [ "$fc" = "200" ] || [ "$c" = "200" ]; } && [ "$got" = "$LD" ]; then
  echo "   blob GET ${c}, followed -> ${fc}"
  pass
else
  why="blob GET ${c}, followed -> ${fc}, body sha ${got:7:16}, want ${LD:7:16}"
  [ "$c" = "307" ] && [ "$fc" = "200" ] && why="${why}; the redirect serves the corrupt stored bytes"
  fail "$why"
fi

end_suite
