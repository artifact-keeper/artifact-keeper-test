#!/usr/bin/env bash
# =============================================================================
# tiers/oci-virtual-remote-redirect/oracle.sh  (artifact-keeper#7234)
#   A Virtual resolving a Remote member's cached blob answers the same
#   presigned 307 a direct pull of the Remote gets. See the manifest for the
#   gates.
# =============================================================================
# run.sh has stood up `storage.s3 storage.s3-presigned upstreams.mock-oci-classify`
# with RATE_LIMIT_ENABLED=false and UPSTREAM_ALLOW_PRIVATE_IPS=true and
# exported BASE_URL, DB_CONTAINER, ADMIN_USER, ADMIN_PASS, RUN_ID, DTF_SLOT,
# S3_PORT, TRIVY_PORT (the mock's control port), COMMON_SH.
#
# The backend reaches MinIO as http://minio:9000, this oracle only at
# 127.0.0.1:${S3_PORT}, so a redirect is usable only when its Location is on
# the public endpoint and a plain GET of it returns the exact bytes.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${S3_PORT:?}"; : "${TRIVY_PORT:?}"; : "${DTF_SLOT:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
# common.sh turns on `set -e`, every probe below is judged explicitly.
set +e

SLOT="${DTF_SLOT}"
SUF="${RUN_ID##*-}-$$"
MOCK_CTL="http://127.0.0.1:${TRIVY_PORT}"
UPSTREAM="http://172.16.${SLOT}.83/"
PUBLIC_HOSTPORT="127.0.0.1:${S3_PORT}"

REMOTE="ovrr-${SLOT}-${SUF}"   # Remote over the mock
VIRT="ovrv-${SLOT}-${SUF}"     # Virtual with the Remote as its only member

MT_OCI='application/vnd.oci.image.manifest.v1+json'
MT_INDEX='application/vnd.oci.image.index.v1+json'
MT_DOCKER='application/vnd.docker.distribution.manifest.v2+json'
ACCEPT_ALL="${MT_OCI}, ${MT_INDEX}, ${MT_DOCKER}"

WORK="$(mktemp -d -t dtf-ovr-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

code_to_file() { # URL OUTFILE [curl args...]
  local url="$1" out="$2"; shift 2
  curl -s -o "$out" -w '%{http_code}' "${CURL_TIMEOUT_ARGS[@]}" --path-as-is "$@" "$url" 2>/dev/null || echo 000
}
is_2xx() { case "$1" in 2??) return 0 ;; *) return 1 ;; esac; }
sha_of() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1 || true; }
size_of() { wc -c < "$1" 2>/dev/null | tr -d '[:space:]' || true; }
digest_of() { echo "sha256:$(sha_of "$1")"; }
hdr() { grep -i "^${2}:" "$1" 2>/dev/null | head -1 | cut -d' ' -f2- | tr -d '\r' || true; }
loc_hostport() { printf '%s' "$1" | sed -E 's#^[a-z]+://([^/]+)/.*#\1#'; }
loc_path() { printf '%s' "$1" | sed -E 's#^[a-z]+://[^/]+##; s#\?.*##'; }
jqr() { jq -r "$1" 2>/dev/null || true; }
snip() { head -c 200 "$1" 2>/dev/null | tr -d '\n'; }

blob_get() { # REPO DIGEST TAG [curl args] -> code, headers in $WORK/TAG.h, body in $WORK/TAG.b
  local r="$1" d="$2" t="$3"; shift 3
  code_to_file "${BASE_URL}/v2/${r}/app/blobs/${d}" "${WORK}/${t}.b" -D "${WORK}/${t}.h" "$@"
}
follow() { # LOCATION OUTFILE -> code (no registry credentials)
  local c; c="$(curl -s -o "$2" -w '%{http_code}' --max-time 30 "$1" 2>/dev/null || true)"
  echo "${c:-000}"
}

AUTHZ=()

begin_suite "oci-virtual-remote-redirect"

# ===========================================================================
# SETUP
# ===========================================================================
begin_test "setup: a Remote over the mock, a Virtual over it, one pull through the Remote warms its proxy cache"
auth_admin
AUTHZ=(-H "Authorization: Bearer ${ADMIN_TOKEN}")
ERR=""
[ "$(curl -s --max-time 5 "${MOCK_CTL}/__readyz" || true)" = "ok" ] || ERR="${ERR} mock upstream not ready on ${MOCK_CTL}"
c="$(code_to_file "${BASE_URL}/api/v1/repositories" "${WORK}/mk-r.json" -X POST "${AUTHZ[@]}" -H 'Content-Type: application/json' \
  -d "{\"key\":\"${REMOTE}\",\"name\":\"${REMOTE}\",\"format\":\"docker\",\"repo_type\":\"remote\",\"is_public\":false,\"upstream_url\":\"${UPSTREAM}\"}")"
is_2xx "$c" || ERR="${ERR} create ${REMOTE}=${c} $(snip "${WORK}/mk-r.json")"
c="$(code_to_file "${BASE_URL}/api/v1/repositories" "${WORK}/mk-v.json" -X POST "${AUTHZ[@]}" -H 'Content-Type: application/json' \
  -d "{\"key\":\"${VIRT}\",\"name\":\"${VIRT}\",\"format\":\"docker\",\"repo_type\":\"virtual\",\"is_public\":false}")"
is_2xx "$c" || ERR="${ERR} create ${VIRT}=${c} $(snip "${WORK}/mk-v.json")"
c="$(code_to_file "${BASE_URL}/api/v1/repositories/${VIRT}/members" "${WORK}/mem.json" -X POST "${AUTHZ[@]}" \
  -H 'Content-Type: application/json' -d "{\"member_key\":\"${REMOTE}\"}")"
is_2xx "$c" || ERR="${ERR} member=${c} $(snip "${WORK}/mem.json")"
if [ -n "${ERR// /}" ]; then infra_fail "setup failed:${ERR}"; end_suite; fi

c="$(code_to_file "${BASE_URL}/v2/${REMOTE}/app/manifests/runnable" "${WORK}/man" --max-time 120 "${AUTHZ[@]}" -H "Accept: ${ACCEPT_ALL}")"
[ "$c" = "200" ] || ERR="${ERR} manifest pull=${c} $(snip "${WORK}/man")"
LD="$(jqr '.layers[0].digest // empty' < "${WORK}/man")"
[ -n "$LD" ] || ERR="${ERR} no layer digest in the manifest"
if [ -n "${ERR// /}" ]; then infra_fail "Remote pull failed:${ERR}"; end_suite; fi
c="$(code_to_file "${MOCK_CTL}/v2/app/blobs/${LD}" "${WORK}/layer.orig")"
{ [ "$c" = "200" ] && [ "$(digest_of "${WORK}/layer.orig")" = "$LD" ]; } || ERR="${ERR} upstream layer read=${c}"
c="$(blob_get "$REMOTE" "$LD" warm "${AUTHZ[@]}" --max-time 120)"
{ [ "$c" = "200" ] && [ "$(digest_of "${WORK}/warm.b")" = "$LD" ]; } || ERR="${ERR} warming pull=${c} sha=$(sha_of "${WORK}/warm.b" | head -c 16)"
if [ -n "${ERR// /}" ]; then infra_fail "warming the Remote failed:${ERR}"; end_suite; fi
echo "   layer ${LD} ($(size_of "${WORK}/layer.orig") bytes) pulled once through ${REMOTE}"
pass

# ===========================================================================
# CONTROLS
# ===========================================================================
begin_test "CONTROL: a direct blob GET on the warmed Remote answers 307 to the public endpoint and the target serves the exact layer"
# The tee commits the cache copy just after the warming response, give it a moment
for _ in $(seq 1 20); do
  c="$(blob_get "$REMOTE" "$LD" direct "${AUTHZ[@]}")"
  [ "$c" = "307" ] && break
  sleep 1
done
DLOC="$(hdr "${WORK}/direct.h" location)"
dc="$(follow "$DLOC" "${WORK}/direct.out")"
if [ "$c" = "307" ] && [ "$(loc_hostport "$DLOC")" = "$PUBLIC_HOSTPORT" ] && printf '%s' "$DLOC" | grep -q 'X-Amz-Signature=' && \
   [ "$dc" = "200" ] && [ "$(digest_of "${WORK}/direct.out")" = "$LD" ]; then pass; else
  fail "direct Remote blob GET: code=${c} (want 307) Location=${DLOC:0:160} -> ${dc}, sha match=$([ "$(digest_of "${WORK}/direct.out")" = "$LD" ] && echo yes || echo no)"
fi

begin_test "CONTROL: HEAD through the Virtual is 200 with Docker-Content-Digest and no Location"
c="$(code_to_file "${BASE_URL}/v2/${VIRT}/app/blobs/${LD}" /dev/null -I -D "${WORK}/vhead.h" "${AUTHZ[@]}")"
HD="$(hdr "${WORK}/vhead.h" docker-content-digest)"; HLOC="$(hdr "${WORK}/vhead.h" location)"
if [ "$c" = "200" ] && [ "$HD" = "$LD" ] && [ -z "$HLOC" ]; then pass; else
  fail "HEAD through the Virtual: code=${c} digest=${HD} location='${HLOC:0:120}' (want 200, ${LD}, none)"
fi

begin_test "CONTROL: an anonymous blob GET on the private Virtual is a 401, never a redirect"
c="$(blob_get "$VIRT" "$LD" anon)"
if [ "$c" = "401" ] && [ -z "$(hdr "${WORK}/anon.h" location)" ]; then pass; else
  fail "anonymous GET through the Virtual: code=${c} location='$(hdr "${WORK}/anon.h" location)' (want 401, no Location)"
fi

# ===========================================================================
# #7234
# ===========================================================================
begin_test "FIX #7234: a blob GET through the Virtual answers 307 to the Remote member's cached object, and the target serves the exact layer"
c="$(blob_get "$VIRT" "$LD" virt "${AUTHZ[@]}")"
VLOC="$(hdr "${WORK}/virt.h" location)"; VD="$(hdr "${WORK}/virt.h" docker-content-digest)"
vc="$(follow "$VLOC" "${WORK}/virt.out")"
if [ "$c" = "307" ] && [ "$VD" = "$LD" ] && [ "$(loc_hostport "$VLOC")" = "$PUBLIC_HOSTPORT" ] && \
   printf '%s' "$VLOC" | grep -q 'X-Amz-Signature=' && [ -n "$DLOC" ] && [ "$(loc_path "$VLOC")" = "$(loc_path "$DLOC")" ] && \
   [ "$vc" = "200" ] && [ "$(digest_of "${WORK}/virt.out")" = "$LD" ]; then pass; else
  fail "blob GET through the Virtual: code=${c} (want 307) digest header=${VD} Location=${VLOC:0:160} (want the direct pull's object $(loc_path "$DLOC" | head -c 120)) -> ${vc}, sha match=$([ "$(digest_of "${WORK}/virt.out")" = "$LD" ] && echo yes || echo no), bytes streamed by the backend=$(size_of "${WORK}/virt.b"). Main streams the layer (200)"
fi

end_suite
