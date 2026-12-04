#!/usr/bin/env bash
# =============================================================================
# tiers/migration-helm-oci/oracle.sh: a Helm chart in an Artifactory `helmoci`
# repository migrates into a `helm_oci` repository and is served over the OCI
# API and to `helm pull oci://` byte for byte (artifact-keeper#5264). See the
# manifest for the gates.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${DTF_DIR:?}"; : "${DTF_SLOT:?}"; : "${DB_CONTAINER:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
# common.sh turns on errexit; a failing client command is an observation here.
set +e

SUF="${DTF_SLOT}x${RUN_ID##*-}"
MOCK="ak-dtf${DTF_SLOT}-mock-artifactory"
CLIENT="ak-dtf${DTF_SLOT}-client-helm"
TIER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_REPO="dtfcat-helmoci"
CHART="dtfchart"
VERSION="0.1.0"
OCI_MANIFEST="application/vnd.oci.image.manifest.v1+json"
WORK="$(mktemp -d -t dtf-helmoci-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
CURLF=(--path-as-is --max-time 60)

aj() { local m="$1" p="$2" b="${3:-}"
  if [ -n "$b" ]; then curl -s "${CURLF[@]}" -X "$m" "${BASE_URL}${p}" -H "Authorization: Bearer ${ADMIN_TOKEN}" -H 'Content-Type: application/json' -d "$b" 2>/dev/null || true
  else curl -s "${CURLF[@]}" -X "$m" "${BASE_URL}${p}" -H "Authorization: Bearer ${ADMIN_TOKEN}" 2>/dev/null || true; fi; }
jqf() { echo "$1" | jq -r "$2" 2>/dev/null || echo "$3"; }
psql_q() { docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tAc "$1" 2>/dev/null | tr -d '[:space:]' || true; }
sha() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }
# oci_get PATH OUTFILE [HEADERS-FILE] -> http code (admin bearer, OCI Accept)
oci_get() {
  local hdr=()
  [ -n "${3:-}" ] && hdr=(-D "$3")
  curl -s "${CURLF[@]}" "${hdr[@]}" -o "$2" -w '%{http_code}' \
    -H "Authorization: Bearer ${ADMIN_TOKEN}" -H "Accept: ${OCI_MANIFEST}" \
    "${BASE_URL}${1}" 2>/dev/null || echo 000
}
helm_sh() { # SCRIPT -> runs in the helm client with a private helm home
  timeout 120 docker exec "$CLIENT" sh -c \
    "export HOME=/tmp HELM_CACHE_HOME=/tmp/.helm/cache HELM_CONFIG_HOME=/tmp/.helm/config HELM_DATA_HOME=/tmp/.helm/data; $1" 2>&1
}

begin_suite "migration-helm-oci (#5264)"

begin_test "CONTROL: a Helm chart in the mock Artifactory's helmoci repository, a reachable connection, a terminal migration job"
auth_admin
setup_err=""
DIGESTS="$(python3 -I "${TIER_DIR}/fixtures/build_helmoci.py" "$WORK/src" 2>"$WORK/build.err")" || setup_err+="build_helmoci.py: $(head -c 300 "$WORK/build.err"); "
MANIFEST_SHA="$(jqf "$DIGESTS" '.manifest // empty' '')"
CONFIG_SHA="$(jqf "$DIGESTS" '.config // empty' '')"
CHART_SHA="$(jqf "$DIGESTS" '.chart // empty' '')"
SRC_TAG="$WORK/src/${SRC_REPO}/${CHART}/${VERSION}"
[ -n "$MANIFEST_SHA" ] && [ -s "${SRC_TAG}/manifest.json" ] && [ -s "${SRC_TAG}/sha256__${CHART_SHA}" ] \
  || setup_err+="fixtures missing; "
docker cp "$WORK/src/." "${MOCK}:/srv/catalog/" >/dev/null 2>&1 || setup_err+="docker cp into ${MOCK}; "
helm_sh 'command -v helm' >/dev/null || setup_err+="helm client missing; "
CONN_ID="$(jqf "$(aj POST /api/v1/migrations/connections "$(jq -nc --arg n "dtf-helmoci-${SUF}" '{
  name: $n, url: "http://mock-artifactory", auth_type: "basic_auth",
  source_type: "artifactory", credentials: {username: "dtf", password: "dtf"} }')")" '.id // empty' '')"
[ -n "$CONN_ID" ] || setup_err+="connection; "
if [ -z "$setup_err" ]; then
  [ "$(jqf "$(aj POST "/api/v1/migrations/connections/${CONN_ID}/test")" '.success // false' false)" = "true" ] \
    || setup_err+="connection test did not succeed; "
  SRC_TYPE="$(aj GET "/api/v1/migrations/connections/${CONN_ID}/repositories" \
    | jq -r --arg k "$SRC_REPO" '[.items[]? | select(.key == $k) | (.package_type // .packageType // "?")][0] // "absent"' 2>/dev/null)"
  [ "$SRC_TYPE" = "helmoci" ] || setup_err+="source lists ${SRC_REPO} as '${SRC_TYPE:-?}' (want helmoci); "
fi
if [ -n "$setup_err" ]; then infra_fail "setup did not complete" "$setup_err"; end_suite; exit $?; fi
BODY="$(jq -nc --arg cid "$CONN_ID" --arg repo "$SRC_REPO" '{
  source_connection_id: $cid, job_type: "full",
  config: { include_repos: [$repo], dry_run: false, conflict_resolution: "overwrite",
            verify_checksums: true, include_users: false, include_groups: false,
            include_permissions: false, concurrent_transfers: 1, throttle_delay_ms: 0 } }')"
JOB="$(jqf "$(aj POST /api/v1/migrations "$BODY")" '.id // empty' '')"
ST="none"
if [ -n "$JOB" ]; then
  aj POST "/api/v1/migrations/${JOB}/start" >/dev/null
  for _ in $(seq 1 120); do
    ST="$(jqf "$(aj GET "/api/v1/migrations/${JOB}")" '.status // ""' '')"
    case "$ST" in completed|completed_with_errors|failed|cancelled) break ;; esac
    sleep 1
  done
fi
ROW="$(aj GET "/api/v1/migrations/${JOB}")"
case "$ST" in
  completed|completed_with_errors|failed|cancelled) pass ;;
  *) fail "migration job ${JOB:-none} did not reach a terminal state (status ${ST:-?})" "$(echo "$ROW" | head -c 400)" ;;
esac
DEST="$SRC_REPO"

begin_test "FIX #5264: the helmoci repository migrates with no failed items into a helm_oci repository"
fmt="$(psql_q "SELECT format::text FROM repositories WHERE key='${DEST}'")"
done_n="$(jqf "$ROW" '.completed_items // 0' 0)"; failed_n="$(jqf "$ROW" '.failed_items // 0' 0)"
if [ "$ST" = "completed" ] && [ "$failed_n" = "0" ] && [ "${done_n:-0}" -ge 1 ] && [ "$fmt" = "helm_oci" ]; then pass
else fail "#5264: migration status=${ST} completed=${done_n} failed=${failed_n}, destination ${DEST} format=${fmt:-none} (want completed, 0 failed, helm_oci)" \
  "$(echo "$ROW" | jq -c '{status,total_items,completed_items,skipped_items,failed_items,error_message}' 2>/dev/null)"; fi

begin_test "FIX #5264: GET /v2/<dest>/${CHART}/manifests/${VERSION} answers the source manifest byte for byte"
code="$(oci_get "/v2/${DEST}/${CHART}/manifests/${VERSION}" "$WORK/manifest.json" "$WORK/manifest.hdr")"
got="$(sha "$WORK/manifest.json")"
dcd="$(grep -i '^docker-content-digest:' "$WORK/manifest.hdr" 2>/dev/null | tr -d '\r' | awk '{print $2}')"
if [ "$code" = "200" ] && [ "$got" = "$MANIFEST_SHA" ] && [ "$dcd" = "sha256:${MANIFEST_SHA}" ]; then pass
else fail "#5264: manifest -> HTTP ${code}, sha256 ${got:-none}, Docker-Content-Digest ${dcd:-none} (want 200 and sha256:${MANIFEST_SHA})" \
  "$(head -c 400 "$WORK/manifest.json" 2>/dev/null)"; fi

begin_test "FIX #5264: the config blob and the chart layer download from /v2/<dest>/${CHART}/blobs with the source's sha256"
blob_err=""
for hex in "$CONFIG_SHA" "$CHART_SHA"; do
  code="$(oci_get "/v2/${DEST}/${CHART}/blobs/sha256:${hex}" "$WORK/blob-${hex}")"
  got="$(sha "$WORK/blob-${hex}")"
  [ "$code" = "200" ] && [ "$got" = "$hex" ] || blob_err+="sha256:${hex} -> HTTP ${code}, body sha256 ${got:-none}; "
done
if [ -z "$blob_err" ]; then pass
else fail "#5264: ${blob_err}"; fi

begin_test "FIX #5264: GET /v2/<dest>/${CHART}/tags/list names ${VERSION}"
code="$(oci_get "/v2/${DEST}/${CHART}/tags/list" "$WORK/tags.json")"
if [ "$code" = "200" ] && jq -e --arg v "$VERSION" '.tags | index($v)' "$WORK/tags.json" >/dev/null 2>&1; then pass
else fail "#5264: tags/list -> HTTP ${code}" "$(head -c 400 "$WORK/tags.json" 2>/dev/null)"; fi

begin_test "FIX #5264: helm pull oci://backend:8080/<dest>/${CHART} --version ${VERSION} gets the source chart byte for byte"
# `helm registry login` has no --plain-http in 3.16, so the registry auth is
# written directly (docker config.json shape), as format-conformance's helm
# plugin does.
helm_sh "set -e
mkdir -p /tmp/.helm/config/registry
AUTHB64=\$(printf '%s:%s' '${ADMIN_USER}' '${ADMIN_PASS}' | base64 | tr -d '\n')
printf '{\"auths\":{\"backend:8080\":{\"auth\":\"%s\"}}}' \"\$AUTHB64\" > /tmp/.helm/config/registry/config.json
rm -rf /tmp/pull && mkdir -p /tmp/pull
helm pull oci://backend:8080/${DEST}/${CHART} --version ${VERSION} --plain-http -d /tmp/pull
test -f /tmp/pull/${CHART}-${VERSION}.tgz" >"$WORK/helm.log"
docker cp "${CLIENT}:/tmp/pull/${CHART}-${VERSION}.tgz" "$WORK/pulled.tgz" >/dev/null 2>&1
got="$(sha "$WORK/pulled.tgz")"
if [ "$got" = "$CHART_SHA" ]; then pass
else fail "#5264: helm pull gave sha256 ${got:-no file} (want the source chart layer ${CHART_SHA})" "$(tail -c 800 "$WORK/helm.log")"; fi

end_suite
