#!/usr/bin/env bash
# =============================================================================
# tiers/oci-pull-attribution/oracle.sh  (artifact-keeper#7460)
# =============================================================================
# run.sh has stood up `storage.filesystem upstreams.mock-oci-classify` with
# RATE_LIMIT_ENABLED=false and UPSTREAM_ALLOW_PRIVATE_IPS=true and exported
# BASE_URL, ADMIN_USER, ADMIN_PASS, RUN_ID, DTF_SLOT, RELEASE_GATE=1,
# JUNIT_OUTPUT_DIR and COMMON_SH.
#
# An authenticated `docker pull` is recorded against the principal that
# pulled. See the manifest for the bug.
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
HOSTED="opa-h-${SLUG}"
REMOTE="opa-r-${SLUG}"
UPSTREAM="http://172.16.${DTF_SLOT}.83/"
IMG="aktest/img"
ACCEPT='application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.v2+json'
MT_OCI='application/vnd.oci.image.manifest.v1+json'

# code OUT CURL_ARGS... -> HTTP status, body in OUT
code() {
  local out="$1"; shift
  curl -s $CURL_TIMEOUT --path-as-is -o "$out" -w '%{http_code}' "$@" 2>/dev/null || echo 000
}
admin() { code "$@" -H "Authorization: Bearer ${ADMIN_TOKEN}"; }
sha_of() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }
size_of() { wc -c < "$1" | tr -d '[:space:]'; }
basic() { printf 'Basic %s' "$(printf '%s:%s' "$1" "$2" | base64 | tr -d '\n')"; }

# pull REPO IMAGE REF AUTHORIZATION AGENT -> HTTP status of the manifest GET
pull() {
  code "${WORK}/pull" -H "Accept: ${ACCEPT}" -H "Authorization: $4" -A "$5" \
    "${BASE_URL}/v2/$1/$2/manifests/$3"
}

# recorded REPO_ID AGENT -> "<user_id or null>" of the download row with that
# User-Agent, or nothing while it is not listed. Hosted rows are written by a
# background flush, so callers poll.
recorded() {
  admin "${WORK}/dl" "${BASE_URL}/api/v1/admin/downloads?repository_id=$1&per_page=100" >/dev/null
  jq -r --arg ua "$2" '[.downloads[] | select(.user_agent == $ua)] | if length == 0 then empty else (.[0].user_id // "null") end' "${WORK}/dl" 2>/dev/null
}
await_recorded() { # REPO_ID AGENT -> as recorded, waiting up to 30 s
  local got
  for _ in $(seq 1 30); do
    got="$(recorded "$1" "$2")"
    [ -n "$got" ] && { echo "$got"; return; }
    sleep 1
  done
}

begin_suite "oci-pull-attribution"
auth_admin

# --- setup -------------------------------------------------------------------
mk_repo() { # KEY TYPE EXTRA_JSON -> repository id
  admin "${WORK}/repo" -X POST -H 'Content-Type: application/json' \
    -d "{\"key\":\"$1\",\"name\":\"$1\",\"format\":\"docker\",\"repo_type\":\"$2\",\"is_public\":true$3}" \
    "${BASE_URL}/api/v1/repositories" >/dev/null
  jq -r '.id // empty' "${WORK}/repo" 2>/dev/null
}
HOSTED_ID="$(mk_repo "$HOSTED" local "")"
REMOTE_ID="$(mk_repo "$REMOTE" remote ",\"upstream_url\":\"${UPSTREAM}\"")"

U_NAME="opa-u-${SLUG}"
U_PASS="Dtf-$(openssl rand -hex 12)"
U_ID="$(create_test_user_with_retry "$U_NAME" "$U_PASS" "${U_NAME}@dtf.test")"

admin "${WORK}/sa" -X POST -H 'Content-Type: application/json' \
  -d "{\"name\":\"opa-${SLUG}\",\"description\":\"oci-pull-attribution\"}" \
  "${BASE_URL}/api/v1/service-accounts" >/dev/null
SA_ID="$(jq -r '.id // empty' "${WORK}/sa" 2>/dev/null)"
SA_NAME="$(jq -r '.username // empty' "${WORK}/sa" 2>/dev/null)"
admin "${WORK}/sat" -X POST -H 'Content-Type: application/json' \
  -d "{\"name\":\"opa-${SLUG}\",\"scopes\":[\"read:artifacts\"]}" \
  "${BASE_URL}/api/v1/service-accounts/${SA_ID}/tokens" >/dev/null
SA_TOKEN="$(jq -r '.token // empty' "${WORK}/sat" 2>/dev/null)"

if [ -z "$HOSTED_ID" ] || [ -z "$REMOTE_ID" ] || [ -z "$U_ID" ] || [ -z "$SA_ID" ] || [ -z "$SA_NAME" ] || [ -z "$SA_TOKEN" ]; then
  begin_test "setup: repositories, user and service account token"
  infra_fail "hosted='${HOSTED_ID}' remote='${REMOTE_ID}' user='${U_ID}' sa='${SA_ID}' sa_name='${SA_NAME}' token=$([ -n "$SA_TOKEN" ] && echo set || echo missing)"
  end_suite
fi

# One-layer OCI image pushed to the hosted repository as t1
printf '{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]},"salt":"%s"}' "$SLUG" > "${WORK}/cfg"
printf 'dtf-opa-layer-%s' "$SLUG" > "${WORK}/layer"
printf '{"schemaVersion":2,"mediaType":"%s","config":{"mediaType":"application/vnd.oci.image.config.v1+json","size":%s,"digest":"sha256:%s"},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","size":%s,"digest":"sha256:%s"}]}' \
  "$MT_OCI" "$(size_of "${WORK}/cfg")" "$(sha_of "${WORK}/cfg")" "$(size_of "${WORK}/layer")" "$(sha_of "${WORK}/layer")" > "${WORK}/manifest"
PUSH=""
for f in cfg layer; do
  c="$(admin /dev/null -X POST -H 'Content-Type: application/octet-stream' --data-binary "@${WORK}/${f}" \
    "${BASE_URL}/v2/${HOSTED}/${IMG}/blobs/uploads/?digest=sha256:$(sha_of "${WORK}/${f}")")"
  [[ "$c" == 2?? ]] || PUSH="${PUSH} ${f}=${c}"
done
c="$(admin /dev/null -X PUT -H "Content-Type: ${MT_OCI}" --data-binary "@${WORK}/manifest" \
  "${BASE_URL}/v2/${HOSTED}/${IMG}/manifests/t1")"
[[ "$c" == 2?? ]] || PUSH="${PUSH} manifest=${c}"
if [ -n "$PUSH" ]; then
  begin_test "setup: push the hosted image"
  infra_fail "push failed:${PUSH}"
  end_suite
fi

# check NAME REPO REPO_ID IMAGE REF AUTHORIZATION WANT_USER
check() {
  local agent="dtf-opa-$1-${SLUG}" c got
  c="$(pull "$2" "$4" "$5" "$6" "$agent")"
  if [ "$c" != "200" ]; then
    fail "pull ${c} (want 200)" "$(head -c 300 "${WORK}/pull")"
    return
  fi
  got="$(await_recorded "$3" "$agent")"
  if [ "$got" = "$7" ]; then pass
  else fail "recorded user '${got:-no row}' (want '$7')"; fi
}

# --- hosted --------------------------------------------------------------------
begin_test "CONTROL hosted: an anonymous pull is recorded with no user"
check h-anon "$HOSTED" "$HOSTED_ID" "$IMG" t1 "Bearer anonymous" null

begin_test "FIX #7460 hosted: a pull with Basic user:password is recorded against the user"
check h-basic "$HOSTED" "$HOSTED_ID" "$IMG" t1 "$(basic "$U_NAME" "$U_PASS")" "$U_ID"

begin_test "FIX #7460 hosted: a pull with a /v2/token Bearer is recorded against the user"
tc="$(code "${WORK}/tok" -H "Authorization: $(basic "$U_NAME" "$U_PASS")" \
  "${BASE_URL}/v2/token?service=artifact-keeper&scope=repository:${HOSTED}/${IMG}:pull")"
TOK="$(jq -r '.token // .access_token // empty' "${WORK}/tok" 2>/dev/null)"
if [ "$tc" != "200" ] || [ -z "$TOK" ]; then
  fail "token exchange ${tc}" "$(head -c 300 "${WORK}/tok")"
else
  check h-bearer "$HOSTED" "$HOSTED_ID" "$IMG" t1 "Bearer ${TOK}" "$U_ID"
fi

begin_test "CONTROL hosted: a pull with a wrong password is 401 and records nothing"
agent="dtf-opa-h-wrong-${SLUG}"
c="$(pull "$HOSTED" "$IMG" t1 "$(basic "$U_NAME" "wrong-$(openssl rand -hex 6)")" "$agent")"
sleep 3
got="$(recorded "$HOSTED_ID" "$agent")"
if [ "$c" = "401" ] && [ -z "$got" ]; then pass
else fail "pull ${c} (want 401), recorded '${got}' (want no row)"; fi

# --- Remote --------------------------------------------------------------------
begin_test "FIX #7460 Remote: a cold pull with Basic service account:API token is recorded against the service account"
check r-basic "$REMOTE" "$REMOTE_ID" app runnable "$(basic "$SA_NAME" "$SA_TOKEN")" "$SA_ID"

begin_test "FIX #7460 Remote: a cached pull with the API token as a Bearer is recorded against the service account"
check r-bearer "$REMOTE" "$REMOTE_ID" app runnable "Bearer ${SA_TOKEN}" "$SA_ID"

begin_test "CONTROL Remote: an anonymous pull is recorded with no user"
check r-anon "$REMOTE" "$REMOTE_ID" app runnable "Bearer anonymous" null

end_suite
