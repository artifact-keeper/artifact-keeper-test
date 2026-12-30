#!/usr/bin/env bash
# =============================================================================
# tiers/oci-remote-upstream-failure/oracle.sh
#   an OCI Remote answers an upstream 429 with 429 TOOMANYREQUESTS and the
#   upstream's Retry-After, and a refused blob with credentials with 502
#   DENIED, never a *_UNKNOWN (artifact-keeper#7437)
# =============================================================================
# run.sh has stood up `storage.filesystem upstreams.mock-registry` with
# UPSTREAM_ALLOW_PRIVATE_IPS=true and exported BASE_URL, RUN_ID, DTF_SLOT,
# TRIVY_PORT, COMMON_SH. The mock registry is `mockreg` to the backend and
# http://127.0.0.1:${TRIVY_PORT} to this oracle (control endpoints only).
# See the manifest for the bug and the cases.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${TRIVY_PORT:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
# common.sh turns on `set -e`; every probe is judged by its assertion.
set +e

SUF="${RUN_ID##*-}-$$"
SLOT="${DTF_SLOT:-x}"
MOCK_CTL="http://127.0.0.1:${TRIVY_PORT}"
UPSTREAM="http://mockreg:5000"
DIGEST="sha256:7437743774377437743774377437743774377437743774377437743774377437"
WORK="$(mktemp -d -t dtf-ocifail-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

AUTHZ=()
# probe METHOD URL -> "<code> <Retry-After or -> <OCI code or ->"
probe() {
  local method="$1" url="$2" hdr="${WORK}/h" body="${WORK}/b" code ra oc
  : > "$hdr"; : > "$body"
  if [ "$method" = "HEAD" ]; then
    code=$(curl -s -I -o /dev/null -D "$hdr" -w '%{http_code}' "${CURL_TIMEOUT_ARGS[@]}" "${AUTHZ[@]}" "$url" 2>/dev/null) || code=000
  else
    code=$(curl -s -o "$body" -D "$hdr" -w '%{http_code}' "${CURL_TIMEOUT_ARGS[@]}" "${AUTHZ[@]}" "$url" 2>/dev/null) || code=000
  fi
  ra=$(tr -d '\r' < "$hdr" | awk 'tolower($1)=="retry-after:" {print $2}' | tail -1)
  oc=$(jq -r '.errors[0].code // empty' < "$body" 2>/dev/null)
  echo "${code} ${ra:--} ${oc:--}"
}
# routes REPO IMAGE -> "METHOD URL MISS_CODE" lines for every pull route
routes() {
  local b="${BASE_URL}/v2/$1/$2"
  printf '%s\n' "GET ${b}/blobs/${DIGEST} BLOB_UNKNOWN" "HEAD ${b}/blobs/${DIGEST} BLOB_UNKNOWN" \
    "GET ${b}/manifests/v1 MANIFEST_UNKNOWN" "HEAD ${b}/manifests/v1 MANIFEST_UNKNOWN" \
    "GET ${b}/tags/list NAME_UNKNOWN"
}
# expect REPO IMAGE CODE RETRY_AFTER OCI_CODE -> mismatches on stdout.
# RETRY_AFTER `any` = present, `none` = absent, `-` = not checked. OCI_CODE
# `miss` = the route's own *_UNKNOWN. HEAD has no body, so its code is not read.
expect() {
  local repo="$1" img="$2" want="$3" want_ra="$4" want_oc="$5" m u miss got c ra oc
  while read -r m u miss; do
    got="$(probe "$m" "$u")"; read -r c ra oc <<<"$got"
    local o="$want_oc"; [ "$o" = "miss" ] && o="$miss"
    local bad=""
    [ "$c" = "$want" ] || bad=1
    case "$want_ra" in any) [ "$ra" != "-" ] || bad=1 ;; none) [ "$ra" = "-" ] || bad=1 ;; -) ;; *) [ "$ra" = "$want_ra" ] || bad=1 ;; esac
    [ "$m" = "HEAD" ] || [ "$oc" = "$o" ] || bad=1
    [ -z "$bad" ] || echo " ${m} ${u#"${BASE_URL}"}=${got}"
  done < <(routes "$repo" "$img")
}
mk_repo() { # KEY JSON_EXTRA -> http code
  curl -s -o "${WORK}/mk-$1.json" -w '%{http_code}' "${CURL_TIMEOUT_ARGS[@]}" -X POST "${AUTHZ[@]}" \
    -H 'Content-Type: application/json' "${BASE_URL}/api/v1/repositories" \
    -d "{\"key\":\"$1\",\"name\":\"$1\",\"format\":\"docker\",\"is_public\":false$2}" 2>/dev/null || echo 000
}

begin_suite "oci-remote-upstream-failure"

# ===========================================================================
# SETUP
# ===========================================================================
auth_admin
AUTHZ=(-H "Authorization: Bearer ${ADMIN_TOKEN}")
if [ "$(curl -s --max-time 5 "${MOCK_CTL}/__readyz" 2>/dev/null)" != "ok" ]; then
  begin_test "setup: reach the mock registry's control endpoint"
  infra_fail "mock registry not answering on ${MOCK_CTL}"
  end_suite
fi

R_ANON="rf-anon-${SLOT}-${SUF}"   # no upstream credentials
R_CRED="rf-cred-${SLOT}-${SUF}"   # Basic upstream credentials
V_THR="rf-virt-${SLOT}-${SUF}"    # Virtual over R_ANON
SF=""
c="$(mk_repo "$R_ANON" ",\"repo_type\":\"remote\",\"upstream_url\":\"${UPSTREAM}\"")"
case "$c" in 2??) ;; *) SF="${SF} ${R_ANON}=${c}:$(head -c 200 "${WORK}/mk-${R_ANON}.json")" ;; esac
c="$(mk_repo "$R_CRED" ",\"repo_type\":\"remote\",\"upstream_url\":\"${UPSTREAM}\",\"upstream_auth_type\":\"basic\",\"upstream_username\":\"gooduser\",\"upstream_password\":\"wrong-${SUF}\"")"
case "$c" in 2??) ;; *) SF="${SF} ${R_CRED}=${c}:$(head -c 200 "${WORK}/mk-${R_CRED}.json")" ;; esac
c="$(mk_repo "$V_THR" ",\"repo_type\":\"virtual\",\"member_repos\":[{\"repo_key\":\"${R_ANON}\",\"priority\":1}]")"
case "$c" in 2??) ;; *) SF="${SF} ${V_THR}=${c}:$(head -c 200 "${WORK}/mk-${V_THR}.json")" ;; esac
if [ -n "$SF" ]; then
  begin_test "setup: create the docker Remote and Virtual repositories"
  infra_fail "repository create failed:${SF}"
  end_suite
fi

# ===========================================================================
# CONTROLS
# ===========================================================================
begin_test "CONTROL: an upstream 404 is still the route's own *_UNKNOWN on every pull route"
F="$(expect "$R_ANON" "good/missing-${SUF}" 404 - miss)"
if [ -z "$F" ]; then pass; else fail "an upstream 404 was not a miss (want 404 *_UNKNOWN):${F}"; fi

begin_test "CONTROL: a Virtual over a throttled Remote answers the retryable 503, not a miss"
F="$(expect "$V_THR" "throttle/app-${SUF}" 503 any UNAVAILABLE)"
if [ -z "$F" ]; then pass; else fail "the Virtual walk over a throttled member was not the retryable 503:${F}"; fi

begin_test "CONTROL: a refused blob without upstream credentials stays 404 BLOB_UNKNOWN (#4527)"
F=""
for m in GET HEAD; do
  got="$(probe "$m" "${BASE_URL}/v2/${R_ANON}/blobdeny/app-${SUF}/blobs/${DIGEST}")"
  read -r c _ oc <<<"$got"
  { [ "$c" = "404" ] && { [ "$m" = "HEAD" ] || [ "$oc" = "BLOB_UNKNOWN" ]; }; } || F="${F} ${m}=${got}"
done
if [ -z "$F" ]; then pass; else fail "an anonymous refusal was not a miss:${F}"; fi

# ===========================================================================
# FIX
# ===========================================================================
begin_test "FIX #7437: an upstream 429 is 429 TOOMANYREQUESTS with the upstream's Retry-After on blob GET and HEAD, manifest GET and HEAD and the tag list"
F="$(expect "$R_ANON" "throttle/app-${SUF}" 429 42 TOOMANYREQUESTS)"
if [ -z "$F" ]; then pass; else fail "an upstream 429 was not passed on with its Retry-After 42:${F}"; fi

begin_test "FIX #7437: an upstream 429 without a Retry-After is still 429 TOOMANYREQUESTS"
F="$(expect "$R_ANON" "throttlebare/app-${SUF}" 429 - TOOMANYREQUESTS)"
if [ -z "$F" ]; then pass; else fail "an upstream 429 without Retry-After was not a 429:${F}"; fi

begin_test "FIX #7437: a blob the upstream refuses while the Remote sends credentials is 502 DENIED, not 404 BLOB_UNKNOWN"
F=""
for m in GET HEAD; do
  got="$(probe "$m" "${BASE_URL}/v2/${R_CRED}/blobdeny/app-${SUF}/blobs/${DIGEST}")"
  read -r c _ oc <<<"$got"
  { [ "$c" = "502" ] && { [ "$m" = "HEAD" ] || [ "$oc" = "DENIED" ]; }; } || F="${F} ${m}=${got}"
done
if [ -z "$F" ]; then pass; else fail "a credentialed blob refusal was not 502 DENIED:${F}"; fi

# ===========================================================================
# LAST: 503s count against the upstream's circuit breaker, which would answer
# later pulls from mockreg itself
# ===========================================================================
begin_test "CONTROL: an upstream 503 is 503 UNAVAILABLE with a Retry-After on every pull route"
F="$(expect "$R_ANON" "down/app-${SUF}" 503 any UNAVAILABLE)"
if [ -z "$F" ]; then pass; else fail "an upstream 503 was not the retryable 503:${F}"; fi

end_suite
