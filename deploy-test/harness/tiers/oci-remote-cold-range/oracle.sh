#!/usr/bin/env bash
# =============================================================================
# tiers/oci-remote-cold-range/oracle.sh  (artifact-keeper#6870)
#   A cold Range GET on a Remote OCI blob is asked of upstream as a Range, and
#   a background fill caches the whole layer once. See the manifest for the
#   gates.
# =============================================================================
# run.sh has stood up `storage.filesystem upstreams.mock-oci-classify` with
# UPSTREAM_ALLOW_PRIVATE_IPS=true and exported BASE_URL, ADMIN_USER,
# ADMIN_PASS, RUN_ID, DTF_SLOT, TRIVY_PORT (the mock's control port),
# COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${TRIVY_PORT:?}"; : "${DTF_SLOT:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
# common.sh turns on `set -e`, every probe below is judged explicitly.
set +e

SLOT="${DTF_SLOT}"
SUF="${RUN_ID##*-}-$$"
MOCK_CTL="http://127.0.0.1:${TRIVY_PORT}"
UPSTREAM="http://172.16.${SLOT}.83/"
REMOTE="ocr-${SLOT}-${SUF}"
REMOTE2="ocr2-${SLOT}-${SUF}"
VIRT="ocv-${SLOT}-${SUF}"

# A 64 KiB window 3 MiB into the 4 MiB layer
START=3145728
END=3211263
LEN=$((END - START + 1))
RANGE="bytes=${START}-${END}"
# A window the Virtual asks of its own cold member
VSTART=1048576
VEND=1114111
VLEN=$((VEND - VSTART + 1))
VRANGE="bytes=${VSTART}-${VEND}"

WORK="$(mktemp -d -t dtf-ocr-XXXXXX)"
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
jqr() { jq -r "$1" 2>/dev/null || true; }
snip() { head -c 200 "$1" 2>/dev/null | tr -d '\n'; }
# The mock's log lines after the oracle's own reads of it
mock_log() { curl -s --max-time 10 "${MOCK_CTL}/__log" 2>/dev/null | tail -n +"$((LOG_BASE + 1))" || true; }
count_lines() { grep -cxF "$1" 2>/dev/null || true; }

AUTHZ=()

begin_suite "oci-remote-cold-range"

# ===========================================================================
# SETUP
# ===========================================================================
begin_test "setup: two Remotes over the mock, a Virtual over the second, the large layer read straight from the mock"
auth_admin
AUTHZ=(-H "Authorization: Bearer ${ADMIN_TOKEN}")
ERR=""
[ "$(curl -s --max-time 5 "${MOCK_CTL}/__readyz" || true)" = "ok" ] || ERR="${ERR} mock upstream not ready on ${MOCK_CTL}"
c="$(code_to_file "${BASE_URL}/api/v1/repositories" "${WORK}/mk-r.json" -X POST "${AUTHZ[@]}" -H 'Content-Type: application/json' \
  -d "{\"key\":\"${REMOTE}\",\"name\":\"${REMOTE}\",\"format\":\"docker\",\"repo_type\":\"remote\",\"is_public\":false,\"upstream_url\":\"${UPSTREAM}\"}")"
is_2xx "$c" || ERR="${ERR} create ${REMOTE}=${c} $(snip "${WORK}/mk-r.json")"
c="$(code_to_file "${BASE_URL}/api/v1/repositories" "${WORK}/mk-r2.json" -X POST "${AUTHZ[@]}" -H 'Content-Type: application/json' \
  -d "{\"key\":\"${REMOTE2}\",\"name\":\"${REMOTE2}\",\"format\":\"docker\",\"repo_type\":\"remote\",\"is_public\":false,\"upstream_url\":\"${UPSTREAM}\"}")"
is_2xx "$c" || ERR="${ERR} create ${REMOTE2}=${c} $(snip "${WORK}/mk-r2.json")"
c="$(code_to_file "${BASE_URL}/api/v1/repositories" "${WORK}/mk-v.json" -X POST "${AUTHZ[@]}" -H 'Content-Type: application/json' \
  -d "{\"key\":\"${VIRT}\",\"name\":\"${VIRT}\",\"format\":\"docker\",\"repo_type\":\"virtual\",\"is_public\":false}")"
is_2xx "$c" || ERR="${ERR} create ${VIRT}=${c} $(snip "${WORK}/mk-v.json")"
c="$(code_to_file "${BASE_URL}/api/v1/repositories/${VIRT}/members" "${WORK}/mk-m.json" -X POST "${AUTHZ[@]}" -H 'Content-Type: application/json' \
  -d "{\"member_key\":\"${REMOTE2}\",\"priority\":1}")"
is_2xx "$c" || ERR="${ERR} member ${REMOTE2}=${c} $(snip "${WORK}/mk-m.json")"
c="$(code_to_file "${MOCK_CTL}/v2/app/manifests/large" "${WORK}/man")"
LD="$(jqr '.layers[0].digest // empty' < "${WORK}/man")"
LSIZE="$(jqr '.layers[0].size // empty' < "${WORK}/man")"
[ "$c" = "200" ] && [ -n "$LD" ] || ERR="${ERR} mock manifest=${c}"
c="$(code_to_file "${MOCK_CTL}/v2/app/blobs/${LD}" "${WORK}/layer.orig")"
{ [ "$c" = "200" ] && [ "$(digest_of "${WORK}/layer.orig")" = "$LD" ] && [ "$(size_of "${WORK}/layer.orig")" = "$LSIZE" ]; } || ERR="${ERR} mock layer read=${c}"
if [ -n "${ERR// /}" ]; then infra_fail "setup failed:${ERR}"; end_suite; fi
tail -c +"$((START + 1))" "${WORK}/layer.orig" | head -c "$LEN" > "${WORK}/window.want"
tail -c +"$((VSTART + 1))" "${WORK}/layer.orig" | head -c "$VLEN" > "${WORK}/vwindow.want"
LOG_BASE="$(curl -s --max-time 10 "${MOCK_CTL}/__log" 2>/dev/null | wc -l | tr -d '[:space:]' || true)"
LOG_BASE=$((${LOG_BASE:-0} + 1))
BLOB_PATH="/v2/app/blobs/${LD}"
echo "   layer ${LD} (${LSIZE} bytes), window ${RANGE}"
pass

# ===========================================================================
# #6870
# ===========================================================================
begin_test "FIX #6870: a cold Range GET through the Remote is answered 206 with the exact window, and upstream was asked for that Range"
c="$(code_to_file "${BASE_URL}/v2/${REMOTE}/app/blobs/${LD}" "${WORK}/win.b" -D "${WORK}/win.h" "${AUTHZ[@]}" -H "Range: ${RANGE}" --max-time 120)"
CR="$(hdr "${WORK}/win.h" content-range)"
LOG="$(mock_log)"
ASKED="$(printf '%s\n' "$LOG" | count_lines "GET ${BLOB_PATH} range=${RANGE}")"
if [ "$c" = "206" ] && [ "$CR" = "bytes ${START}-${END}/${LSIZE}" ] && cmp -s "${WORK}/win.b" "${WORK}/window.want" && [ "${ASKED:-0}" -ge 1 ]; then pass; else
  fail "Range GET: code=${c} (want 206) Content-Range='${CR}' bytes=$(size_of "${WORK}/win.b") window match=$(cmp -s "${WORK}/win.b" "${WORK}/window.want" && echo yes || echo no), upstream GETs with ${RANGE}=${ASKED:-0} (want 1). Mock log: $(printf '%s' "$LOG" | sed "s#${BLOB_PATH}#<layer>#g" | tr '\n' ';'). Main asks upstream for the whole layer"
fi

# ===========================================================================
# CONTROL
# ===========================================================================
begin_test "CONTROL: after the whole-layer fill, an unranged GET serves the layer from the cache, upstream sent the layer once"
FILLED=0
for _ in $(seq 1 60); do
  [ "$(mock_log | count_lines "SENT ${BLOB_PATH} range=- bytes=${LSIZE}")" -ge 1 ] 2>/dev/null && { FILLED=1; break; }
  sleep 1
done
# The cache commits just after the last upstream byte
sleep 3
c="$(code_to_file "${BASE_URL}/v2/${REMOTE}/app/blobs/${LD}" "${WORK}/full.b" -D "${WORK}/full.h" "${AUTHZ[@]}" --max-time 120)"
LOG="$(mock_log)"
FULL="$(printf '%s\n' "$LOG" | count_lines "GET ${BLOB_PATH}")"
echo "   upstream log: $(printf '%s' "$LOG" | sed "s#${BLOB_PATH}#<layer>#g" | tr '\n' ';')"
if [ "$FILLED" = "1" ] && [ "$c" = "200" ] && [ "$(digest_of "${WORK}/full.b")" = "$LD" ] && [ "${FULL:-0}" = "1" ]; then pass; else
  fail "fill sent=${FILLED} (want 1 within 60 s), unranged GET code=${c} (want 200) digest match=$([ "$(digest_of "${WORK}/full.b")" = "$LD" ] && echo yes || echo no), unranged upstream GETs=${FULL:-0} (want 1). Mock log: $(printf '%s' "$LOG" | sed "s#${BLOB_PATH}#<layer>#g" | tr '\n' ';')"
fi

# ===========================================================================
# #7241
# ===========================================================================
begin_test "FIX #7241: a cold Range GET through a Virtual is answered 206 with the exact window, and its Remote member asked upstream for that Range"
c="$(code_to_file "${BASE_URL}/v2/${VIRT}/app/blobs/${LD}" "${WORK}/vwin.b" -D "${WORK}/vwin.h" "${AUTHZ[@]}" -H "Range: ${VRANGE}" --max-time 120)"
CR="$(hdr "${WORK}/vwin.h" content-range)"
LOG="$(mock_log)"
ASKED="$(printf '%s\n' "$LOG" | count_lines "GET ${BLOB_PATH} range=${VRANGE}")"
if [ "$c" = "206" ] && [ "$CR" = "bytes ${VSTART}-${VEND}/${LSIZE}" ] && cmp -s "${WORK}/vwin.b" "${WORK}/vwindow.want" && [ "${ASKED:-0}" -ge 1 ]; then pass; else
  fail "Virtual Range GET: code=${c} (want 206) Content-Range='${CR}' bytes=$(size_of "${WORK}/vwin.b") window match=$(cmp -s "${WORK}/vwin.b" "${WORK}/vwindow.want" && echo yes || echo no), upstream GETs with ${VRANGE}=${ASKED:-0} (want 1). Mock log: $(printf '%s' "$LOG" | sed "s#${BLOB_PATH}#<layer>#g" | tr '\n' ';'). Main asks upstream for the whole layer"
fi

end_suite
