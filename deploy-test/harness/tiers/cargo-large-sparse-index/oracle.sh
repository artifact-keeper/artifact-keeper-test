#!/usr/bin/env bash
# =============================================================================
# tiers/cargo-large-sparse-index/oracle.sh: a Cargo sparse-index file past
#   8 MiB is served whole by a Remote and a Virtual, and still gates the
#   .crate cksum (artifact-keeper#6621)
# =============================================================================
# run.sh has stood up `storage.filesystem upstreams.mock-cargo-large` with
# RATE_LIMIT_ENABLED=false and exported BASE_URL, DB_CONTAINER, RUN_ID,
# DTF_SLOT, DTF_DIR, COMMON_SH. The mock serves a sparse registry at
# http://172.16.<slot>.94/ and is read with `docker exec`.
#
# Topology (keys suffixed per run):
#   R  remote -> mock   the index, cold then cached
#   D  remote -> mock   the downloads
#   M1, M2 remote -> mock, V virtual [M1, M2]
#
# Gates (RED on main before the fix, where the 8 MiB default ceiling applied):
#   R's index answers 200 with the upstream bytes, cold and cached (was 502)
#   V's index answers 200 with every upstream release (was 503)
#   D's download of 1.0.1, whose index cksum names other bytes, is not cached:
#   a second GET reaches the upstream again (was cached unverified)
# CONTROL (both images): config.json answers 200; D's 1.0.0, whose cksum
#   matches, is served with the upstream bytes and cached.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${RUN_ID:?}"; : "${DTF_SLOT:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"

SUF="${DTF_SLOT}x${RUN_ID##*-}-$$"
MOCK="ak-dtf${DTF_SLOT}-mock-cargo-large"
UP="http://172.16.${DTF_SLOT}.94"
NAME="dtf-long-index"
IDX="dt/f-/${NAME}"

R="cli-r-${SUF}"; D="cli-d-${SUF}"
M1="cli-m1-${SUF}"; M2="cli-m2-${SUF}"; V="cli-v-${SUF}"

WORK="$(mktemp -d -t dtf-cli-XXXXXX)"
cleanup() {
  local k
  for k in "$V" "$M1" "$M2" "$R" "$D"; do
    api_delete "/api/v1/repositories/${k}" >/dev/null 2>&1 || true
  done
  rm -rf "$WORK"
}
add_exit_handler "cleanup"

# fetch <tag> <path> -> HTTP status; body $WORK/<tag>.body
fetch() {
  curl -s --max-time 120 -o "$WORK/$1.body" -w '%{http_code}' "${BASE_URL}/cargo/$2" 2>/dev/null || echo 000
}
body_text() { head -c "${2:-200}" "$WORK/$1.body" 2>/dev/null | tr -dc '[:print:]' || true; }
sha_of() { { sha256sum "$WORK/$1.body" 2>/dev/null || shasum -a 256 "$WORK/$1.body" 2>/dev/null || echo none; } | cut -d' ' -f1; }
mock_get() {
  docker exec "$MOCK" python3 -c \
    "import urllib.request,sys; sys.stdout.write(urllib.request.urlopen('http://127.0.0.1'+sys.argv[1]).read().decode())" \
    "$1" 2>/dev/null || true
}
hits() { mock_get "/__hits?path=$1" | jq -r '.count // empty' 2>/dev/null || true; }
man() { jq -r "$1" "$WORK/manifest.json" 2>/dev/null || true; }
# versions <tag> -> distinct `vers` count of an NDJSON body
versions() { jq -r '.vers' "$WORK/$1.body" 2>/dev/null | sort -u | grep -c . || true; }

begin_suite "cargo-large-sparse-index (#6621)"

# =============================================================================
# SETUP (infra on failure)
# =============================================================================
begin_test "setup: admin auth, mock manifest, remotes and a two-member virtual"
auth_admin
setup_err=""
mock_get /__manifest > "$WORK/manifest.json"
index_bytes="$(man '.index_bytes // 0')"
if ! [ "${index_bytes:-0}" -gt 8388608 ] 2>/dev/null; then
  setup_err+="mock index is not past 8 MiB (${index_bytes:-none}); "
fi
for k in "$R" "$D" "$M1" "$M2"; do
  create_repo "$k" cargo remote "$UP" || setup_err+="create remote ${k}; "
done
create_repo "$V" cargo virtual || setup_err+="create virtual; "
for k in "$M1" "$M2"; do
  api_post "/api/v1/repositories/${V}/members" "{\"member_key\":\"${k}\"}" >/dev/null \
    || setup_err+="add ${k} to the virtual; "
done
if [ -n "$setup_err" ]; then
  infra_fail "setup did not complete" "$setup_err"
  end_suite
fi
pass

INDEX_SHA="$(man '.index_sha256')"
INDEX_LINES="$(man '.index_lines')"
GOOD_SHA="$(man '.crates["1.0.0"]')"
BAD_SHA="$(man '.crates["1.0.1"]')"
GOOD="api/v1/crates/${NAME}/1.0.0/download"
BAD="api/v1/crates/${NAME}/1.0.1/download"

# =============================================================================
# CONTROLS (true on both images)
# =============================================================================
begin_test "CONTROL: the Remote's config.json answers 200"
st="$(fetch cfg "${R}/config.json")"
if [ "$st" = "200" ] && jq -e '.dl' "$WORK/cfg.body" >/dev/null 2>&1; then
  pass
else
  fail "config.json of ${R}" "HTTP ${st}: $(body_text cfg)"
fi

# =============================================================================
# #6621: the index file past 8 MiB is served whole
# =============================================================================
begin_test "FIX #6621: a Remote serves a ${index_bytes}-byte sparse-index file whole, cold and cached (was 502)"
st1="$(fetch r_cold "${R}/${IDX}")"
st2="$(fetch r_warm "${R}/${IDX}")"
if [ "$st1" = "200" ] && [ "$(sha_of r_cold)" = "$INDEX_SHA" ] \
   && [ "$st2" = "200" ] && [ "$(sha_of r_warm)" = "$INDEX_SHA" ]; then
  pass
else
  fail "the Remote did not serve the upstream index file" \
    "cold HTTP ${st1} sha $(sha_of r_cold): $(body_text r_cold); cached HTTP ${st2} sha $(sha_of r_warm): $(body_text r_warm)"
fi

begin_test "FIX #6621: a Virtual over two Remotes serves every release of the file (was 503)"
st1="$(fetch v_cold "${V}/${IDX}")"
n1="$(versions v_cold)"
st2="$(fetch v_warm "${V}/${IDX}")"
n2="$(versions v_warm)"
ck="$(jq -r 'select(.vers=="1.0.0") | .cksum' "$WORK/v_cold.body" 2>/dev/null || true)"
if [ "$st1" = "200" ] && [ "$n1" = "$INDEX_LINES" ] && [ "$ck" = "$GOOD_SHA" ] \
   && [ "$st2" = "200" ] && [ "$n2" = "$INDEX_LINES" ]; then
  pass
else
  fail "the Virtual did not merge the members' index files" \
    "cold HTTP ${st1} releases ${n1:-0}/${INDEX_LINES} 1.0.0 cksum [${ck}]: $(body_text v_cold); again HTTP ${st2} releases ${n2:-0}"
fi

# =============================================================================
# The .crate cksum gate reads the same file
# =============================================================================
begin_test "CONTROL: a crate whose index cksum matches is served and cached"
st1="$(fetch good1 "${D}/${GOOD}")"
st2="$(fetch good2 "${D}/${GOOD}")"
h="$(hits "/${GOOD}")"
if [ "$st1" = "200" ] && [ "$(sha_of good1)" = "$GOOD_SHA" ] \
   && [ "$st2" = "200" ] && [ "$(sha_of good2)" = "$GOOD_SHA" ] && [ "$h" = "1" ]; then
  pass
else
  fail "1.0.0 was not served from the cache" \
    "HTTP ${st1}, ${st2}, sha $(sha_of good2), upstream GETs ${h:-?} (want 1)"
fi

begin_test "FIX #6621: a crate whose index cksum names other bytes is not cached (was cached unverified)"
st1="$(fetch bad1 "${D}/${BAD}")"
st2="$(fetch bad2 "${D}/${BAD}")"
h="$(hits "/${BAD}")"
if [ "$h" = "2" ]; then
  pass
else
  fail "1.0.1 (sha ${BAD_SHA}, index cksum names other bytes) was cached" \
    "HTTP ${st1}, ${st2}: $(body_text bad2); upstream GETs ${h:-?} (want 2)"
fi

end_suite
