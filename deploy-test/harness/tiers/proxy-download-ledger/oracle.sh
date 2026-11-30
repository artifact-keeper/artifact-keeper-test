#!/usr/bin/env bash
# =============================================================================
# tiers/proxy-download-ledger/oracle.sh
#   #4535 a virtual download answered by a Remote member is recorded once in
#         proxy_download_statistics, under the WINNING member's (id, path)
#   #4539 proxy download history survives cache eviction; /admin/downloads
#         lists proxy serves (source, repository_id, path, artifact_id null)
#         with source / repository_id filters; /admin/stats total_downloads
#         includes proxy serves with proxy_download_count as its breakdown
#   #4551 an over-quota Remote object is streamed and counted, and leaves no
#         0-byte proxy_cache_artifacts placeholder
#   #4267 a Maven download through a virtual from a hosted member is counted
#   #4341 an npm tarball GET through a Remote (no scan-on-proxy) is counted
#   #5635 concurrent cold fills into one Remote do not queue on its
#         usage-ledger row (1.13.0)
#   #6429 the re-catalog sweep restores a lost catalog row from its sidecar
#         without a read, and leaves removed entries alone (1.13.0)
# See the manifest for the bugs, the primitives and the gates.
#
# run.sh exported BASE_URL, DB_CONTAINER, ADMIN_PASS, RUN_ID, DTF_SLOT,
# TRIVY_PORT (the mock's published control port), RELEASE_GATE=1,
# JUNIT_OUTPUT_DIR, COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${DB_CONTAINER:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"
: "${DTF_SLOT:?}"; : "${TRIVY_PORT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"

BASE="$BASE_URL"
DBC="$DB_CONTAINER"
MOCK="http://127.0.0.1:${TRIVY_PORT}"
# The address the BACKEND reaches the mock at (profiles/upstreams.mock-files.yml).
UP="http://172.16.${DTF_SLOT}.76"

setup_workdir
W="$WORK_DIR"

# common.sh may run under `set -e`: every probe below swallows its own failure
# and the assertion that reads the (possibly empty) value judges it.
jqr(){ jq -r "$1" 2>/dev/null || true; }
psql_q(){ docker exec "$DBC" psql -U registry -d artifact_registry -tAc "$1" 2>/dev/null | tr -d '[:space:]' || true; }
sha_of(){ sha256sum "$1" 2>/dev/null | awk '{print $1}' || true; }

FAILS=0
DETAIL=""
fail_g(){ echo "   !!! GATE-FAIL: $1"; FAILS=$((FAILS+1)); DETAIL="${DETAIL}GATE-FAIL: $1
"; }
note(){ echo "   $1"; DETAIL="${DETAIL}$1
"; }
reset_case(){ FAILS=0; DETAIL=""; }
finish_case(){ if [ "$FAILS" -eq 0 ]; then pass; else fail "$1" "$DETAIL"; fi; }

# --- mock upstream control (profiles/upstreams.mock-files.yml) -----------------
mock_put(){ # <path> <file> [content-type]
  curl -s --max-time 10 -X PUT --data-binary @"$2" \
    "${MOCK}/__file?path=$1&ctype=${3:-application/octet-stream}" | jqr '.bytes // empty'
}
mock_gets(){ curl -s --max-time 5 "${MOCK}/__requests?path=$1" | jqr '.get // empty'; }

# --- statistics rows ---------------------------------------------------------
# Every request of a case carries its own User-Agent, so the case counts only
# its own rows. user_agent exists in both tables on every image, so the count
# itself is portable; the (repository_id, path) history key is 1.11.0+ (#4539).
pds_ua(){ psql_q "SELECT count(*) FROM proxy_download_statistics WHERE user_agent = '$1'"; }
ds_ua(){ psql_q "SELECT count(*) FROM download_statistics WHERE user_agent = '$1'"; }
# wait_count <fn> <ua> <want>: the recorders are deferred off the response
# path (#3778), so poll up to ~10 s for the expected count. Echoes the last.
wait_count(){
  local _i n=""
  for _i in $(seq 1 20); do
    n="$("$1" "$2")"
    [ "$n" = "$3" ] && break
    sleep 0.5
  done
  echo "${n:-?}"
}

# get <url> <out> <ua> -> "<http_code>"; head <url> <ua> -> "<http_code>"
get(){ curl -s --max-time 30 -o "$2" -w '%{http_code}' -A "$3" -H "Authorization: Bearer $TOK" "$1" || true; }
head_req(){ curl -s --max-time 30 -I -o /dev/null -w '%{http_code}' -A "$2" -H "Authorization: Bearer $TOK" "$1" || true; }
# A HEAD must add nothing; the recorder is deferred, so give it time to (not) land.
HEAD_SETTLE_SECS=3

# =============================================================================
begin_suite "proxy-download-ledger"

begin_test "setup: admin login, upstream files on the mock, Remote / virtual / hosted repositories"
TOK="$(curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"${ADMIN_PASS}\"}" | jqr '.access_token // .token // empty')"
if [ -z "$TOK" ]; then infra_fail "admin login failed at $BASE"; end_suite; fi
if [ "$(curl -s --max-time 5 "${MOCK}/__readyz" || true)" != "ok" ]; then
  infra_fail "mock upstream not reachable on ${MOCK} (profiles/upstreams.mock-files.yml)"; end_suite
fi
SUF="${RUN_ID##*-}-$$"
R_GEN="pdl-gen-${SUF}"        # generic Remote on ${UP}/g/
R_MISS="pdl-miss-${SUF}"      # generic Remote on ${UP}/nothere/ (every path 404s)
V_GEN="pdl-vgen-${SUF}"       # generic virtual: [R_MISS (1), R_GEN (2)]
R_QUOTA="pdl-quota-${SUF}"    # generic Remote on ${UP}/g/ with quota_bytes 1000
M_HOST="pdl-mvnh-${SUF}"      # Maven hosted
M_VIRT="pdl-mvnv-${SUF}"      # Maven virtual: [M_HOST]
N_REM="pdl-npm-${SUF}"        # npm Remote on ${UP}/npm/

mk(){ # <json body> -> key
  curl -s -X POST "$BASE/api/v1/repositories" -H "Authorization: Bearer $TOK" \
    -H 'Content-Type: application/json' -d "$1" | jqr '.key // empty'
}
repo_json(){ # <key> <format> <type> [upstream] [quota]
  jq -n --arg k "$1" --arg f "$2" --arg t "$3" --arg u "${4:-}" --arg q "${5:-}" \
    '{key:$k,name:$k,format:$f,repo_type:$t,is_public:false}
     + (if $u == "" then {} else {upstream_url:$u} end)
     + (if $q == "" then {} else {quota_bytes:($q|tonumber)} end)'
}
add_member(){ # <virtual> <member> <priority> -> http code
  curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/api/v1/repositories/$1/members" \
    -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' \
    -d "{\"member_key\":\"$2\",\"priority\":$3}" || true
}
repo_id(){ curl -s -H "Authorization: Bearer $TOK" "$BASE/api/v1/repositories/$1" | jqr '.id // empty'; }

# Upstream files. Random bytes so a served body is provably the upstream's.
head -c 5000 /dev/urandom > "$W/virt.bin"
head -c 5000 /dev/urandom > "$W/direct.bin"
head -c 5000 /dev/urandom > "$W/evict.bin"
head -c 5000 /dev/urandom > "$W/big.bin"     # 5000 bytes > the 1000-byte quota
head -c 3000 /dev/urandom > "$W/lib.jar"
SETUP_ERR=""
[ "$(mock_put "/g/v/virt-${SUF}.bin" "$W/virt.bin")" = "5000" ] || SETUP_ERR="${SETUP_ERR} mock:virt"
[ "$(mock_put "/g/d/direct-${SUF}.bin" "$W/direct.bin")" = "5000" ] || SETUP_ERR="${SETUP_ERR} mock:direct"
[ "$(mock_put "/g/e/evict-${SUF}.bin" "$W/evict.bin")" = "5000" ] || SETUP_ERR="${SETUP_ERR} mock:evict"
[ "$(mock_put "/g/q/big-${SUF}.bin" "$W/big.bin")" = "5000" ] || SETUP_ERR="${SETUP_ERR} mock:big"

# An npm package the Remote can serve: packument + tarball, published in 2020
# (long before any age gate, and no scan-on-proxy is configured).
PKG="dtfpdl${DTF_SLOT}x$$"
mkdir -p "$W/npm/package"
printf '{"name":"%s","version":"1.0.0"}\n' "$PKG" > "$W/npm/package/package.json"
tar -czf "$W/pkg.tgz" -C "$W/npm" package
NPM_SHA1="$(sha1sum "$W/pkg.tgz" | awk '{print $1}')"
NPM_INT="sha512-$(openssl dgst -sha512 -binary "$W/pkg.tgz" | base64 | tr -d '\n')"
jq -n --arg n "$PKG" --arg u "${UP}/npm/${PKG}/-/${PKG}-1.0.0.tgz" --arg s "$NPM_SHA1" --arg i "$NPM_INT" \
  '{name:$n,"dist-tags":{latest:"1.0.0"},
    time:{created:"2020-01-01T00:00:00.000Z",modified:"2020-01-01T00:00:00.000Z","1.0.0":"2020-01-01T00:00:00.000Z"},
    versions:{"1.0.0":{name:$n,version:"1.0.0",dist:{tarball:$u,shasum:$s,integrity:$i}}}}' > "$W/packument.json"
[ -n "$(mock_put "/npm/${PKG}" "$W/packument.json" application/json)" ] || SETUP_ERR="${SETUP_ERR} mock:packument"
[ -n "$(mock_put "/npm/${PKG}/-/${PKG}-1.0.0.tgz" "$W/pkg.tgz")" ] || SETUP_ERR="${SETUP_ERR} mock:tarball"

[ "$(mk "$(repo_json "$R_GEN" generic remote "${UP}/g/")")" = "$R_GEN" ] || SETUP_ERR="${SETUP_ERR} ${R_GEN}"
[ "$(mk "$(repo_json "$R_MISS" generic remote "${UP}/nothere/")")" = "$R_MISS" ] || SETUP_ERR="${SETUP_ERR} ${R_MISS}"
[ "$(mk "$(repo_json "$V_GEN" generic virtual)")" = "$V_GEN" ] || SETUP_ERR="${SETUP_ERR} ${V_GEN}"
[ "$(mk "$(repo_json "$R_QUOTA" generic remote "${UP}/g/" 1000)")" = "$R_QUOTA" ] || SETUP_ERR="${SETUP_ERR} ${R_QUOTA}"
[ "$(mk "$(repo_json "$M_HOST" maven local)")" = "$M_HOST" ] || SETUP_ERR="${SETUP_ERR} ${M_HOST}"
[ "$(mk "$(repo_json "$M_VIRT" maven virtual)")" = "$M_VIRT" ] || SETUP_ERR="${SETUP_ERR} ${M_VIRT}"
[ "$(mk "$(repo_json "$N_REM" npm remote "${UP}/npm/")")" = "$N_REM" ] || SETUP_ERR="${SETUP_ERR} ${N_REM}"
case "$(add_member "$V_GEN" "$R_MISS" 1)" in 200|201) ;; *) SETUP_ERR="${SETUP_ERR} member:${R_MISS}";; esac
case "$(add_member "$V_GEN" "$R_GEN" 2)" in 200|201) ;; *) SETUP_ERR="${SETUP_ERR} member:${R_GEN}";; esac
case "$(add_member "$M_VIRT" "$M_HOST" 1)" in 200|201) ;; *) SETUP_ERR="${SETUP_ERR} member:${M_HOST}";; esac
MVN_PATH="com/dtf/pdl${DTF_SLOT}x$$/1.0/pdl${DTF_SLOT}x$$-1.0.jar"
code="$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $TOK" \
  --data-binary @"$W/lib.jar" "$BASE/maven/${M_HOST}/${MVN_PATH}" || true)"
case "$code" in 200|201|204) ;; *) SETUP_ERR="${SETUP_ERR} maven-deploy:${code}";; esac
ID_GEN="$(repo_id "$R_GEN")"; ID_MISS="$(repo_id "$R_MISS")"; ID_QUOTA="$(repo_id "$R_QUOTA")"
[ -n "$ID_GEN" ] && [ -n "$ID_MISS" ] && [ -n "$ID_QUOTA" ] || SETUP_ERR="${SETUP_ERR} repo-ids"
if [ -n "$SETUP_ERR" ]; then infra_fail "setup failed:${SETUP_ERR}"; end_suite; fi
echo "-- upstream ${UP}; remotes ${R_GEN} ${R_MISS} ${R_QUOTA} ${N_REM}; virtuals ${V_GEN} ${M_VIRT}"
pass

# =============================================================================
# CONTROL (both images): a direct generic Remote GET returns the upstream bytes
# and is counted once in proxy_download_statistics (#2260/#2705); a HEAD adds
# nothing.
# =============================================================================
begin_test "CONTROL: a direct Remote GET serves the upstream bytes and is counted once; a HEAD is not counted"
reset_case
UA="pdl-direct-${SUF}"
code="$(get "$BASE/api/v1/repositories/${R_GEN}/download/d/direct-${SUF}.bin" "$W/o.bin" "$UA")"
[ "$code" = "200" ] || fail_g "direct Remote GET answered ${code}, expected 200"
[ "$(sha_of "$W/o.bin")" = "$(sha_of "$W/direct.bin")" ] || fail_g "direct Remote GET body is not the upstream's bytes"
n="$(wait_count pds_ua "$UA" 1)"
[ "$n" = "1" ] || fail_g "proxy_download_statistics rows for the direct GET = ${n}, expected 1"
code="$(head_req "$BASE/api/v1/repositories/${R_GEN}/download/d/direct-${SUF}.bin" "$UA")"
sleep "$HEAD_SETTLE_SECS"
n="$(pds_ua "$UA")"
[ "$n" = "1" ] || fail_g "after a HEAD (${code}) the row count is ${n}, expected still 1"
note "direct GET rows=1, after HEAD rows=${n}"
finish_case "a direct Remote GET was not counted exactly once"

# CONTROL (both images): a hosted Maven artifact fetched directly is counted
# once in download_statistics; a HEAD adds nothing.
begin_test "CONTROL: a direct hosted Maven GET is counted once in download_statistics; a HEAD is not"
reset_case
UA="pdl-mvn-direct-${SUF}"
code="$(get "$BASE/maven/${M_HOST}/${MVN_PATH}" "$W/o.jar" "$UA")"
[ "$code" = "200" ] || fail_g "direct Maven GET answered ${code}, expected 200"
[ "$(sha_of "$W/o.jar")" = "$(sha_of "$W/lib.jar")" ] || fail_g "direct Maven GET body is not the deployed jar"
n="$(wait_count ds_ua "$UA" 1)"
[ "$n" = "1" ] || fail_g "download_statistics rows for the direct Maven GET = ${n}, expected 1"
head_req "$BASE/maven/${M_HOST}/${MVN_PATH}" "$UA" >/dev/null
sleep "$HEAD_SETTLE_SECS"
n="$(ds_ua "$UA")"
[ "$n" = "1" ] || fail_g "after a HEAD the download_statistics count is ${n}, expected still 1"
finish_case "a direct hosted Maven GET was not counted exactly once"

# CONTROL (both images): an object larger than the Remote's quota is still
# served in full, every time from upstream (it is never cached), and each GET
# is counted.
begin_test "CONTROL: an over-quota Remote object is streamed in full from upstream on every GET and each GET is counted"
reset_case
UA="pdl-quota-${SUF}"
before="$(mock_gets "/g/q/big-${SUF}.bin")"
for i in 1 2; do
  code="$(get "$BASE/api/v1/repositories/${R_QUOTA}/download/q/big-${SUF}.bin" "$W/o.bin" "$UA")"
  [ "$code" = "200" ] || fail_g "over-quota GET #${i} answered ${code}, expected 200"
  [ "$(sha_of "$W/o.bin")" = "$(sha_of "$W/big.bin")" ] || fail_g "over-quota GET #${i} body is not the upstream's 5000 bytes"
done
after="$(mock_gets "/g/q/big-${SUF}.bin")"
[ "$((${after:-0} - ${before:-0}))" = "2" ] || fail_g "upstream GETs for the over-quota object went ${before} -> ${after}, expected +2 (never cached)"
n="$(wait_count pds_ua "$UA" 2)"
[ "$n" = "2" ] || fail_g "proxy_download_statistics rows for the two over-quota GETs = ${n}, expected 2"
note "upstream GETs ${before} -> ${after}; rows=${n}"
finish_case "the over-quota stream-through control did not hold"

# =============================================================================
# FIX #4535 (RED on 1.10.0): a virtual GET won by a Remote member.
# =============================================================================
begin_test "FIX #4535: a virtual GET won by a Remote member records one row under that member's (id, path); the losing member and a HEAD record none"
reset_case
UA="pdl-virt-${SUF}"
code="$(get "$BASE/api/v1/repositories/${V_GEN}/download/v/virt-${SUF}.bin" "$W/o.bin" "$UA")"
[ "$code" = "200" ] || fail_g "virtual GET answered ${code}, expected 200"
[ "$(sha_of "$W/o.bin")" = "$(sha_of "$W/virt.bin")" ] || fail_g "virtual GET body is not the upstream's bytes"
n="$(wait_count pds_ua "$UA" 1)"
[ "$n" = "1" ] || fail_g "proxy_download_statistics rows for the virtual GET = ${n}, expected 1 (1.10.0 records none: #4535)"
win="$(psql_q "SELECT count(*) FROM proxy_download_statistics WHERE user_agent = '${UA}' AND repository_id = '${ID_GEN}' AND path = 'v/virt-${SUF}.bin'")"
[ "$win" = "1" ] || fail_g "no row keyed on the winning member ${R_GEN} and path v/virt-${SUF}.bin (got '${win}')"
lose="$(psql_q "SELECT count(*) FROM proxy_download_statistics WHERE repository_id = '${ID_MISS}'")"
[ "$lose" = "0" ] || fail_g "the losing member ${R_MISS} has ${lose} rows, expected 0"
head_req "$BASE/api/v1/repositories/${V_GEN}/download/v/virt-${SUF}.bin" "$UA" >/dev/null
sleep "$HEAD_SETTLE_SECS"
n2="$(pds_ua "$UA")"
[ "$n2" = "1" ] || fail_g "after a HEAD through the virtual the row count is ${n2}, expected still 1"
note "rows=${n} winner-keyed=${win} loser=${lose} after-HEAD=${n2}"
finish_case "a Remote member's winning virtual serve was not recorded once under that member"

# =============================================================================
# FIX #4539 (RED on 1.10.0): history survives eviction.
# =============================================================================
begin_test "FIX #4539: evicting a cached entry keeps its download rows, keyed on repository_id + path (#6504: left untouched, not rewritten)"
reset_case
UA="pdl-evict-${SUF}"
code="$(get "$BASE/api/v1/repositories/${R_GEN}/download/e/evict-${SUF}.bin" "$W/o.bin" "$UA")"
[ "$code" = "200" ] || fail_g "GET answered ${code}, expected 200"
n="$(wait_count pds_ua "$UA" 1)"
[ "$n" = "1" ] || fail_g "rows before eviction = ${n}, expected 1"
# The catalog row is published by the tee writer after the response; wait for it
# so the eviction has something to remove.
for _i in $(seq 1 20); do
  [ "$(psql_q "SELECT count(*) FROM proxy_cache_artifacts WHERE repository_id = '${ID_GEN}' AND path = 'e/evict-${SUF}.bin'")" = "1" ] && break
  sleep 0.5
done
# The entry's catalog id before eviction: since #6504 the history row keeps it.
entry_id="$(psql_q "SELECT id FROM proxy_cache_artifacts WHERE repository_id = '${ID_GEN}' AND path = 'e/evict-${SUF}.bin'")"
inv="$(curl -s -X POST -H "Authorization: Bearer $TOK" \
  "$BASE/api/v1/repositories/${R_GEN}/cache/invalidate?path=e/evict-${SUF}.bin" | jqr '.invalidated // empty')"
[ "$inv" = "true" ] || fail_g "POST cache/invalidate did not answer invalidated:true (got '${inv}')"
cat_rows="$(psql_q "SELECT count(*) FROM proxy_cache_artifacts WHERE repository_id = '${ID_GEN}' AND path = 'e/evict-${SUF}.bin'")"
[ "$cat_rows" = "0" ] || fail_g "the catalog row is still there after eviction (${cat_rows}); the eviction did not happen"
sleep 1
n="$(pds_ua "$UA")"
[ "$n" = "1" ] || fail_g "download rows after eviction = ${n}, expected 1 (1.10.0 cascades the delete: #4539)"
# What eviction does to the surviving row's proxy_cache_id depends on the
# schema, so the oracle reads the schema instead of guessing from a version:
#   - the 279 foreign key present (1.11.0 .. 1.12.x, main before
#     artifact-keeper#6537): ON DELETE SET NULL rewrites the row to NULL;
#   - the foreign key dropped (migration 439, #6504 / artifact-keeper#6537):
#     eviction rewrites nothing, so the row still carries the evicted entry's
#     id, and that id matches no catalog row any more.
# Either way the row survives keyed on (repository_id, path): the #4539 contract.
fk="$(psql_q "SELECT count(*) FROM pg_constraint WHERE conname = 'proxy_download_statistics_proxy_cache_id_fkey'")"
if [ "$fk" = "0" ]; then
  if [ -z "$entry_id" ]; then
    fail_g "no catalog id was read for e/evict-${SUF}.bin before eviction"
    kept="?"
  else
    kept="$(psql_q "SELECT count(*) FROM proxy_download_statistics WHERE user_agent = '${UA}' AND proxy_cache_id = '${entry_id}' AND repository_id = '${ID_GEN}' AND path = 'e/evict-${SUF}.bin'")"
    [ "$kept" = "1" ] || fail_g "the surviving row is not (proxy_cache_id ${entry_id} unchanged, repository_id ${R_GEN}, path e/evict-${SUF}.bin) (got '${kept}'; #6504: eviction leaves the row untouched)"
    dangling="$(psql_q "SELECT count(*) FROM proxy_cache_artifacts WHERE id = '${entry_id}'")"
    [ "$dangling" = "0" ] || fail_g "the evicted entry's id ${entry_id} still matches ${dangling} catalog rows"
  fi
  note "schema: 279 FK dropped (#6504); catalog rows after eviction=${cat_rows}; download rows=${n}; untouched+keyed=${kept}"
else
  kept="$(psql_q "SELECT count(*) FROM proxy_download_statistics WHERE user_agent = '${UA}' AND proxy_cache_id IS NULL AND repository_id = '${ID_GEN}' AND path = 'e/evict-${SUF}.bin'")"
  [ "$kept" = "1" ] || fail_g "the surviving row is not (proxy_cache_id NULL, repository_id ${R_GEN}, path e/evict-${SUF}.bin) (got '${kept}')"
  note "schema: 279 FK present; catalog rows after eviction=${cat_rows}; download rows=${n}; detached+keyed=${kept}"
fi
finish_case "proxy download history did not survive eviction"

begin_test "FIX #4539: /admin/downloads lists proxy serves (source, repository_id, path, artifact_id null) and honours source / repository_id filters"
reset_case
resp="$(curl -s -H "Authorization: Bearer $TOK" "$BASE/api/v1/admin/downloads?source=proxy&repository_id=${ID_GEN}&per_page=100")"
row="$(echo "$resp" | jq -c --arg ua "pdl-evict-${SUF}" '[.downloads[]? | select(.user_agent == $ua)][0] // empty' 2>/dev/null || true)"
if [ -z "$row" ]; then
  fail_g "source=proxy&repository_id=${R_GEN} does not list the evicted entry's download (1.10.0 lists hosted rows only: #4539); body: $(echo "$resp" | head -c 300)"
else
  [ "$(echo "$row" | jqr '.source')" = "proxy" ] || fail_g "row source is '$(echo "$row" | jqr '.source')', expected proxy"
  [ "$(echo "$row" | jqr '.artifact_id')" = "null" ] || fail_g "row artifact_id is '$(echo "$row" | jqr '.artifact_id')', expected null"
  [ "$(echo "$row" | jqr '.repository_id')" = "$ID_GEN" ] || fail_g "row repository_id is '$(echo "$row" | jqr '.repository_id')', expected ${ID_GEN}"
  [ "$(echo "$row" | jqr '.path')" = "e/evict-${SUF}.bin" ] || fail_g "row path is '$(echo "$row" | jqr '.path')', expected e/evict-${SUF}.bin"
  note "row: ${row}"
fi
others="$(echo "$resp" | jq '[.downloads[]? | select(.source != "proxy" or .repository_id != $id)] | length' --arg id "$ID_GEN" 2>/dev/null || echo '?')"
[ "$others" = "0" ] || fail_g "the source=proxy&repository_id filter returned ${others} rows from another source or repository"
hosted="$(curl -s -H "Authorization: Bearer $TOK" "$BASE/api/v1/admin/downloads?source=hosted&repository_id=${ID_GEN}&per_page=100" \
  | jq -r --arg ua "pdl-evict-${SUF}" '[.downloads[]? | select(.user_agent == $ua)] | length' 2>/dev/null || echo '?')"
[ "$hosted" = "0" ] || fail_g "source=hosted lists the proxy serve (${hosted} rows)"
finish_case "/admin/downloads does not report proxy serves"

begin_test "FIX #4539: /admin/stats total_downloads includes a proxy serve; proxy_download_count is its breakdown"
reset_case
s0="$(curl -s -H "Authorization: Bearer $TOK" "$BASE/api/v1/admin/stats")"
t0="$(echo "$s0" | jqr '.total_downloads // empty')"; p0="$(echo "$s0" | jqr '.proxy_download_count // empty')"
UA="pdl-stats-${SUF}"
get "$BASE/api/v1/repositories/${R_GEN}/download/d/direct-${SUF}.bin" "$W/o.bin" "$UA" >/dev/null
wait_count pds_ua "$UA" 1 >/dev/null
s1="$(curl -s -H "Authorization: Bearer $TOK" "$BASE/api/v1/admin/stats")"
t1="$(echo "$s1" | jqr '.total_downloads // empty')"; p1="$(echo "$s1" | jqr '.proxy_download_count // empty')"
note "total_downloads ${t0} -> ${t1}; proxy_download_count ${p0:-absent} -> ${p1:-absent}"
if [ -z "$p0" ] || [ -z "$p1" ]; then
  fail_g "/admin/stats has no proxy_download_count (1.10.0: #4539)"
else
  [ "$((p1 - p0))" = "1" ] || fail_g "proxy_download_count moved by $((p1 - p0)), expected 1"
fi
if [ -z "$t0" ] || [ -z "$t1" ] || [ "$((t1 - t0))" != "1" ]; then
  fail_g "total_downloads moved ${t0} -> ${t1}, expected +1 for one proxy serve (1.10.0 counts hosted only: #4539)"
fi
finish_case "/admin/stats does not count proxy serves"

# =============================================================================
# FIX #4551 (RED on 1.10.0): no 0-byte placeholder for the over-quota object.
# =============================================================================
begin_test "FIX #4551: the over-quota object leaves no proxy_cache_artifacts row; its download rows carry the (repository_id, path) key"
reset_case
cat_rows="$(psql_q "SELECT count(*) FROM proxy_cache_artifacts WHERE repository_id = '${ID_QUOTA}'")"
zero_rows="$(psql_q "SELECT count(*) FROM proxy_cache_artifacts WHERE repository_id = '${ID_QUOTA}' AND size_bytes = 0")"
[ "$cat_rows" = "0" ] || fail_g "${R_QUOTA} has ${cat_rows} catalog rows (${zero_rows} of them 0-byte) for an object that was never cached (1.10.0 leaves a 0-byte placeholder: #4551)"
keyed="$(psql_q "SELECT count(*) FROM proxy_download_statistics WHERE user_agent = 'pdl-quota-${SUF}' AND repository_id = '${ID_QUOTA}' AND path = 'q/big-${SUF}.bin' AND proxy_cache_id IS NULL")"
[ "$keyed" = "2" ] || fail_g "the two over-quota downloads are not keyed on (${R_QUOTA}, q/big-${SUF}.bin) with no catalog link (got '${keyed}')"
note "catalog rows=${cat_rows} (0-byte=${zero_rows}); keyed download rows=${keyed}"
finish_case "an over-quota Remote serve left a catalog placeholder"

# =============================================================================
# FIX #4267 (RED on 1.10.0): Maven through a virtual from a hosted member.
# =============================================================================
begin_test "FIX #4267: a Maven GET through a virtual from a hosted member is counted once; a HEAD is not"
reset_case
UA="pdl-mvn-virt-${SUF}"
code="$(get "$BASE/maven/${M_VIRT}/${MVN_PATH}" "$W/o.jar" "$UA")"
[ "$code" = "200" ] || fail_g "Maven virtual GET answered ${code}, expected 200"
[ "$(sha_of "$W/o.jar")" = "$(sha_of "$W/lib.jar")" ] || fail_g "Maven virtual GET body is not the deployed jar"
n="$(wait_count ds_ua "$UA" 1)"
[ "$n" = "1" ] || fail_g "download_statistics rows for the virtual GET = ${n}, expected 1 (1.10.0 records none: #4267)"
art="$(psql_q "SELECT count(*) FROM download_statistics d JOIN artifacts a ON a.id = d.artifact_id JOIN repositories r ON r.id = a.repository_id WHERE d.user_agent = '${UA}' AND r.key = '${M_HOST}'")"
[ "$art" = "1" ] || fail_g "the row is not attributed to the hosted member's artifact (got '${art}')"
head_req "$BASE/maven/${M_VIRT}/${MVN_PATH}" "$UA" >/dev/null
sleep "$HEAD_SETTLE_SECS"
n2="$(ds_ua "$UA")"
[ "$n2" = "1" ] || fail_g "after a HEAD through the virtual the count is ${n2}, expected still 1"
note "rows=${n} attributed=${art} after-HEAD=${n2}"
finish_case "a Maven download through a virtual was not counted"

# =============================================================================
# FIX #4341 (RED on 1.10.0): npm tarball through a Remote.
# =============================================================================
begin_test "FIX #4341: an npm tarball GET through a Remote is counted once; a HEAD is not"
reset_case
UA="pdl-npm-${SUF}"
code="$(get "$BASE/npm/${N_REM}/${PKG}/-/${PKG}-1.0.0.tgz" "$W/o.tgz" "$UA")"
[ "$code" = "200" ] || fail_g "npm tarball GET answered ${code}, expected 200"
[ "$(sha_of "$W/o.tgz")" = "$(sha_of "$W/pkg.tgz")" ] || fail_g "npm tarball body is not the upstream tarball"
n="$(wait_count pds_ua "$UA" 1)"
[ "$n" = "1" ] || fail_g "proxy_download_statistics rows for the tarball GET = ${n}, expected 1 (1.10.0 records none: #4341)"
head_req "$BASE/npm/${N_REM}/${PKG}/-/${PKG}-1.0.0.tgz" "$UA" >/dev/null
sleep "$HEAD_SETTLE_SECS"
n2="$(pds_ua "$UA")"
[ "$n2" = "1" ] || fail_g "after a HEAD the count is ${n2}, expected still 1"
note "rows=${n} after-HEAD=${n2}"
finish_case "an npm Remote tarball download was not counted"

# =============================================================================
# FIX #5635: concurrent cold fills into one Remote do not queue on its
# usage-ledger row.
#
# Every fill's catalog upsert charges the Remote's repository_usage_ledger row
# (migration 182's trigger), and before 1.13.0 each one held that row lock
# through its own synchronous WAL flush, so fills into one Remote committed
# one flush at a time. The fix commits that one transaction without waiting
# for the flush, which releases the row as soon as the commit is recorded.
#
# Deterministic proxy: the flush is made to cost FILL_DELAY_MS on purpose
# (commit_delay, with commit_siblings 0 so every synchronous commit pays it,
# as on a slow disk). FILL_N fills that commit together then need at least
# FILL_N x FILL_DELAY_MS on main for the last catalog row to land, because
# each waits for the previous one's flush; with the fix the queue does not
# form and they land within a few delays. The bound on main is arithmetic,
# not a timing guess: the gate sits at half of it.
# =============================================================================
begin_test "FIX #5635: ${FILL_N:=24} concurrent cold fills into one Remote land their catalog rows without queueing on the ledger row (commit_delay ${FILL_DELAY_MS:=100} ms)"
reset_case
R_FILL="pdl-fill-${SUF}"
[ "$(mk "$(repo_json "$R_FILL" generic remote "${UP}/g/")")" = "$R_FILL" ] || fail_g "could not create ${R_FILL}"
ID_FILL="$(repo_id "$R_FILL")"
head -c 2048 /dev/urandom > "$W/fill.bin"
for i in $(seq 1 "$FILL_N"); do
  [ "$(mock_put "/g/f/fill-${SUF}-${i}.bin" "$W/fill.bin")" = "2048" ] || fail_g "mock:fill-${i}"
done
# Whatever happens below (a failed case, set -e, a signal), the server's
# commit settings go back to their defaults before the oracle exits.
reset_commit_delay(){
  psql_q "ALTER SYSTEM RESET commit_delay" >/dev/null || true
  psql_q "ALTER SYSTEM RESET commit_siblings" >/dev/null || true
  psql_q "SELECT pg_reload_conf()" >/dev/null || true
}
add_exit_handler reset_commit_delay
psql_q "ALTER SYSTEM SET commit_delay = $((FILL_DELAY_MS * 1000))" >/dev/null
psql_q "ALTER SYSTEM SET commit_siblings = 0" >/dev/null
psql_q "SELECT pg_reload_conf()" >/dev/null
sleep 1
delay="$(psql_q "SHOW commit_delay")"
t0="$(date +%s%N)"
for i in $(seq 1 "$FILL_N"); do
  get "$BASE/api/v1/repositories/${R_FILL}/download/f/fill-${SUF}-${i}.bin" "$W/fill-${i}.out" "pdl-fill-${SUF}" >/dev/null &
done
wait
landed=""
for _ in $(seq 1 600); do
  landed="$(psql_q "SELECT count(*) FROM proxy_cache_artifacts WHERE repository_id = '${ID_FILL}' AND size_bytes = 2048")"
  [ "${landed:-0}" -ge "$FILL_N" ] && break
  sleep 0.05
done
t1="$(date +%s%N)"
reset_commit_delay
ms=$(( (t1 - t0) / 1000000 ))
floor=$(( FILL_N * FILL_DELAY_MS ))
ok=0
for i in $(seq 1 "$FILL_N"); do
  [ "$(sha_of "$W/fill-${i}.out")" = "$(sha_of "$W/fill.bin")" ] && ok=$((ok + 1))
done
note "commit_delay=${delay}; ${ok}/${FILL_N} bodies served; ${landed:-?}/${FILL_N} catalog rows landed after ${ms} ms (queued floor ${floor} ms, gate < $((floor / 2)) ms)"
[ "$ok" = "$FILL_N" ] || fail_g "${ok}/${FILL_N} cold GETs returned the upstream bytes"
[ "${landed:-0}" -ge "$FILL_N" ] || fail_g "only ${landed:-0}/${FILL_N} catalog rows landed"
[ "$ms" -lt $((floor / 2)) ] || fail_g "the ${FILL_N} fills' catalog rows took ${ms} ms to land, at least the ${floor} ms a one-flush-at-a-time ledger queue needs: the fills still serialise on the Remote's usage-ledger row (#5635)"
finish_case "concurrent cold fills still queue on the Remote's usage-ledger row"


# =============================================================================
# FIX #6429: a cached file whose catalog row was lost is re-cataloged by the
# background sweep, without a read; a removed entry is not.
#
# Since #5635 the fill's catalog row commits asynchronously, so a database
# crash or failover can lose it while the cached file and its sidecar stay.
# Before #6429 only a later read of that file brought the row back, so its
# bytes stayed missing from the Remote's usage ledger (quota, cache cap) and
# from eviction. The oracle loses the rows itself (DELETE, which debits the
# ledger through the same trigger) and keeps the files.
# profiles/proxy.recatalog-fast.yml runs a pass every 10 s.
# =============================================================================
SW_WAIT_SECS="${SW_WAIT_SECS:-120}"
R_SW="pdl-sweep-${SUF}"
[ "$(mk "$(repo_json "$R_SW" generic remote "${UP}/g/")")" = "$R_SW" ] || fail_g "could not create ${R_SW}"
ID_SW="$(repo_id "$R_SW")"
SW_SHA=()
for i in 1 2 3 4 5 6; do
  head -c $((4000 + i)) /dev/urandom > "$W/sw-${i}.bin"
  SW_SHA[i]="$(sha_of "$W/sw-${i}.bin")"
  mock_put "/g/s/sw-${SUF}-${i}.bin" "$W/sw-${i}.bin" >/dev/null
done
sw_path(){ echo "s/sw-${SUF}-$1.bin"; }
sw_row(){ psql_q "SELECT size_bytes || ':' || COALESCE(checksum_sha256,'') FROM proxy_cache_artifacts WHERE repository_id = '${ID_SW}' AND path = '$(sw_path "$1")'"; }
sw_lose(){ psql_q "WITH d AS (DELETE FROM proxy_cache_artifacts WHERE repository_id = '${ID_SW}' AND path = '$(sw_path "$1")' RETURNING 1) SELECT count(*) FROM d"; }
sw_ledger(){ psql_q "SELECT (SELECT proxy_bytes FROM repository_usage_ledger WHERE repository_id = '${ID_SW}') || '/' || (SELECT COALESCE(SUM(size_bytes),0) FROM proxy_cache_artifacts WHERE repository_id = '${ID_SW}')"; }
# Cold-fill every file, then wait for each catalog row.
SW_FILL_ERR=""
for i in 1 2 3 4 5 6; do
  code="$(get "$BASE/api/v1/repositories/${R_SW}/download/$(sw_path "$i")" "$W/sw-${i}.out" "pdl-sw-${SUF}")"
  [ "$code" = "200" ] && [ "$(sha_of "$W/sw-${i}.out")" = "${SW_SHA[$i]}" ] || SW_FILL_ERR="${SW_FILL_ERR} ${i}:${code}"
done
for i in 1 2 3 4 5 6; do
  for _ in $(seq 1 40); do [ "$(sw_row "$i")" = "$((4000 + i)):${SW_SHA[$i]}" ] && break; sleep 0.25; done
done
# A cached upstream 404 (a negative-cache sidecar with no body).
code="$(get "$BASE/api/v1/repositories/${R_SW}/download/s/absent-${SUF}.bin" "$W/absent.out" "pdl-sw-${SUF}")"
SW_ABSENT_CODE="$code"

begin_test "FIX #6429: a cached file whose catalog row was lost is re-cataloged from its sidecar without a read, and the Remote's ledger equals the live sum again"
reset_case
[ -z "$SW_FILL_ERR" ] || fail_g "cold fills did not return the upstream bytes:${SW_FILL_ERR}"
for i in 1 2 3; do [ "$(sw_row "$i")" = "$((4000 + i)):${SW_SHA[$i]}" ] || fail_g "fill ${i} has no catalog row to lose ($(sw_row "$i"))"; done
ups_before="$(for i in 1 2; do mock_gets "/g/$(sw_path "$i")"; done | tr '\n' ' ')"
lost=0
for i in 1 2; do [ "$(sw_lose "$i")" = "1" ] && lost=$((lost + 1)); done
[ "$lost" = "2" ] || fail_g "could not delete the two catalog rows (${lost})"
note "after losing rows 1 and 2: ledger/live = $(sw_ledger)"
t0="$(date +%s)"
back=0
for _ in $(seq 1 "$SW_WAIT_SECS"); do
  back=0
  for i in 1 2; do [ "$(sw_row "$i")" = "$((4000 + i)):${SW_SHA[$i]}" ] && back=$((back + 1)); done
  [ "$back" = "2" ] && break
  sleep 1
done
ups_after="$(for i in 1 2; do mock_gets "/g/$(sw_path "$i")"; done | tr '\n' ' ')"
ledger="$(sw_ledger)"
note "rows restored: ${back}/2 after $(( $(date +%s) - t0 )) s; ledger/live = ${ledger}; upstream GETs before/after: ${ups_before}/ ${ups_after}"
[ "$back" = "2" ] || fail_g "${back}/2 lost catalog rows came back within ${SW_WAIT_SECS} s: nothing re-catalogs a cached file until it is read again (#6429)"
[ "${ledger%/*}" = "${ledger#*/}" ] && [ -n "${ledger%/*}" ] || fail_g "the Remote's ledger proxy_bytes and the live catalog sum differ (${ledger})"
[ "$ups_before" = "$ups_after" ] || fail_g "the upstream was fetched again (${ups_before}-> ${ups_after})"
finish_case "a cached file whose catalog row was lost is not re-cataloged without a read"

begin_test "FIX #6429: the sweep does not re-catalog an invalidated entry, an entry whose legacy artifacts row is in the trash, or a cached upstream 404"
reset_case
# 4: purged through the API (files first, then the row).
inv="$(curl -s --max-time 30 -X POST -H "Authorization: Bearer $TOK" \
  "$BASE/api/v1/repositories/${R_SW}/cache/invalidate?path=$(sw_path 4)" | jqr '.invalidated // empty')"
[ "$inv" = "true" ] || fail_g "POST cache/invalidate did not answer invalidated:true (got '${inv}')"
# 5: an operator trashed the entry's pre-1.2.0 artifacts row; its catalog row
# is lost too.
KEY5="$(psql_q "SELECT storage_key FROM proxy_cache_artifacts WHERE repository_id = '${ID_SW}' AND path = '$(sw_path 5)'")"
[ -n "$KEY5" ] || fail_g "fill 5 has no catalog row"
docker exec "$DBC" psql -U registry -d artifact_registry -v ON_ERROR_STOP=1 -tAc \
  "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, content_type, storage_key, is_deleted) VALUES ('${ID_SW}', '$(sw_path 5)', 'sw-5.bin', 4005, '${SW_SHA[5]}', 'application/octet-stream', '${KEY5}', true)" \
  >/dev/null 2>&1 || fail_g "could not seed the trashed artifacts row"
[ "$(sw_lose 5)" = "1" ] || fail_g "could not delete fill 5's catalog row"
# 6: a sentinel lost at the same moment; once it is back, a pass has run
# since 4 and 5 were removed.
[ "$(sw_lose 6)" = "1" ] || fail_g "could not delete fill 6's catalog row"
back6=""
for _ in $(seq 1 "$SW_WAIT_SECS"); do
  [ "$(sw_row 6)" = "4006:${SW_SHA[6]}" ] && back6=1 && break
  sleep 1
done
# One more interval, so a pass that started before the deletes has finished.
sleep 12
r4="$(sw_row 4)"; r5="$(sw_row 5)"
r404="$(psql_q "SELECT count(*) FROM proxy_cache_artifacts WHERE repository_id = '${ID_SW}' AND path = 's/absent-${SUF}.bin'")"
note "sentinel restored: ${back6:-no}; invalidated row: '${r4}'; trashed row: '${r5}'; 404 (GET answered ${SW_ABSENT_CODE}) rows: ${r404}; ledger/live = $(sw_ledger)"
[ "$back6" = "1" ] || fail_g "the sentinel row did not come back within ${SW_WAIT_SECS} s, so no sweep pass ran (#6429)"
[ -z "$r4" ] || fail_g "the invalidated entry was re-cataloged (${r4})"
[ -z "$r5" ] || fail_g "the entry whose artifacts row is in the trash was re-cataloged (${r5})"
[ "$r404" = "0" ] || fail_g "the cached upstream 404 has a catalog row (${r404})"
finish_case "the sweep re-catalogs removed entries, or never ran"

end_suite
