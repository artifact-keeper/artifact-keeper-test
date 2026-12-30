#!/usr/bin/env bash
# =============================================================================
# tiers/proxy-scan-gap-warning/oracle.sh
#   #7401 a Remote with scan_on_proxy does not log "cached UNSCANNED" for an
#         npm tarball the gate scans after commit (fail_open, record_only) or
#         for an npm packument (metadata the gate never scans)
# See the manifest for the bug, the primitives and the gates.
#
# run.sh exported BASE_URL, ADMIN_PASS, RUN_ID, DTF_SLOT, TRIVY_PORT (the
# mock's published control port), JUNIT_OUTPUT_DIR, COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"
: "${DTF_SLOT:?}"; : "${TRIVY_PORT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"

BASE="$BASE_URL"
MOCK="http://127.0.0.1:${TRIVY_PORT}"
UP="http://172.16.${DTF_SLOT}.76"   # where the BACKEND reaches the mock
BACKEND_CTR="ak-dtf${DTF_SLOT}-backend"

setup_workdir
W="$WORK_DIR"

jqr(){ jq -r "$1" 2>/dev/null || true; }

FAILS=0
DETAIL=""
fail_g(){ echo "   !!! GATE-FAIL: $1"; FAILS=$((FAILS+1)); DETAIL="${DETAIL}GATE-FAIL: $1
"; }
note(){ echo "   $1"; DETAIL="${DETAIL}$1
"; }
reset_case(){ FAILS=0; DETAIL=""; }
finish_case(){ if [ "$FAILS" -eq 0 ]; then pass; else fail "$1" "$DETAIL"; fi; }

mock_put(){ # <path> <file> [content-type]
  curl -s --max-time 10 -X PUT --data-binary @"$2" \
    "${MOCK}/__file?path=$1&ctype=${3:-application/octet-stream}" | jqr '.bytes // empty'
}

# get <path> <out> -> sets ST; headers in <out>.h
get(){
  ST="$(curl -s --max-time 60 -D "$2.h" -o "$2" -w '%{http_code}' \
    -H "Authorization: Bearer $TOK" "${BASE}$1" || true)"
}
hdr(){ grep -i "^$2:" "$1.h" 2>/dev/null | head -n1 | cut -d: -f2- | tr -d '\r' | sed 's/^ *//' || true; }
snip(){ head -c 220 "$1" 2>/dev/null | tr '\n' ' ' || true; }

# backend_log: the backend container's log since the stack came up
backend_log(){ docker logs "$BACKEND_CTR" > "$W/backend.log" 2>&1 || true; }
# gap_lines <needle>: "cached UNSCANNED" lines naming <needle>
gap_lines(){ grep -F "cached UNSCANNED" "$W/backend.log" 2>/dev/null | grep -F -- "$1" || true; }

# remote <key> <action> <pkg>: the upstream packument and tarball, an npm Remote over them
remote(){
  local key="$1" action="$2" pkg="$3" dir="$W/$3" c
  mkdir -p "$dir/package"
  jq -n --arg n "$pkg" '{name:$n,version:"1.0.0"}' > "$dir/package/package.json"
  tar -czf "$dir/$pkg-1.0.0.tgz" -C "$dir" package
  jq -n --arg n "$pkg" --arg u "${UP}/${P}/n" \
    '{name:$n,"dist-tags":{latest:"1.0.0"},
      versions:{"1.0.0":{name:$n,version:"1.0.0",dist:{tarball:($u+"/"+$n+"/-/"+$n+"-1.0.0.tgz")}}}}' \
    > "$dir/packument.json"
  [ -n "$(mock_put "/${P}/n/${pkg}" "$dir/packument.json" application/json)" ] || SETUP_ERR="${SETUP_ERR} mock:${pkg}"
  [ -n "$(mock_put "/${P}/n/${pkg}/-/${pkg}-1.0.0.tgz" "$dir/$pkg-1.0.0.tgz" application/octet-stream)" ] \
    || SETUP_ERR="${SETUP_ERR} mock:${pkg}.tgz"
  [ "$(curl -s -X POST "$BASE/api/v1/repositories" -H "Authorization: Bearer $TOK" \
    -H 'Content-Type: application/json' \
    -d "{\"key\":\"${key}\",\"name\":\"${key}\",\"format\":\"npm\",\"repo_type\":\"remote\",\"is_public\":false,\"upstream_url\":\"${UP}/${P}/n\"}" \
    | jqr '.key // empty')" = "$key" ] || SETUP_ERR="${SETUP_ERR} create:${key}"
  c="$(curl -s -o "$W/sec-${key}" -w '%{http_code}' -X PUT "$BASE/api/v1/repositories/${key}/security" \
    -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' \
    -d "{\"scan_enabled\":true,\"scan_on_proxy\":true,\"proxy_scan_action\":\"${action}\"}" || true)"
  [ "$c" = "200" ] && [ "$(jqr '.scan_on_proxy' < "$W/sec-${key}")" = "true" ] \
    || SETUP_ERR="${SETUP_ERR} security:${key}:${c}"
}

# fetch <key> <pkg>: the packument, then the tarball, both 200
fetch(){
  get "/npm/$1/$2" "$W/pk-$2"
  [ "$ST" = "200" ] || fail_g "$1 packument answered ${ST}: $(snip "$W/pk-$2")"
  get "/npm/$1/$2/-/$2-1.0.0.tgz" "$W/tgz-$2"
  [ "$ST" = "200" ] || fail_g "$1 tarball answered ${ST}: $(snip "$W/tgz-$2")"
  note "$1 tarball X-AK-Scan='$(hdr "$W/tgz-$2" x-ak-scan)'"
}

# =============================================================================
begin_suite "proxy-scan-gap-warning"

begin_test "setup: admin login, two npm Remotes with scan_on_proxy (fail_open, record_only) over a mock upstream"
TOK="$(curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"${ADMIN_PASS}\"}" | jqr '.access_token // .token // empty')"
if [ -z "$TOK" ]; then infra_fail "admin login failed at $BASE"; end_suite; fi
if [ "$(curl -s --max-time 5 "${MOCK}/__readyz" || true)" != "ok" ]; then
  infra_fail "mock upstream not reachable on ${MOCK} (profiles/upstreams.mock-files.yml)"; end_suite
fi
if ! docker logs --tail 1 "$BACKEND_CTR" >/dev/null 2>&1; then
  infra_fail "cannot read the backend log (docker logs ${BACKEND_CTR})"; end_suite
fi
SUF="${DTF_SLOT}x${RUN_ID##*-}"
P="psg${SUF}"   # every mock path prefix carries the run, so reruns never share state
PKG_OPEN="dtfgapopen${SUF}"; PKG_REC="dtfgaprec${SUF}"
R_OPEN="psg-open-${SUF}"; R_REC="psg-rec-${SUF}"
SETUP_ERR=""
remote "$R_OPEN" fail_open "$PKG_OPEN"
remote "$R_REC" record_only "$PKG_REC"
if [ -n "$SETUP_ERR" ]; then infra_fail "setup failed:${SETUP_ERR}"; end_suite; fi
pass

begin_test "CONTROL: the packument and tarball answer 200 through both Remotes and the backend log names both packages"
reset_case
fetch "$R_OPEN" "$PKG_OPEN"
fetch "$R_REC" "$PKG_REC"
sleep 2
backend_log
for pkg in "$PKG_OPEN" "$PKG_REC"; do
  n="$(grep -cF -- "$pkg" "$W/backend.log" || true)"
  [ "${n:-0}" -gt 0 ] || fail_g "the backend log has no line naming ${pkg}, so its absence below would prove nothing"
done
finish_case "the fetches or the backend log were not as expected"

begin_test "FIX #7401: no 'cached UNSCANNED' warning for a tarball the gate scans (fail_open, record_only)"
reset_case
for pkg in "$PKG_OPEN" "$PKG_REC"; do
  l="$(gap_lines "${pkg}/-/${pkg}-1.0.0.tgz")"
  [ -z "$l" ] || fail_g "the gate's tarball ${pkg}-1.0.0.tgz was reported cached UNSCANNED: $(echo "$l" | head -n1 | cut -c1-300)"
done
finish_case "a tarball the gate scans was reported cached UNSCANNED"

begin_test "FIX #7401: no 'cached UNSCANNED' warning for an npm packument"
reset_case
for pkg in "$PKG_OPEN" "$PKG_REC"; do
  l="$(gap_lines "$pkg" | grep -vF ".tgz" || true)"
  [ -z "$l" ] || fail_g "the packument ${pkg} was reported cached UNSCANNED: $(echo "$l" | head -n1 | cut -c1-300)"
done
finish_case "a packument was reported cached UNSCANNED"

end_suite
