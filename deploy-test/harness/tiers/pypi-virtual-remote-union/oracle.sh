#!/usr/bin/env bash
# =============================================================================
# tiers/pypi-virtual-remote-union/oracle.sh: artifact-keeper#6748
# =============================================================================
# run.sh has stood up filesystem + upstreams.mockpypi-union and exported
# BASE_URL, ADMIN_USER, ADMIN_PASS, RUN_ID, DTF_SLOT, COMMON_SH.
#
# TOPOLOGY: Remotes A (http://mock-pypi/a, `simple/` index), B
# (http://mock-pypi/b, flat index, pypi_upstream_index_path "") and D
# (http://mock-pypi/down, 503), then three PyPI Virtuals:
#   U  union on,  members A(1) B(2)
#   P  union on,  members A(1) D(2) B(3)
#   F  union off, members A(1) B(2)
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${DTF_SLOT:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"

begin_suite "pypi-virtual-remote-union-6748"
auth_admin
setup_workdir

PKG="uniontorch"
A_ONLY="${PKG}-2.6.0-py3-none-any.whl"
SHARED="${PKG}-2.5.0-py3-none-any.whl"
B_ONLY="${PKG}-2.6.0+cu124-py3-none-any.whl"
B_ONLY_HREF="${PKG}-2.6.0%2Bcu124-py3-none-any.whl"
A_KEY="dtf-pypi-a-${RUN_ID}"
B_KEY="dtf-pypi-b-${RUN_ID}"
D_KEY="dtf-pypi-down-${RUN_ID}"
U_KEY="dtf-pypi-union-${RUN_ID}"
P_KEY="dtf-pypi-partial-${RUN_ID}"
F_KEY="dtf-pypi-first-${RUN_ID}"

sha_of() { printf '%s' "$1" | { sha256sum 2>/dev/null || shasum -a 256; } | cut -d' ' -f1; }
A_SHARED_SHA=$(sha_of "INDEX-A::${SHARED}")
B_SHARED_SHA=$(sha_of "INDEX-B::${SHARED}")
B_ONLY_SHA=$(sha_of "INDEX-B::${B_ONLY}")

cleanup_repos() {
  for k in "$U_KEY" "$P_KEY" "$F_KEY" "$A_KEY" "$B_KEY" "$D_KEY"; do
    api_delete "/api/v1/repositories/${k}" >/dev/null 2>&1 || true
  done
}
add_exit_handler "cleanup_repos"

create_repo() {
  local payload="$1" status
  status=$(curl -s -o "${WORK_DIR}/create.out" -w '%{http_code}' --max-time 30 \
    -X POST -H "$(auth_header)" -H "Content-Type: application/json" \
    -d "$payload" "${BASE_URL}/api/v1/repositories" 2>/dev/null) || status="000"
  echo "$status"
}

add_member() {
  local payload
  payload=$(jq -n --arg m "$2" --argjson p "$3" '{member_key:$m, priority:$p}')
  curl -s -o /dev/null -w '%{http_code}' --max-time 30 \
    -X POST -H "$(auth_header)" -H "Content-Type: application/json" \
    -d "$payload" "${BASE_URL}/api/v1/repositories/$1/members" 2>/dev/null || echo "000"
}

is_2xx() { [ "$1" -ge 200 ] 2>/dev/null && [ "$1" -lt 300 ] 2>/dev/null; }

# get_index <virtual> <accept> -> body in $WORK_DIR/idx.body, headers in idx.hdr, echoes status
get_index() {
  curl -s -D "${WORK_DIR}/idx.hdr" -o "${WORK_DIR}/idx.body" -w '%{http_code}' --max-time 60 \
    -H "$(auth_header)" -H "Accept: $2" \
    "${BASE_URL}/pypi/$1/simple/${PKG}/" 2>/dev/null || echo "000"
}

# ---------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------
begin_test "Setup: three PyPI Remotes over the mock (a, flat b, down)"
s1=$(create_repo "$(jq -n --arg k "$A_KEY" '{key:$k,name:$k,format:"pypi",repo_type:"remote",upstream_url:"http://mock-pypi/a",is_public:true}')")
s2=$(create_repo "$(jq -n --arg k "$B_KEY" '{key:$k,name:$k,format:"pypi",repo_type:"remote",upstream_url:"http://mock-pypi/b",pypi_upstream_index_path:"",is_public:true}')")
s3=$(create_repo "$(jq -n --arg k "$D_KEY" '{key:$k,name:$k,format:"pypi",repo_type:"remote",upstream_url:"http://mock-pypi/down",is_public:true}')")
if is_2xx "$s1" && is_2xx "$s2" && is_2xx "$s3"; then pass
else fail "remote create (a ${s1}, b ${s2}, down ${s3})"; end_suite; fi

begin_test "Setup: Virtuals U (union, a b), P (union, a down b), F (first match, a b)"
ok=1
for spec in "$U_KEY:true:$A_KEY $B_KEY" "$P_KEY:true:$A_KEY $D_KEY $B_KEY" "$F_KEY:false:$A_KEY $B_KEY"; do
  key="${spec%%:*}"; rest="${spec#*:}"; union="${rest%%:*}"; members="${rest#*:}"
  if [ "$union" = "true" ]; then
    payload=$(jq -n --arg k "$key" '{key:$k,name:$k,format:"pypi",repo_type:"virtual",is_public:true,pypi_union_remotes:true}')
  else
    payload=$(jq -n --arg k "$key" '{key:$k,name:$k,format:"pypi",repo_type:"virtual",is_public:true}')
  fi
  is_2xx "$(create_repo "$payload")" || ok=0
  prio=1
  for m in $members; do
    is_2xx "$(add_member "$key" "$m" "$prio")" || ok=0
    prio=$((prio + 1))
  done
done
if [ "$ok" = 1 ]; then pass; else fail "virtual create or member add failed"; end_suite; fi

# ---------------------------------------------------------------------------
# Gates
# ---------------------------------------------------------------------------
begin_test "FIX #6748: the Virtual reports pypi_union_remotes true"
got=$(curl -s --max-time 30 -H "$(auth_header)" "${BASE_URL}/api/v1/repositories/${U_KEY}" | jq -r '.pypi_union_remotes' || true)
if [ "$got" = "true" ]; then pass; else fail "pypi_union_remotes=${got}"; fi

status=$(get_index "$U_KEY" "text/html"); body=$(cat "${WORK_DIR}/idx.body")
snippet="HTTP ${status}
${body:0:1200}"

begin_test "FIX #6748: the HTML page lists index b's cu124 wheel next to index a's files"
if [ "$status" = "200" ] && printf '%s' "$body" | grep -qF "/pypi/${U_KEY}/simple/${PKG}/${B_ONLY_HREF}#sha256=${B_ONLY_SHA}" \
   && printf '%s' "$body" | grep -qF "/pypi/${U_KEY}/simple/${PKG}/${A_ONLY}"; then pass
else fail "the union page misses a member's files" "$snippet"; fi

begin_test "FIX #6748: the shared filename is listed once, with index a's sha256"
n=$(printf '%s' "$body" | grep -oF ">${SHARED}</a>" | wc -l | tr -d ' ')
if [ "$n" = "1" ] && printf '%s' "$body" | grep -qF "${SHARED}#sha256=${A_SHARED_SHA}" \
   && ! printf '%s' "$body" | grep -qF "${B_SHARED_SHA}"; then pass
else fail "shared listed ${n} times or with index b's hash" "$snippet"; fi

begin_test "FIX #6748: no upstream href survives in the union page"
if printf '%s' "$body" | grep -qiE "mock-pypi|/files/"; then fail "upstream href leaked" "$snippet"; else pass; fi

begin_test "FIX #6748: the PEP 691 JSON page lists the cu124 wheel with its requires-python"
jstatus=$(get_index "$U_KEY" "application/vnd.pypi.simple.v1+json")
rp=$(jq -r --arg f "$B_ONLY" '.files[] | select(.filename==$f) | .["requires-python"]' "${WORK_DIR}/idx.body" 2>/dev/null || true)
files=$(jq -r '[.files[].filename] | join(",")' "${WORK_DIR}/idx.body" 2>/dev/null || true)
if [ "$jstatus" = "200" ] && [ "$rp" = ">=3.8" ] && [ "$files" = "${A_ONLY},${SHARED},${B_ONLY}" ]; then pass
else fail "JSON HTTP ${jstatus}, files=${files}, requires-python=${rp}" "$(head -c 900 "${WORK_DIR}/idx.body")"; fi

begin_test "CONTROL: the cu124 wheel downloads through the Virtual with index b's bytes"
curl -s -o "${WORK_DIR}/dl.bin" --max-time 60 -H "$(auth_header)" \
  "${BASE_URL}/pypi/${U_KEY}/simple/${PKG}/${B_ONLY_HREF}" 2>/dev/null
got=$({ sha256sum "${WORK_DIR}/dl.bin" 2>/dev/null || shasum -a 256 "${WORK_DIR}/dl.bin"; } | cut -d' ' -f1)
if [ "$got" = "$B_ONLY_SHA" ]; then pass; else fail "cu124 download sha ${got}, want ${B_ONLY_SHA}"; fi

begin_test "CONTROL: the shared wheel downloads with index a's bytes, the listed member"
curl -s -o "${WORK_DIR}/dl.bin" --max-time 60 -H "$(auth_header)" \
  "${BASE_URL}/pypi/${U_KEY}/simple/${PKG}/${SHARED}" 2>/dev/null
got=$({ sha256sum "${WORK_DIR}/dl.bin" 2>/dev/null || shasum -a 256 "${WORK_DIR}/dl.bin"; } | cut -d' ' -f1)
if [ "$got" = "$A_SHARED_SHA" ]; then pass; else fail "shared download sha ${got}, want ${A_SHARED_SHA}"; fi

begin_test "FIX #6748: a member that is down is left out, the page is marked partial and no-store"
pstatus=$(get_index "$P_KEY" "text/html"); pbody=$(cat "${WORK_DIR}/idx.body")
partial=$(grep -i '^x-ak-partial-members:' "${WORK_DIR}/idx.hdr" | tr -d '\r' | cut -d' ' -f2- || true)
cache=$(grep -i '^cache-control:' "${WORK_DIR}/idx.hdr" | tr -d '\r' | cut -d' ' -f2- || true)
if [ "$pstatus" = "200" ] && printf '%s' "$pbody" | grep -qF "$B_ONLY_HREF" \
   && [ "$partial" = "$D_KEY" ] && [ "$cache" = "no-store" ]; then pass
else fail "HTTP ${pstatus}, X-AK-Partial-Members=${partial}, Cache-Control=${cache}" "${pbody:0:600}"; fi

begin_test "CONTROL: without the opt-in the Virtual still lists only the first Remote's files"
fstatus=$(get_index "$F_KEY" "text/html"); fbody=$(cat "${WORK_DIR}/idx.body")
if [ "$fstatus" = "200" ] && printf '%s' "$fbody" | grep -qF "$A_ONLY" \
   && ! printf '%s' "$fbody" | grep -qF "$B_ONLY_HREF"; then pass
else fail "first-match Virtual: HTTP ${fstatus}" "${fbody:0:600}"; fi

end_suite
