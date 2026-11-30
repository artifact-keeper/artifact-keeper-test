#!/usr/bin/env bash
# =============================================================================
# tiers/go-remote-untagged-list-cached/oracle.sh  (artifact-keeper#6577)
#   A Go Remote caches the empty `@v/list` of a module with no tagged version.
# See the manifest for the bug and the gates.
#
# run.sh exported BASE_URL, ADMIN_PASS, RUN_ID, DTF_SLOT, TRIVY_PORT (the
# mock's published control port), RELEASE_GATE=1, JUNIT_OUTPUT_DIR, COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"
: "${DTF_SLOT:?}"; : "${TRIVY_PORT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
set +e

BASE="$BASE_URL"
MOCK="http://127.0.0.1:${TRIVY_PORT}"
# The address the BACKEND reaches the mock at (profiles/upstreams.mock-files.yml).
UP="http://172.16.${DTF_SLOT}.76"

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

# q <s>: <s> as a query value (the mock matches the request path as sent, so a
# %2f in a stored path must reach it as %2f)
q(){ jq -rn --arg s "$1" '$s|@uri'; }
mock_put(){ # <path> <file> [content-type] -> stored byte count
  curl -s --max-time 30 -X PUT --data-binary @"$2" \
    "${MOCK}/__file?path=$(q "$1")&ctype=$(q "${3:-application/octet-stream}")" | jqr '.bytes // empty'
}
# up_n <path>: upstream requests (GET + HEAD) the mock has seen for <path>
up_n(){ curl -s --max-time 5 "${MOCK}/__requests?path=$(q "$1")" | jqr '(.get // 0) + (.head // 0)'; }
auth(){ printf 'Authorization: Bearer %s' "$TOK"; }
# read_go <url> <out> -> "<http code> <body bytes>"
read_go(){
  rm -f "$2"
  curl -s --max-time 60 -o "$2" -w '%{http_code} %{size_download}' -H "$(auth)" "$1" 2>/dev/null || echo "000 0"
}

begin_suite "go-remote-untagged-list-cached"

begin_test "setup: admin login, an untagged and a tagged module on the mock, a Go Remote"
TOK="$(curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"${ADMIN_PASS}\"}" | jqr '.access_token // .token // empty')"
[ -n "$TOK" ] || { infra_fail "admin login failed at $BASE"; end_suite; exit 1; }
[ "$(curl -s --max-time 5 "${MOCK}/__readyz" || true)" = "ok" ] || {
  infra_fail "mock upstream not reachable on ${MOCK} (profiles/upstreams.mock-files.yml)"; end_suite; exit 1; }
SUF="$(echo "${RUN_ID##*-}" | tr 'A-Z_' 'a-z-' | tr -cd 'a-z0-9' | tail -c 8)$$"
REMOTE="gul-remote-${SUF}"
UNTAGGED="example.com/ak-e2e/untagged${SUF}"
TAGGED="example.com/ak-e2e/tagged${SUF}"
ABSENT="example.com/ak-e2e/absent${SUF}"
PSEUDO="v0.0.0-20260101000000-0123456789ab"
SETUP_ERR=""
: > "$W/empty"
printf 'v1.0.0\n' > "$W/tagged.list"
jq -cn --arg v "$PSEUDO" '{Version:$v,Time:"2026-01-01T00:00:00Z"}' > "$W/untagged.latest"
[ "$(mock_put "/go/${UNTAGGED}/@v/list" "$W/empty" 'text/plain; charset=UTF-8')" = "0" ] || SETUP_ERR="${SETUP_ERR} mock:untagged.list"
[ -n "$(mock_put "/go/${UNTAGGED}/@latest" "$W/untagged.latest" application/json)" ] || SETUP_ERR="${SETUP_ERR} mock:untagged.latest"
[ "$(mock_put "/go/${TAGGED}/@v/list" "$W/tagged.list" 'text/plain; charset=UTF-8')" = "7" ] || SETUP_ERR="${SETUP_ERR} mock:tagged.list"
code="$(curl -s -o "$W/mk.json" -w '%{http_code}' -X POST "$BASE/api/v1/repositories" -H "$(auth)" -H 'Content-Type: application/json' \
  -d "$(jq -nc --arg k "$REMOTE" --arg u "${UP}/go/" '{key:$k,name:$k,format:"go",repo_type:"remote",is_public:false,upstream_url:$u}')")"
case "$code" in 2??) ;; *) SETUP_ERR="${SETUP_ERR} remote:${code}:$(head -c 200 "$W/mk.json")";; esac
echo "-- upstream ${UP}/go/; remote ${REMOTE}; modules ${UNTAGGED} ${TAGGED}"
if [ -n "$SETUP_ERR" ]; then infra_fail "setup failed:${SETUP_ERR}"; end_suite; exit 1; fi
pass

LIST_U="$BASE/go/${REMOTE}/${UNTAGGED}/@v/list"
LIST_T="$BASE/go/${REMOTE}/${TAGGED}/@v/list"

# -----------------------------------------------------------------------------
begin_test "CONTROL: the mock answers the untagged module's @v/list as 200 with 0 bytes"
reset_case
# Read before the baseline below is taken, so it is not counted in the gates.
direct="$(curl -s --max-time 10 -o /dev/null -w '%{http_code} %{size_download}' "${MOCK}/go/${UNTAGGED}/@v/list" || true)"
note "mock direct: ${direct}"
[ "$direct" = "200 0" ] || fail_g "the mock answered '${direct}', want '200 0'"
finish_case "the mock does not serve an empty version list"

# -----------------------------------------------------------------------------
begin_test "FIX #6577: three reads of an untagged module's @v/list through the Remote make exactly 1 upstream request"
reset_case
n0="$(up_n "/go/${UNTAGGED}/@v/list")"
answers=""
for i in 1 2 3; do
  a="$(read_go "$LIST_U" "$W/u.$i")"
  answers="${answers}[${a}]"
  [ "$a" = "200 0" ] || fail_g "read ${i} answered '${a}', want '200 0' (an empty version list)"
done
n1="$(up_n "/go/${UNTAGGED}/@v/list")"
d=$(( ${n1:-0} - ${n0:-0} ))
note "reads ${answers}; upstream requests for the list ${n0} -> ${n1} (+${d})"
[ "$d" = "1" ] || fail_g "3 reads made ${d} upstream requests, want 1: the empty list is not cached"
finish_case "the empty version list is refetched on every read"

begin_test "FIX #6577: a fourth read 2 s later is still served from the cache"
reset_case
sleep 2  # sleep-ok: a later read, well inside the metadata TTL, must not refetch
a="$(read_go "$LIST_U" "$W/u.4")"
n2="$(up_n "/go/${UNTAGGED}/@v/list")"
note "read 4: ${a}; upstream requests ${n1} -> ${n2}"
[ "$a" = "200 0" ] || fail_g "read 4 answered '${a}', want '200 0'"
[ "${n2:-x}" = "${n1:-y}" ] || fail_g "read 4 went upstream again (${n1} -> ${n2})"
finish_case "the empty version list is not cached"

# -----------------------------------------------------------------------------
begin_test "CONTROL: a tagged module's @v/list is read three times with exactly 1 upstream request"
reset_case
t0="$(up_n "/go/${TAGGED}/@v/list")"
for i in 1 2 3; do
  a="$(read_go "$LIST_T" "$W/t.$i")"
  [ "$a" = "200 7" ] && cmp -s "$W/t.$i" "$W/tagged.list" || fail_g "read ${i} answered '${a}' or the wrong body"
done
t1="$(up_n "/go/${TAGGED}/@v/list")"
note "tagged list upstream requests ${t0} -> ${t1}"
[ "$(( ${t1:-0} - ${t0:-0} ))" = "1" ] || fail_g "3 reads of the tagged list made $(( ${t1:-0} - ${t0:-0} )) upstream requests, want 1"
finish_case "the tagged version list is not cached (the probe does not work)"

begin_test "CONTROL: the untagged module's @latest answers its pseudo-version"
reset_case
a="$(read_go "$BASE/go/${REMOTE}/${UNTAGGED}/@latest" "$W/latest")"
note "@latest: ${a} $(head -c 200 "$W/latest" 2>/dev/null)"
[ "${a%% *}" = "200" ] && grep -q "$PSEUDO" "$W/latest" || fail_g "@latest answered '${a}' without ${PSEUDO}"
finish_case "@latest of the untagged module"

begin_test "CONTROL: a module the upstream does not have is 404 through the Remote"
reset_case
x0="$(up_n "/go/${ABSENT}/@v/list")"
a1="$(read_go "$BASE/go/${REMOTE}/${ABSENT}/@v/list" "$W/x.1")"
a2="$(read_go "$BASE/go/${REMOTE}/${ABSENT}/@v/list" "$W/x.2")"
x1="$(up_n "/go/${ABSENT}/@v/list")"
note "absent: ${a1} then ${a2}; upstream requests ${x0} -> ${x1}"
[ "${a1%% *}" = "404" ] && [ "${a2%% *}" = "404" ] || fail_g "the absent module answered '${a1}' / '${a2}', want 404 twice"
[ "$(( ${x1:-0} - ${x0:-0} ))" -ge 1 ] || fail_g "the absent module was never asked upstream"
finish_case "a missing module's answer"

end_suite
