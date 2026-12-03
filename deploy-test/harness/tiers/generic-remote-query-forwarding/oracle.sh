#!/usr/bin/env bash
# =============================================================================
# tiers/generic-remote-query-forwarding/oracle.sh - artifact-keeper#6563
# =============================================================================
# See manifest. Two Generic Remotes over the recording mock, each under its own
# upstream prefix so the mock's request log tells them apart:
#   R_DEF  (/def)  the default: no generic_forwarded_query_params;
#   R_FWD  (/fwd)  generic_forwarded_query_params = ["mode"].
# The mock answers <prefix>/dl/ with HTML and <prefix>/dl/?mode=json (exact
# query) with JSON, the way https://go.dev/dl/ does. Every assertion about
# what reached the upstream reads the mock's /__log (one line per request,
# "<port> <METHOD> <path?query> <status> auth=<...>").
#
# run.sh exported BASE_URL, ADMIN_PASS, RUN_ID, DTF_SLOT, TRIVY_PORT (the
# mock's published control port), RELEASE_GATE=1, JUNIT_OUTPUT_DIR, COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${DTF_SLOT:?}"; : "${TRIVY_PORT:?}"; : "${RUN_ID:?}"
# shellcheck source=/dev/null
source "$COMMON_SH"

begin_suite "generic-remote-query-forwarding (#6563)"
auth_admin
setup_workdir
W="$WORK_DIR"

MOCK="http://127.0.0.1:${TRIVY_PORT}"
UP="http://172.16.${DTF_SLOT}.77"
SUF="${DTF_SLOT}x${RUN_ID##*-}"
R_DEF="grqf-def-${SUF}"
R_FWD="grqf-fwd-${SUF}"
L_GEN="grqf-local-${SUF}"   # a Generic Local: the setting does not apply
HTML="<html>downloads ${SUF}</html>"
JSON="[{\"version\":\"go1.23.3\",\"run\":\"${SUF}\"}]"

cleanup() {
  local k
  for k in "$R_DEF" "$R_FWD" "$L_GEN"; do
    api_delete "/api/v1/repositories/${k}" >/dev/null 2>&1 || true
  done
}
add_exit_handler "cleanup"

jqr(){ jq -r "$1" 2>/dev/null || true; }
FAILS=0
DETAIL=""
fail_g(){ echo "   !!! GATE-FAIL: $1"; FAILS=$((FAILS+1)); DETAIL="${DETAIL}GATE-FAIL: $1
"; }
note(){ echo "   $1"; DETAIL="${DETAIL}$1
"; }
reset_case(){ FAILS=0; DETAIL=""; }
finish_case(){ if [ "$FAILS" -eq 0 ]; then pass; else fail "$1" "$DETAIL"; fi; }

mock_put(){ # <path> <query or ""> <ctype> <body> -> stored byte count
  printf '%s' "$4" > "$W/put.body"
  curl -s --max-time 30 -X PUT --data-binary @"$W/put.body" \
    "${MOCK}/__file?path=$1&query=$(jq -rn --arg q "$2" '$q|@uri')&ctype=$3" | jqr '.bytes // empty'
}
mock_log(){ curl -s --max-time 10 "${MOCK}/__log" || true; }
# up_count <exact path?query as the upstream received it> -> GET lines for it
up_count(){ mock_log | awk -v t="$1" '$2 == "GET" && $3 == t' | wc -l | tr -d ' '; }
# up_lines <prefix> -> every request line under <prefix>
up_lines(){ mock_log | awk -v p="$1" 'index($3, p) == 1'; }

dl(){ # <repo> <path?query> <out> [ticket] -> http code (bearer unless a ticket is given)
  local url="${BASE_URL}/api/v1/repositories/$1/download/$2"
  rm -f "$3"
  if [ -n "${4:-}" ]; then
    curl -s --max-time 60 -o "$3" -w '%{http_code}' "$url" 2>/dev/null || echo 000
  else
    curl -s --max-time 60 -o "$3" -w '%{http_code}' -H "$(auth_header)" "$url" 2>/dev/null || echo 000
  fi
}
body(){ cat "$1" 2>/dev/null || true; }
mint_ticket(){
  curl -s --max-time 10 -X POST "${BASE_URL}/api/v1/auth/ticket" -H "$(auth_header)" \
    -H 'Content-Type: application/json' -d '{"purpose":"download"}' | jqr '.ticket // empty'
}
patch_params(){ # <repo> <json array> -> http code
  curl -s --max-time 30 -o "$W/patch.out" -w '%{http_code}' -X PATCH \
    "${BASE_URL}/api/v1/repositories/$1" -H "$(auth_header)" -H 'Content-Type: application/json' \
    -d "{\"generic_forwarded_query_params\": $2}" 2>/dev/null || echo 000
}
mk(){ # <key> <type> [upstream] -> http code
  local payload
  if [ "$2" = "remote" ]; then
    payload="$(jq -n --arg k "$1" --arg u "$3" \
      '{key:$k,name:$k,format:"generic",repo_type:"remote",is_public:false,upstream_url:$u}')"
  else
    payload="$(jq -n --arg k "$1" '{key:$k,name:$k,format:"generic",repo_type:"local",is_public:false}')"
  fi
  curl -s --max-time 30 -o "$W/mk.$1" -w '%{http_code}' -X POST "${BASE_URL}/api/v1/repositories" \
    -H "$(auth_header)" -H 'Content-Type: application/json' -d "$payload" 2>/dev/null || echo 000
}

# =============================================================================
begin_test "setup: mock answers /dl/ (HTML) and /dl/?mode=json (JSON); a default and an opted-in Generic Remote"
SETUP_ERR=""
[ "$(curl -s --max-time 5 "${MOCK}/__readyz" || true)" = "ok" ] \
  || { infra_fail "mock upstream not reachable on ${MOCK} (profiles/upstreams.mock-recorder.yml)"; end_suite; }
for pre in def fwd probe; do
  [ -n "$(mock_put "/${pre}/dl/" "" text/html "$HTML")" ] || SETUP_ERR="${SETUP_ERR} mock:${pre}-html"
  [ -n "$(mock_put "/${pre}/dl/" "mode=json" application/json "$JSON")" ] || SETUP_ERR="${SETUP_ERR} mock:${pre}-json"
  [ -n "$(mock_put "/${pre}/other/" "" text/html "$HTML")" ] || SETUP_ERR="${SETUP_ERR} mock:${pre}-other"
done
# The mock itself must tell the variants apart, or every check below is hollow.
# Probed under /probe/, which no Remote reads, so the probe's own requests do
# not count as upstream fetches below.
[ "$(curl -s --max-time 5 "${MOCK}/probe/dl/?mode=json" || true)" = "$JSON" ] || SETUP_ERR="${SETUP_ERR} mock:query-match"
[ "$(curl -s --max-time 5 "${MOCK}/probe/dl/" || true)" = "$HTML" ] || SETUP_ERR="${SETUP_ERR} mock:path-match"
c="$(mk "$R_DEF" remote "${UP}/def")"; case "$c" in 2*) ;; *) SETUP_ERR="${SETUP_ERR} ${R_DEF}:${c}";; esac
c="$(mk "$R_FWD" remote "${UP}/fwd")"; case "$c" in 2*) ;; *) SETUP_ERR="${SETUP_ERR} ${R_FWD}:${c}";; esac
c="$(mk "$L_GEN" local)"; case "$c" in 2*) ;; *) SETUP_ERR="${SETUP_ERR} ${L_GEN}:${c}";; esac
if [ -n "$SETUP_ERR" ]; then infra_fail "setup failed:${SETUP_ERR}"; end_suite; fi
# Not a setup precondition: a backend without the setting ignores the field
# (serde drops unknown keys), and the FIX cases below then go red.
PATCH_FWD="$(patch_params "$R_FWD" '["mode"]')"
echo "   PATCH ${R_FWD} generic_forwarded_query_params=[\"mode\"] -> ${PATCH_FWD}"
pass

# =============================================================================
begin_test "CONTROL #6563: default Generic Remote: dl/?mode=json reaches the upstream as dl/ (no query forwarded), served the HTML"
reset_case
code="$(dl "$R_DEF" "dl/?mode=json" "$W/def.json")"
note "HTTP ${code}; body '$(body "$W/def.json" | head -c 60)'"
[ "$code" = "200" ] || fail_g "GET answered ${code}"
[ "$(body "$W/def.json")" = "$HTML" ] || fail_g "the default Remote did not serve the bare path's HTML"
q="$(up_lines "/def/" | awk '$3 ~ /\?/' | wc -l | tr -d ' ')"
note "upstream lines under /def/: $(up_lines "/def/" | awk '{print $3}' | tr '\n' ' ')"
[ "$q" = "0" ] || fail_g "the default Remote sent ${q} request(s) with a query upstream"
[ "$(up_count "/def/dl/")" -ge 1 ] 2>/dev/null || fail_g "the default Remote never fetched /def/dl/"
finish_case "the default Generic Remote forwards a query"

# =============================================================================
# The API always serializes the setting on a Generic Remote, as [] when it was
# never set (RepositoryResponse.generic_forwarded_query_params), so absent is a
# failure here, not an equivalent spelling.
begin_test "FIX #6563: generic_forwarded_query_params is stored and read back on the Generic Remote"
reset_case
note "PATCH -> ${PATCH_FWD}"
[ "$PATCH_FWD" = "200" ] || fail_g "PATCH generic_forwarded_query_params answered ${PATCH_FWD}"
got="$(curl -s --max-time 10 -H "$(auth_header)" "${BASE_URL}/api/v1/repositories/${R_FWD}" \
  | jqr '.generic_forwarded_query_params | if . == null then "absent" else join(",") end')"
def="$(curl -s --max-time 10 -H "$(auth_header)" "${BASE_URL}/api/v1/repositories/${R_DEF}" \
  | jqr '.generic_forwarded_query_params | if . == null then "absent" else "[" + join(",") + "]" end')"
note "read back: ${R_FWD}=${got:-<none>} ${R_DEF}=${def:-<none>}"
[ "$got" = "mode" ] || fail_g "the opted-in Remote reads back '${got:-none}', expected 'mode'"
[ "$def" = "[]" ] || fail_g "the default Remote reads back '${def:-none}', expected an empty list"
finish_case "the setting is not stored or not read back"

# =============================================================================
begin_test "FIX #6563: opted-in Remote: dl/?mode=json is the JSON and dl/ the HTML, one upstream fetch each, cached separately"
reset_case
for round in 1 2; do
  cj="$(dl "$R_FWD" "dl/?mode=json" "$W/fwd.json.$round")"
  ch="$(dl "$R_FWD" "dl/" "$W/fwd.html.$round")"
  note "round ${round}: ?mode=json HTTP ${cj} '$(body "$W/fwd.json.$round" | head -c 50)'; bare HTTP ${ch} '$(body "$W/fwd.html.$round" | head -c 30)'"
  [ "$cj" = "200" ] && [ "$(body "$W/fwd.json.$round")" = "$JSON" ] \
    || fail_g "round ${round}: dl/?mode=json did not answer the upstream's JSON (#6563)"
  [ "$ch" = "200" ] && [ "$(body "$W/fwd.html.$round")" = "$HTML" ] \
    || fail_g "round ${round}: dl/ did not answer the HTML (a JSON variant shadowed it)"
done
nj="$(up_count "/fwd/dl/?mode=json")"; nh="$(up_count "/fwd/dl/")"
note "upstream fetches: /fwd/dl/?mode=json=${nj} /fwd/dl/=${nh}"
[ "$nj" = "1" ] || fail_g "/fwd/dl/?mode=json was fetched ${nj} time(s), expected 1 (forwarded once, then cached)"
[ "$nh" = "1" ] || fail_g "/fwd/dl/ was fetched ${nh} time(s), expected 1 (cached apart from the JSON)"
finish_case "the allow-listed query is not forwarded or not cached separately"

# =============================================================================
begin_test "FIX #6563: a parameter that is not allow-listed is dropped: dl/?mode=json&t=<n> is the cached JSON, no new upstream fetch"
reset_case
before="$(up_lines "/fwd/" | wc -l | tr -d ' ')"
for n in 1 2 3; do
  c="$(dl "$R_FWD" "dl/?t=${n}&mode=json" "$W/bust.$n")"
  [ "$c" = "200" ] && [ "$(body "$W/bust.$n")" = "$JSON" ] || fail_g "dl/?t=${n}&mode=json answered ${c} '$(body "$W/bust.$n" | head -c 40)'"
done
after="$(up_lines "/fwd/" | wc -l | tr -d ' ')"
note "upstream lines under /fwd/: ${before} -> ${after}"
[ "$after" = "$before" ] || fail_g "cache busters reached the upstream: $(up_lines "/fwd/" | tail -n +"$((before+1))" | awk '{print $3}' | tr '\n' ' ')"
[ -z "$(mock_log | grep -E '[?&]t=' || true)" ] || fail_g "a non-allow-listed parameter t= reached the upstream"
finish_case "a non-allow-listed parameter reached the upstream or created a cache entry"

# =============================================================================
# Not RED evidence: a backend without the fix drops the whole query string, so
# this passes there trivially. It guards the fix against forwarding the ticket.
begin_test "CONTROL #6563: a ticket-authenticated download through the opted-in Remote never carries the ticket upstream"
reset_case
t1="$(mint_ticket)"; t2="$(mint_ticket)"
if [ -z "$t1" ] || [ -z "$t2" ]; then
  fail_g "could not mint download tickets (POST /api/v1/auth/ticket)"
else
  # An uncached path, so the request must reach the upstream.
  c1="$(dl "$R_FWD" "other/?ticket=${t1}&mode=json" "$W/tk.1" ticket)"
  # A cached variant: served from the cache, ticket or not.
  c2="$(dl "$R_FWD" "dl/?mode=json&ticket=${t2}" "$W/tk.2" ticket)"
  note "uncached HTTP ${c1}; cached variant HTTP ${c2}"
  [ "$c1" = "200" ] || fail_g "ticketed GET other/?mode=json answered ${c1}"
  [ "$c2" = "200" ] || fail_g "ticketed GET dl/?mode=json answered ${c2}"
  # One copy of the log for every check below; an empty one proves nothing.
  mock_log > "$W/tk.log"
  other="$(awk 'index($3, "/fwd/other/") == 1 {print $3}' "$W/tk.log")"
  note "upstream lines under /fwd/other/: $(printf '%s' "$other" | tr '\n' ' ')"
  if [ ! -s "$W/tk.log" ]; then
    fail_g "the mock's request log is empty (the checks below would be hollow)"
  else
    [ -n "$other" ] || fail_g "the uncached ticketed download never reached the upstream (the check below would be hollow)"
    leaked=0
    for needle in "ticket=" "$t1" "$t2"; do
      n="$(grep -c -F -- "$needle" "$W/tk.log" || true)"
      leaked=$((leaked + ${n:-0}))
    done
    [ "$leaked" = "0" ] || fail_g "the download ticket reached the upstream in ${leaked} request line(s)"
  fi
  [ "$(up_count "/fwd/dl/?mode=json")" -le 1 ] || fail_g "the ticketed download of a cached variant went upstream again"
fi
finish_case "a download ticket reached the upstream"

# =============================================================================
begin_test "FIX #6563: the setting refuses a credential name and a non-Remote repository (400)"
reset_case
for name in ticket token X-Amz-Signature Ticket; do
  ct="$(patch_params "$R_FWD" "[\"mode\",\"${name}\"]")"
  note "'${name}' in the list -> ${ct}"
  [ "$ct" = "400" ] || fail_g "a list naming '${name}' answered ${ct}, expected 400"
done
cl="$(patch_params "$L_GEN" '["mode"]')"
note "on a Generic Local -> ${cl}"
[ "$cl" = "400" ] || fail_g "the setting on a Generic Local answered ${cl}, expected 400"
still="$(curl -s --max-time 10 -H "$(auth_header)" "${BASE_URL}/api/v1/repositories/${R_FWD}" \
  | jqr '.generic_forwarded_query_params | if . == null then "absent" else join(",") end')"
[ "$still" = "mode" ] || fail_g "a refused update changed the stored list to '${still:-none}'"
finish_case "the setting accepts a credential name or a repository it does not apply to"

end_suite
