#!/usr/bin/env bash
# =============================================================================
# tiers/cache-delete-across-replicas/oracle.sh: a Cargo or Maven delete on one
# replica clears the cached index and metadata on the other replica too
# (artifact-keeper#6606). See the manifest for the bug and the gates.
#
# run.sh exports BASE_URL (replica A), DB_CONTAINER, ADMIN_PASS, DTF_SLOT,
# RUN_ID, COMMON_SH. Replica B shares A's network namespace and listens on
# 127.0.0.1:8081 inside it.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${DB_CONTAINER:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"; : "${DTF_SLOT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
# common.sh turns on errexit; every probe here records its outcome instead.
set +e

BASE="$BASE_URL"
CTR_A="${DB_CONTAINER%-db}-backend"
SFX="${DTF_SLOT}-${RUN_ID##*-}-$$"
SFX="${SFX//[^a-zA-Z0-9]/}"
# How long B may take to converge. Far below both TTLs (60 s, 300 s), so a
# replica that only converges by TTL fails.
CONVERGE_SECS=10
setup_workdir
W="$WORK_DIR"

jqr(){ jq -r "$@" 2>/dev/null || true; }

FAILS=0
DETAIL=""
fail_g(){ echo "   !!! GATE-FAIL: $1"; FAILS=$((FAILS+1)); DETAIL="${DETAIL}GATE-FAIL: $1
"; }
note(){ echo "   $1"; DETAIL="${DETAIL}$1
"; }
reset_case(){ FAILS=0; DETAIL=""; }
finish_case(){ if [ "$FAILS" -eq 0 ]; then pass; else fail "$1" "$DETAIL"; fi; }

req(){
  local m="$1" p="$2" d="${3:-}"
  local -a ca=(-s -o "${W}/body" -w '%{http_code}' --max-time 60 -X "$m" -H "Authorization: Bearer ${TOK}")
  [ -n "$d" ] && ca+=(-H 'Content-Type: application/json' --data-binary "$d")
  : >"${W}/body"
  CODE="$(curl "${ca[@]}" "${BASE}${p}" 2>/dev/null)"; [ -n "$CODE" ] || CODE=000
  BODY="$(cat "${W}/body" 2>/dev/null || true)"
}
is_2xx(){ case "$1" in 2??) return 0;; *) return 1;; esac; }
put_bytes(){ # <path> <body> -> CODE (on A)
  CODE="$(curl -s -o /dev/null -w '%{http_code}' --max-time 60 -X PUT -H "Authorization: Bearer ${TOK}" \
    --data-binary "$2" "${BASE}$1")"
}
del_a(){ # <repo key> <artifact path> -> CODE (on A)
  curl -s -o /dev/null -w '%{http_code}' --max-time 60 -X DELETE -H "Authorization: Bearer ${TOK}" \
    "${BASE}/api/v1/repositories/$1/artifacts/$2"
}
get_a(){ curl -s --max-time 30 -H "Authorization: Bearer ${TOK}" "${BASE}$1"; }
# get_b <path>: the body replica B answers. The backend image has curl but
# no shell, so curl runs directly in A's container (B's network namespace).
get_b(){ docker exec "$CTR_A" curl -s -m 30 -H "Authorization: Bearer ${TOK}" "http://127.0.0.1:8081$1" 2>/dev/null; }
mkrepo(){ # <key> <format> [repo_type] -> id
  req POST /api/v1/repositories "$(jq -nc --arg k "$1" --arg f "$2" --arg t "${3:-local}" \
    '{key:$k,name:$k,format:$f,repo_type:$t,is_public:true}')"
  jqr '.id // empty' <<<"$BODY"
}
add_member(){ # <virtual key> <member key> -> CODE
  req POST "/api/v1/repositories/$1/members" "$(jq -nc --arg k "$2" '{member_key:$k,priority:1}')"
  echo "$CODE"
}
# wait_b <fn> <want>: poll `fn` (a function printing a version list read from
# B) until it prints `want` or CONVERGE_SECS pass; prints the last value.
wait_b(){
  local got="" t=0
  while [ "$t" -lt $((CONVERGE_SECS * 2)) ]; do
    got="$("$1")"
    [ "$got" = "$2" ] && break
    sleep 0.5; t=$((t + 1))
  done
  printf '%s' "$got"
}

begin_suite "cache-delete-across-replicas"

begin_test "setup: admin login, replica B healthy, Maven and Cargo Locals with a Virtual over each"
TOK="$(curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"${ADMIN_PASS}\"}" | jqr '.access_token // .token // empty')"
[ -n "$TOK" ] || { infra_fail "admin login failed at $BASE"; end_suite; exit 1; }
if [ "$(docker exec "$CTR_A" curl -s -m 10 -o /dev/null -w '%{http_code}' http://127.0.0.1:8081/health 2>/dev/null)" != "200" ]; then
  infra_fail "replica B does not answer /health on 127.0.0.1:8081 (profile topology.two-replica)"; end_suite; exit 1
fi
M="cdrm${SFX}"; MV="cdrmv${SFX}"; C="cdrc${SFX}"; CV="cdrcv${SFX}"
M_ID="$(mkrepo "$M" maven)"; MV_ID="$(mkrepo "$MV" maven virtual)"
C_ID="$(mkrepo "$C" cargo)"; CV_ID="$(mkrepo "$CV" cargo virtual)"
MM="$(add_member "$MV" "$M")"; CM="$(add_member "$CV" "$C")"
echo "-- maven ${M_ID:-?} virtual ${MV_ID:-?} (member ${MM}); cargo ${C_ID:-?} virtual ${CV_ID:-?} (member ${CM})"
if [ -z "$M_ID" ] || [ -z "$MV_ID" ] || [ -z "$C_ID" ] || [ -z "$CV_ID" ] || ! is_2xx "$MM" || ! is_2xx "$CM"; then
  infra_fail "setup incomplete"; end_suite; exit 1
fi
pass

# =============================================================================
# Maven: maven-metadata.xml on the Local and the Virtual, read on B
# =============================================================================
GP="com/example/cdr${SFX}"; GID="com.example.cdr${SFX}"; A="demo"
META="${GP}/${A}/maven-metadata.xml"
pom(){ printf '<project><modelVersion>4.0.0</modelVersion><groupId>%s</groupId><artifactId>%s</artifactId><version>%s</version></project>' "$GID" "$A" "$1"; }
mvers(){ grep -o '<version>[^<]*</version>' | sed 's/<[^>]*>//g' | sort -V | tr '\n' ' ' | sed 's/ $//'; }
PUTS=""
for V in 1.0.0 2.0.0; do
  put_bytes "/maven/${M}/${GP}/${A}/${V}/${A}-${V}.pom" "$(pom "$V")"; PUTS="${PUTS} ${V}pom=${CODE}"
  put_bytes "/maven/${M}/${GP}/${A}/${V}/${A}-${V}.jar" "jar-${V}"; PUTS="${PUTS} ${V}jar=${CODE}"
done
mb_local(){ get_b "/maven/${M}/${META}" | mvers; }
mb_virtual(){ get_b "/maven/${MV}/${META}" | mvers; }
MB_L0="$(mb_local)"; MB_V0="$(mb_virtual)"            # warms B's caches
MDEL_POM="$(del_a "$M" "${GP}/${A}/2.0.0/${A}-2.0.0.pom")"
MDEL_JAR="$(del_a "$M" "${GP}/${A}/2.0.0/${A}-2.0.0.jar")"
MA_L="$(get_a "/maven/${M}/${META}" | mvers)"
MB_L="$(wait_b mb_local 1.0.0)"; MB_V="$(wait_b mb_virtual 1.0.0)"

begin_test "CONTROL: B lists both Maven versions before the delete, the deletes succeed, and A drops 2.0.0"
reset_case
note "puts:${PUTS}; B before: local [${MB_L0}] virtual [${MB_V0}]; DELETE pom ${MDEL_POM} jar ${MDEL_JAR}; A after [${MA_L}]"
[ "$MB_L0" = "1.0.0 2.0.0" ] || fail_g "B's local metadata before the delete is [${MB_L0}]"
[ "$MB_V0" = "1.0.0 2.0.0" ] || fail_g "B's virtual metadata before the delete is [${MB_V0}]"
{ is_2xx "$MDEL_POM" && is_2xx "$MDEL_JAR"; } || fail_g "the deletes answered ${MDEL_POM}/${MDEL_JAR}"
[ "$MA_L" = "1.0.0" ] || fail_g "A itself still lists [${MA_L}]"
finish_case "the Maven fixture is not as expected"

begin_test "FIX #6606: within ${CONVERGE_SECS} s of a delete on A, replica B's maven-metadata.xml stops listing 2.0.0, on the Local and the Virtual"
reset_case
note "B after: local [${MB_L}] virtual [${MB_V}]"
[ "$MB_L" = "1.0.0" ] || fail_g "B's local metadata is [${MB_L}], want [1.0.0] (B's generation cache was not invalidated)"
[ "$MB_V" = "1.0.0" ] || fail_g "B's virtual metadata is [${MB_V}], want [1.0.0] (B's Virtual merge was not invalidated)"
finish_case "a Maven delete leaves another replica listing the removed version"

# =============================================================================
# Cargo: the sparse index on the Local and the Virtual, read on B
# =============================================================================
CR="cdrcrate"; IDX="cd/rc/${CR}"
publish_crate(){ # <version> -> CODE (on A)
  local v="$1" d="$W/c/${CR}-$1"
  mkdir -p "$d/src"; printf '[package]\nname = "%s"\nversion = "%s"\n' "$CR" "$v" >"$d/Cargo.toml"; : >"$d/src/lib.rs"
  tar -czf "$W/${CR}-$v.crate" -C "$W/c" "${CR}-$v"
  python3 -I - "$W/${CR}-$v.crate" "$W/${CR}-$v.pay" "$CR" "$v" <<'PY'
import json, struct, sys
m = json.dumps({"name": sys.argv[3], "vers": sys.argv[4], "deps": [], "features": {},
                "authors": ["dtf"], "description": "d", "license": "MIT"}).encode()
c = open(sys.argv[1], "rb").read()
open(sys.argv[2], "wb").write(struct.pack("<I", len(m)) + m + struct.pack("<I", len(c)) + c)
PY
  CODE="$(curl -s -o /dev/null -w '%{http_code}' --max-time 60 -X PUT -H "Authorization: Bearer ${TOK}" \
    --data-binary "@$W/${CR}-$v.pay" "${BASE}/cargo/${C}/api/v1/crates/new")"
}
cvers(){ jq -r '.vers' 2>/dev/null | sort -V | tr '\n' ' ' | sed 's/ $//'; }
cb_local(){ get_b "/cargo/${C}/${IDX}" | cvers; }
cb_virtual(){ get_b "/cargo/${CV}/${IDX}" | cvers; }
PUBS=""
for v in 0.1.0 0.2.0; do publish_crate "$v"; PUBS="${PUBS} ${v}=${CODE}"; done
CB_L0="$(cb_local)"; CB_V0="$(cb_virtual)"            # warms B's cache
CDEL="$(del_a "$C" "${CR}/0.2.0/${CR}-0.2.0.crate")"
CA_L="$(get_a "/cargo/${C}/${IDX}" | cvers)"
CB_L="$(wait_b cb_local 0.1.0)"; CB_V="$(wait_b cb_virtual 0.1.0)"

begin_test "CONTROL: B lists both crate versions before the delete, the delete succeeds, and A drops 0.2.0"
reset_case
note "publish:${PUBS}; B before: local [${CB_L0}] virtual [${CB_V0}]; DELETE ${CDEL}; A after [${CA_L}]"
[ "$CB_L0" = "0.1.0 0.2.0" ] || fail_g "B's local index before the delete is [${CB_L0}]"
[ "$CB_V0" = "0.1.0 0.2.0" ] || fail_g "B's virtual index before the delete is [${CB_V0}]"
is_2xx "$CDEL" || fail_g "the delete answered ${CDEL}"
[ "$CA_L" = "0.1.0" ] || fail_g "A itself still lists [${CA_L}]"
finish_case "the Cargo fixture is not as expected"

begin_test "FIX #6606: within ${CONVERGE_SECS} s of a delete on A, replica B's sparse index stops listing 0.2.0, on the Local and the Virtual"
reset_case
note "B after: local [${CB_L}] virtual [${CB_V}]"
[ "$CB_L" = "0.1.0" ] || fail_g "B's local index is [${CB_L}], want [0.1.0] (B's index cache was not invalidated)"
[ "$CB_V" = "0.1.0" ] || fail_g "B's virtual index is [${CB_V}], want [0.1.0] (B's index cache was not invalidated)"
finish_case "a Cargo delete leaves another replica listing the removed version"

end_suite
