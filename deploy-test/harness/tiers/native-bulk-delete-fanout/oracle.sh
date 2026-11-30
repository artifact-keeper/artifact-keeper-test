#!/usr/bin/env bash
# =============================================================================
# tiers/native-bulk-delete-fanout/oracle.sh (artifact-keeper#6542, #6489)
# =============================================================================
# run.sh exports BASE_URL, DB_CONTAINER, ADMIN_PASS, DTF_SLOT, RUN_ID,
# COMMON_SH. See the manifest for the bug and the gates.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${DB_CONTAINER:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"
: "${DTF_SLOT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
# common.sh turns on errexit; every probe here records its outcome instead.
set +e

BASE="$BASE_URL"
ADMIN="${ADMIN_USER:-admin}"
CC="ak-dtf${DTF_SLOT}-client-conan"
SFX="$(echo "${RUN_ID##*-}" | tr 'A-Z_' 'a-z-' | tr -cd 'a-z0-9' | tail -c 8)$$"
HREPO="nbd-h-${SFX}"
CREPO="nbd-c-${SFX}"
WORK="$(mktemp -d -t dtf-nbd-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

jqr(){ jq -r "$@" 2>/dev/null || true; }
is_2xx(){ case "$1" in 2??) return 0;; *) return 1;; esac; }
psql_q(){ docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tAqc "$1" 2>/dev/null | tr -d '[:space:]'; }
psql_l(){ docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tAqc "$1" 2>/dev/null | sed '/^$/d'; }
cx(){ # <timeout> <script>: run a shell script in the conan client container
  docker exec "$CC" timeout "$1" bash -c "set -o pipefail; export HOME=/root CONAN_HOME=/root/.conan2 CONAN_NON_INTERACTIVE=1; $2" 2>&1
}

FAILS=0
DETAIL=""
fail_g(){ echo "   !!! GATE-FAIL: $1"; FAILS=$((FAILS+1)); DETAIL="${DETAIL}GATE-FAIL: $1
"; }
note(){ echo "   $1"; DETAIL="${DETAIL}$1
"; }
reset_case(){ FAILS=0; DETAIL=""; }
finish_case(){ if [ "$FAILS" -eq 0 ]; then pass; else fail "$1" "$DETAIL"; fi; }

tasks_for(){ psql_q "SELECT count(*) FROM sync_tasks WHERE peer_instance_id = '${PEER_ID}' AND task_type = 'delete' AND artifact_id = '$1'"; }
audit_for(){ psql_q "SELECT count(*) FROM audit_log WHERE action = 'ARTIFACT_DELETED' AND resource_id = '$1'"; }
# ids_where <repo id> <SQL condition> -> artifact ids, one per line
ids_where(){ psql_l "SELECT id FROM artifacts WHERE repository_id = '$1' AND ($2) ORDER BY path"; }
# wait_audit <ids...>: up to 20 s for every id to have its audit row
wait_audit(){
  local i id all
  for i in $(seq 1 20); do
    all=1; for id in "$@"; do [ "$(audit_for "$id")" -ge 1 ] 2>/dev/null || { all=0; break; }; done
    [ "$all" = 1 ] && return 0; sleep 1
  done
  return 1
}
# gate_ids <label> <ids...>: every id got exactly one audit row and one peer task
gate_ids(){
  local label="$1"; shift
  [ "$#" -ge 1 ] || { fail_g "${label}: no removed rows to check"; return; }
  local id t a
  for id in "$@"; do
    t="$(tasks_for "$id")"; a="$(audit_for "$id")"
    note "${label} ${id} ($(psql_q "SELECT path FROM artifacts WHERE id = '${id}'")): task ${t} audit ${a}"
    [ "$t" = 1 ] || fail_g "${label} ${id}: ${t} peer delete tasks (want 1)"
    [ "$a" = 1 ] || fail_g "${label} ${id}: ${a} ARTIFACT_DELETED audit rows (want 1)"
  done
}
# gate_none <label> <ids...>: live rows got no delete steps
gate_none(){
  local label="$1"; shift
  [ "$#" -ge 1 ] || { fail_g "${label}: no kept rows to check"; return; }
  local id
  for id in "$@"; do
    note "${label} ${id}: task $(tasks_for "$id") audit $(audit_for "$id") deleted $(psql_q "SELECT is_deleted FROM artifacts WHERE id = '${id}'")"
    [ "$(tasks_for "$id")$(audit_for "$id")" = 00 ] || fail_g "${label} ${id} got delete steps"
    [ "$(psql_q "SELECT is_deleted FROM artifacts WHERE id = '${id}'")" = f ] || fail_g "${label} ${id} was deleted"
  done
}
mk(){ # <key> <format> -> repository id
  curl -s --max-time 30 -X POST "$BASE/api/v1/repositories" -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' \
    -d "$(jq -nc --arg k "$1" --arg f "$2" '{key:$k,name:$k,format:$f,repo_type:"local",is_public:false}')" | jqr '.id // empty'
}
subscribe(){ # <repo id> -> 1 when the push peer now subscribes the repository
  psql_q "WITH i AS (INSERT INTO peer_repo_subscriptions (peer_instance_id, repository_id, sync_enabled, replication_mode) VALUES ('${PEER_ID}', '$1', true, 'push') RETURNING 1) SELECT count(*) FROM i"
}
make_chart(){ # <name> <version> -> path of the .tgz
  local dir="${WORK}/chart-$1-$2"
  mkdir -p "${dir}/$1/templates"
  printf 'apiVersion: v2\nname: %s\ndescription: DTF native-bulk-delete-fanout chart\ntype: application\nversion: %s\nappVersion: "1.0.0"\n' "$1" "$2" >"${dir}/$1/Chart.yaml"
  printf 'replicaCount: 1\n' >"${dir}/$1/values.yaml"
  printf 'apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: %s-cfg\n' "$1" >"${dir}/$1/templates/configmap.yaml"
  tar -C "$dir" -czf "${dir}/$1-$2.tgz" "$1"
  echo "${dir}/$1-$2.tgz"
}

begin_suite "native-bulk-delete-fanout (#6542)"

begin_test "setup: admin login, a push peer subscribed to a Helm and a Conan Local"
TOK="$(curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"${ADMIN}\",\"password\":\"${ADMIN_PASS}\"}" | jqr '.access_token // .token // empty')"
[ -n "$TOK" ] || { infra_fail "admin login failed at $BASE"; end_suite; exit 1; }
PEER_ID="$(docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tAc \
  "INSERT INTO peer_instances (name, endpoint_url, region, cache_size_bytes, api_key) \
   VALUES ('nbd-peer-${SFX}', 'http://127.0.0.1:9', 'dtf', 1024, 'k') RETURNING id" 2>/dev/null | head -n1 | tr -d '[:space:]')"
HREPO_ID="$(mk "$HREPO" helm)"; CREPO_ID="$(mk "$CREPO" conan)"
SUB_H="$( [ -n "$HREPO_ID" ] && [ -n "$PEER_ID" ] && subscribe "$HREPO_ID")"
SUB_C="$( [ -n "$CREPO_ID" ] && [ -n "$PEER_ID" ] && subscribe "$CREPO_ID")"
echo "-- peer ${PEER_ID:-?} helm ${HREPO_ID:-?} (sub ${SUB_H:-?}) conan ${CREPO_ID:-?} (sub ${SUB_C:-?})"
if [ -z "$PEER_ID" ] || [ "$SUB_H" != 1 ] || [ "$SUB_C" != 1 ]; then infra_fail "setup incomplete"; end_suite; exit 1; fi
pass

# =============================================================================
# 1. Helm: the ChartMuseum DELETE
# =============================================================================
begin_test "setup: three charts uploaded through the ChartMuseum API"
SF=""
for spec in dtfbd-gone:0.1.0 dtfbd-keep:0.1.0 dtfbd-rest:0.1.0; do
  f="$(make_chart "${spec%%:*}" "${spec#*:}")"
  c="$(curl -s --max-time 60 -o "${WORK}/up.json" -w '%{http_code}' -X POST -H "Authorization: Bearer $TOK" \
        -F "chart=@${f}" "$BASE/helm/${HREPO}/api/charts")"
  is_2xx "$c" || SF="${SF} ${spec}=${c} $(head -c 200 "${WORK}/up.json")"
done
GONE_IDS=( $(ids_where "$HREPO_ID" "NOT is_deleted AND name = 'dtfbd-gone'") )
KEEP_IDS=( $(ids_where "$HREPO_ID" "NOT is_deleted AND name = 'dtfbd-keep'") )
REST_IDS=( $(ids_where "$HREPO_ID" "NOT is_deleted AND name = 'dtfbd-rest'") )
echo "-- rows: gone ${#GONE_IDS[@]} keep ${#KEEP_IDS[@]} rest ${#REST_IDS[@]}"
{ [ "${#GONE_IDS[@]}" -ge 1 ] && [ "${#KEEP_IDS[@]}" -ge 1 ] && [ "${#REST_IDS[@]}" = 1 ]; } || SF="${SF} chart rows gone=${#GONE_IDS[@]} keep=${#KEEP_IDS[@]} rest=${#REST_IDS[@]}"
if [ -n "$SF" ]; then infra_fail "helm setup failed:${SF}"; end_suite; exit 1; fi
pass

HDEL="$(curl -s --max-time 60 -o "${WORK}/hdel.json" -w '%{http_code}' -X DELETE -H "Authorization: Bearer $TOK" \
  "$BASE/helm/${HREPO}/api/charts/dtfbd-gone/0.1.0")"
wait_audit "${GONE_IDS[@]}"
REST_PATH="$(psql_q "SELECT path FROM artifacts WHERE id = '${REST_IDS[0]}'")"
RDEL="$(curl -s --max-time 60 -o /dev/null -w '%{http_code}' -X DELETE -H "Authorization: Bearer $TOK" \
  "$BASE/api/v1/repositories/${HREPO}/artifacts/${REST_PATH}")"
wait_audit "${REST_IDS[@]}"
curl -s --max-time 30 -H "Authorization: Bearer $TOK" "$BASE/helm/${HREPO}/index.yaml" -o "${WORK}/index.yaml"

begin_test "CONTROL: the native Helm DELETE answers 200 and the chart leaves index.yaml; the kept chart stays"
reset_case
note "DELETE dtfbd-gone/0.1.0 -> ${HDEL} $(head -c 200 "${WORK}/hdel.json")"
is_2xx "$HDEL" || fail_g "the native DELETE answered ${HDEL}"
for id in "${GONE_IDS[@]}"; do
  [ "$(psql_q "SELECT is_deleted FROM artifacts WHERE id = '${id}'")" = t ] || fail_g "row ${id} of dtfbd-gone is still live"
done
grep -q 'dtfbd-gone' "${WORK}/index.yaml" && fail_g "index.yaml still lists dtfbd-gone"
grep -q 'dtfbd-keep' "${WORK}/index.yaml" || fail_g "index.yaml lost dtfbd-keep"
finish_case "the native Helm delete did not remove the chart"

begin_test "CONTROL: a REST delete of a Helm chart gets its audit row and peer delete task (the probes work)"
reset_case
note "REST DELETE ${REST_PATH} -> ${RDEL}"
is_2xx "$RDEL" || fail_g "the REST delete answered ${RDEL}"
gate_ids "REST-deleted chart" "${REST_IDS[@]}"
finish_case "the REST delete was not seen by both probes"

begin_test "CONTROL: the kept chart gets no delete steps"
reset_case
gate_none "kept chart" "${KEEP_IDS[@]}"
finish_case "the Helm delete touched a chart it did not name"

begin_test "FIX #6542: each row the native Helm DELETE removed gets an ARTIFACT_DELETED audit row and a peer delete task"
reset_case
gate_ids "helm-deleted" "${GONE_IDS[@]}"
note "pending fan-outs for the Helm repository: $(psql_q "SELECT count(*) FROM lifecycle_sweep_fanouts WHERE repository_id = '${HREPO_ID}'" 2>/dev/null)"
finish_case "the native Helm delete skips the per-artifact delete's peer and audit steps"

# =============================================================================
# 2. Conan: `conan remove` through the real client
# =============================================================================
begin_test "setup: Conan 2 uploads dtfbd/1.0 (recipe + one binary) and dtfkeep/1.0 to the Local"
out="$(cx 400 "pip install --quiet --disable-pip-version-check --no-input 'conan>=2,<3' 2>&1 | tail -2; conan --version")"
CERR=""
echo "$out" | grep -q 'Conan version 2' || CERR+=" conan install: $(echo "$out" | tail -2);"
out="$(cx 300 "mkdir -p \$CONAN_HOME/profiles && printf '[settings]\\nos=Linux\\narch=x86_64\\n' > \$CONAN_HOME/profiles/default
for n in dtfbd dtfkeep; do
mkdir -p /work/nbd-\$n && cat > /work/nbd-\$n/conanfile.py <<PY
from conan import ConanFile
from conan.tools.files import save
import os

class Rec(ConanFile):
    name = '\$n'
    version = '1.0'
    settings = 'os', 'arch'

    def package(self):
        save(self, os.path.join(self.package_folder, 'share', '\$n.txt'), '${SFX}')
PY
(cd /work/nbd-\$n && conan create . 2>&1 | tail -2) || exit 1
done
conan remote remove conancenter >/dev/null 2>&1 || true
conan remote add nbd 'http://backend:8080/conan/${CREPO}' --force
conan remote login nbd '${ADMIN}' -p '${ADMIN_PASS}' 2>&1 | tail -1
conan upload 'dtfbd/1.0' -r nbd -c 2>&1 | tail -3
conan upload 'dtfkeep/1.0' -r nbd -c 2>&1 | tail -3")"; rc=$?
[ "$rc" -eq 0 ] || CERR+=" create/upload rc ${rc}: $(echo "$out" | tail -4 | tr '\n' ' ');"
RREV="$(cx 60 "conan list 'dtfbd/1.0#*' -r nbd --format=json 2>/dev/null" | jq -r '.nbd["dtfbd/1.0"].revisions // {} | keys[0] // empty' 2>/dev/null)"
BD_IDS=( $(ids_where "$CREPO_ID" "NOT is_deleted AND name = 'dtfbd'") )
BD_PKG="$(psql_q "SELECT count(*) FROM artifacts WHERE repository_id = '${CREPO_ID}' AND NOT is_deleted AND name = 'dtfbd' AND path ~ '/packages?/'")"
CK_IDS=( $(ids_where "$CREPO_ID" "NOT is_deleted AND name = 'dtfkeep'") )
echo "-- dtfbd rrev ${RREV:-?}: ${#BD_IDS[@]} rows (${BD_PKG} binary files); dtfkeep ${#CK_IDS[@]} rows"
[ -n "$RREV" ] || CERR+=" no recipe revision listed;"
{ [ "${#BD_IDS[@]}" -ge 2 ] && [ "${BD_PKG:-0}" -ge 1 ] && [ "${#CK_IDS[@]}" -ge 1 ]; } || CERR+=" rows dtfbd=${#BD_IDS[@]} (binary ${BD_PKG}) dtfkeep=${#CK_IDS[@]};"
if [ -n "$CERR" ]; then infra_fail "conan setup failed:${CERR}" "$out"; end_suite; exit 1; fi
pass

RM_OUT="$(cx 120 "conan remove 'dtfbd/1.0#${RREV}' -r nbd -c 2>&1")"; RM_RC=$?
wait_audit "${BD_IDS[@]}"
LEFT="$(cx 60 "conan list 'dtfbd/1.0#*' -r nbd --format=json 2>/dev/null" | jq -r '.nbd["dtfbd/1.0"].revisions // {} | keys | join(",")' 2>/dev/null)"

begin_test "CONTROL: conan remove of the recipe revision succeeds and conan list no longer finds it; dtfkeep stays"
reset_case
note "conan remove rc ${RM_RC}: $(echo "$RM_OUT" | tail -3 | tr '\n' ' ')"
note "revisions left of dtfbd/1.0: '${LEFT}'"
[ "$RM_RC" -eq 0 ] || fail_g "conan remove failed (rc ${RM_RC})"
[ -z "$LEFT" ] || fail_g "conan list still finds dtfbd/1.0 revisions '${LEFT}'"
for id in "${BD_IDS[@]}"; do
  [ "$(psql_q "SELECT is_deleted FROM artifacts WHERE id = '${id}'")" = t ] || fail_g "row ${id} of dtfbd is still live"
done
finish_case "conan remove did not remove the recipe revision"

begin_test "CONTROL: the kept recipe dtfkeep/1.0 gets no delete steps"
reset_case
gate_none "kept recipe" "${CK_IDS[@]}"
finish_case "conan remove touched a recipe it did not name"

begin_test "FIX #6542: each row conan remove removed (recipe and binary files) gets an ARTIFACT_DELETED audit row and a peer delete task"
reset_case
gate_ids "conan-removed" "${BD_IDS[@]}"
note "pending fan-outs for the Conan repository: $(psql_q "SELECT count(*) FROM lifecycle_sweep_fanouts WHERE repository_id = '${CREPO_ID}'" 2>/dev/null)"
finish_case "conan remove skips the per-artifact delete's peer and audit steps"

end_suite
