#!/usr/bin/env bash
# =============================================================================
# tiers/security-deleted-artifact-scans/oracle.sh  (artifact-keeper#5244)
#   A trashed artifact leaves the scan listings and its repository's score;
#   its own scan listing keeps it.
# See the manifest for the bug and the gates.
#
# run.sh exported BASE_URL, DB_CONTAINER, ADMIN_PASS, RUN_ID, DTF_SLOT,
# RELEASE_GATE=1, JUNIT_OUTPUT_DIR, COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${DB_CONTAINER:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"
: "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
set +e

BASE="$BASE_URL"
setup_workdir
W="$WORK_DIR"

jqr(){ jq -r "$@" 2>/dev/null || true; }
psql_q(){ docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tAqc "$1" 2>/dev/null | tr -d '[:space:]'; }
FAILS=0
DETAIL=""
fail_g(){ echo "   !!! GATE-FAIL: $1"; FAILS=$((FAILS+1)); DETAIL="${DETAIL}GATE-FAIL: $1
"; }
note(){ echo "   $1"; DETAIL="${DETAIL}$1
"; }
reset_case(){ FAILS=0; DETAIL=""; }
finish_case(){ if [ "$FAILS" -eq 0 ]; then pass; else fail "$1" "$DETAIL"; fi; }
is_2xx(){ case "$1" in 2??) return 0;; *) return 1;; esac; }

auth(){ printf 'Authorization: Bearer %s' "$TOK"; }
# api <METHOD> <path> [json body] -> http code; body in $W/body
api(){
  local args=(-s --max-time 60 -o "$W/body" -w '%{http_code}' -X "$1" -H "$(auth)")
  [ -n "${3:-}" ] && args+=(-H 'Content-Type: application/json' -d "$3")
  curl "${args[@]}" "$BASE$2" 2>/dev/null || echo 000
}
body(){ cat "$W/body" 2>/dev/null; }
mk(){ # <key> <format> -> http code
  api POST /api/v1/repositories "$(jq -nc --arg k "$1" --arg f "$2" '{key:$k,name:$k,format:$f,repo_type:"local",is_public:false}')"
}
art_id(){ # <repo key> <path> -> live artifact id
  psql_q "SELECT a.id FROM artifacts a JOIN repositories r ON r.id = a.repository_id
          WHERE r.key = '$1' AND a.path = '$2' AND NOT a.is_deleted"
}
make_chart(){ # <name> <version> -> path of the .tgz
  local dir="${W}/chart-$1-$2"
  mkdir -p "${dir}/$1/templates"
  printf 'apiVersion: v2\nname: %s\ndescription: DTF security-deleted-artifact-scans chart\ntype: application\nversion: %s\nappVersion: "1.0.0"\n' "$1" "$2" >"${dir}/$1/Chart.yaml"
  printf 'replicaCount: 1\n' >"${dir}/$1/values.yaml"
  tar -C "$dir" -czf "${dir}/$1-$2.tgz" "$1"
  echo "${dir}/$1-$2.tgz"
}
make_incus(){ # <product> -> path of an incus.tar.xz-like tarball
  local dir="${W}/incus-$1"
  mkdir -p "$dir/img"
  printf 'architecture: x86_64\ncreation_date: 1767225600\nproperties:\n  os: DTFOS\n  release: "%s"\n' "$1" > "$dir/img/metadata.yaml"
  tar -C "$dir/img" -czf "$dir/incus.tar.gz" metadata.yaml
  echo "$dir/incus.tar.gz"
}
# ingest <artifact id> <severity...> -> scan id
ingest(){
  local a="$1"; shift
  local f
  f="$(printf '%s\n' "$@" | jq -R . | jq -sc --arg a "$a" 'to_entries | map({severity:.value,
        title:("DTF #5244 finding " + (.key|tostring)), cve_id:("CVE-2099-52" + (.key|tostring) + "0"),
        affected_component:("dtf-comp-" + $a[0:8])})')"
  local c
  c="$(api POST /api/v1/security/findings/external "$(jq -nc --arg a "$a" --argjson f "$f" '{artifact_id:$a,scanner:"dtf-5244",scanner_version:"1",findings:$f}')")"
  if is_2xx "$c"; then jqr '.scan_id // empty' "$W/body"; else echo "ERR${c}:$(body | head -c 160)" >&2; fi
}
score(){ # <repo key> -> "critical high low total"
  api GET "/api/v1/repositories/$1/security" >/dev/null
  jqr '(.score // {}) | "\(.critical_count // "-") \(.high_count // "-") \(.low_count // "-") \(.total_findings // "-")"' "$W/body"
}
# wait_score <repo key> <want> : up to 20 s for the score to read <want>
wait_score(){
  local i s
  for i in $(seq 1 40); do
    s="$(score "$1")"; [ "$s" = "$2" ] && { echo "$s"; return 0; }
    sleep 0.5
  done
  echo "$s"; return 1
}
scan_ids(){ jqr '.items[]?.id' "$W/body"; }
total(){ jqr '.total // empty' "$W/body"; }

begin_suite "security-deleted-artifact-scans"

begin_test "setup: admin login, an Incus, a Helm and a generic Local each with a gone and a kept artifact"
TOK="$(curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"${ADMIN_PASS}\"}" | jqr '.access_token // .token // empty')"
[ -n "$TOK" ] || { infra_fail "admin login failed at $BASE"; end_suite; exit 1; }
SUF="$(echo "${RUN_ID##*-}" | tr 'A-Z_' 'a-z-' | tr -cd 'a-z0-9' | tail -c 8)$$"
INC="sdas-incus-${SUF}"; HLM="sdas-helm-${SUF}"; GEN="sdas-gen-${SUF}"
SETUP_ERR=""
for spec in "$INC:incus" "$HLM:helm" "$GEN:generic"; do
  c="$(mk "${spec%%:*}" "${spec#*:}")"; is_2xx "$c" || SETUP_ERR="${SETUP_ERR} repo:${spec}:${c}"
done
# Incus: monolithic PUT
for p in gone keep; do
  f="$(make_incus "dtf${p}")"
  c="$(curl -s --max-time 60 -o "$W/body" -w '%{http_code}' -X PUT -H "$(auth)" --data-binary @"$f" \
        "$BASE/incus/${INC}/images/dtf${p}/20261130/incus.tar.gz")"
  is_2xx "$c" || SETUP_ERR="${SETUP_ERR} incus:${p}:${c}:$(body | head -c 120)"
done
# Helm: the ChartMuseum upload
for p in gone keep; do
  f="$(make_chart "dtf${p}" 0.1.0)"
  c="$(curl -s --max-time 60 -o "$W/body" -w '%{http_code}' -X POST -H "$(auth)" -F "chart=@${f}" "$BASE/helm/${HLM}/api/charts")"
  is_2xx "$c" || SETUP_ERR="${SETUP_ERR} helm:${p}:${c}:$(body | head -c 120)"
done
# Generic: the REST upload
for p in gone keep; do
  head -c 4096 /dev/urandom > "$W/${p}.bin"
  c="$(curl -s --max-time 60 -o "$W/body" -w '%{http_code}' -X PUT -H "$(auth)" --data-binary @"$W/${p}.bin" \
        "$BASE/api/v1/repositories/${GEN}/artifacts/dtf/${p}.bin")"
  is_2xx "$c" || SETUP_ERR="${SETUP_ERR} generic:${p}:${c}:$(body | head -c 120)"
done
I_GONE="$(art_id "$INC" "dtfgone/20261130/incus.tar.gz")"; I_KEEP="$(art_id "$INC" "dtfkeep/20261130/incus.tar.gz")"
H_GONE="$(psql_q "SELECT a.id FROM artifacts a JOIN repositories r ON r.id=a.repository_id WHERE r.key='${HLM}' AND a.name='dtfgone' AND NOT a.is_deleted AND a.path LIKE '%.tgz'")"
H_KEEP="$(psql_q "SELECT a.id FROM artifacts a JOIN repositories r ON r.id=a.repository_id WHERE r.key='${HLM}' AND a.name='dtfkeep' AND NOT a.is_deleted AND a.path LIKE '%.tgz'")"
G_GONE="$(art_id "$GEN" "dtf/gone.bin")"; G_KEEP="$(art_id "$GEN" "dtf/keep.bin")"
echo "-- incus ${I_GONE:-?}/${I_KEEP:-?} helm ${H_GONE:-?}/${H_KEEP:-?} generic ${G_GONE:-?}/${G_KEEP:-?}"
for v in I_GONE I_KEEP H_GONE H_KEEP G_GONE G_KEEP; do
  [ "${#v}" -gt 0 ] && [ "$(printf '%s' "${!v}" | wc -c)" = 36 ] || SETUP_ERR="${SETUP_ERR} id:${v}=${!v:-none}"
done
if [ -n "$SETUP_ERR" ]; then infra_fail "setup failed:${SETUP_ERR}"; end_suite; exit 1; fi
pass

# -----------------------------------------------------------------------------
begin_test "CONTROL: external findings make a completed scan per artifact and each score counts 1 critical, 1 high, 1 low"
reset_case
declare -A SCAN
for a in I_GONE H_GONE G_GONE; do SCAN[$a]="$(ingest "${!a}" critical high)"; done
for a in I_KEEP H_KEEP G_KEEP; do SCAN[$a]="$(ingest "${!a}" low)"; done
for a in I_GONE I_KEEP H_GONE H_KEEP G_GONE G_KEEP; do
  s="${SCAN[$a]}"
  [ "$(printf '%s' "$s" | wc -c)" = 36 ] || fail_g "the ingest for ${a} returned no scan id"
  [ "$(psql_q "SELECT status FROM scan_results WHERE id='${s:-00000000-0000-0000-0000-000000000000}'")" = completed ] \
    || fail_g "scan ${s} of ${a} is not completed"
done
for r in "$INC" "$HLM" "$GEN"; do
  s="$(score "$r")"; note "${r} score before (critical high low total): ${s}"
  [ "$s" = "1 1 1 3" ] || fail_g "${r}: score '${s}', want '1 1 1 3'"
done
api GET "/api/v1/security/scans?per_page=100" >/dev/null
T0="$(total)"
note "global scan listing total ${T0}"
[ -n "$T0" ] && [ "$T0" -ge 6 ] 2>/dev/null || fail_g "the global listing total '${T0}' does not hold the 6 scans"
finish_case "seeding the scans"
[ "$FAILS" -eq 0 ] || { end_suite; exit 1; }

# -----------------------------------------------------------------------------
begin_test "CONTROL: the Incus DELETE, the ChartMuseum DELETE and the REST DELETE put the gone artifacts in the trash"
reset_case
c1="$(api DELETE "/incus/${INC}/images/dtfgone/20261130/incus.tar.gz")"
c2="$(api DELETE "/helm/${HLM}/api/charts/dtfgone/0.1.0")"
c3="$(api DELETE "/api/v1/repositories/${GEN}/artifacts/dtf/gone.bin")"
note "incus DELETE ${c1}, chartmuseum DELETE ${c2}, REST DELETE ${c3}"
is_2xx "$c1" && is_2xx "$c2" && is_2xx "$c3" || fail_g "a delete failed: ${c1} ${c2} ${c3}"
for a in I_GONE H_GONE G_GONE; do
  [ "$(psql_q "SELECT is_deleted FROM artifacts WHERE id='${!a}'")" = t ] || fail_g "${a} is not soft-deleted"
done
api GET "/api/v1/admin/trash?per_page=500" >/dev/null
for a in I_GONE H_GONE G_GONE; do
  grep -q "${!a}" "$W/body" || fail_g "${a} (${!a}) is not in the trash listing"
done
finish_case "trashing the artifacts"

# -----------------------------------------------------------------------------
begin_test "FIX #5244: the Incus and the Helm repository's score drops the trashed artifact's findings"
reset_case
for r in "$INC" "$HLM"; do
  s="$(wait_score "$r" "0 0 1 1")"
  note "${r} score after the delete: ${s}"
  [ "$s" = "0 0 1 1" ] || fail_g "${r}: score '${s}' 20 s after the delete, want '0 0 1 1' (the kept low finding only)"
done
finish_case "the repository score still counts a trashed artifact"

begin_test "CONTROL: the generic repository's score drops the REST-deleted artifact's findings"
reset_case
s="$(wait_score "$GEN" "0 0 1 1")"
note "${GEN} score after the REST delete: ${s}"
[ "$s" = "0 0 1 1" ] || fail_g "${GEN}: score '${s}', want '0 0 1 1'"
finish_case "the event-driven score refresh"

# -----------------------------------------------------------------------------
begin_test "FIX #5244: GET /api/v1/security/scans leaves out the trashed artifacts' scans, total included"
reset_case
api GET "/api/v1/security/scans?per_page=100" >/dev/null
T1="$(total)"; IDS="$(scan_ids)"
note "global total ${T0} -> ${T1}"
[ "$T1" = "$((T0 - 3))" ] || fail_g "total ${T1}, want $((T0 - 3))"
for a in I_GONE H_GONE G_GONE; do
  grep -qx "${SCAN[$a]}" <<<"$IDS" && fail_g "the scan of trashed ${a} (${SCAN[$a]}) is still listed"
done
for a in I_KEEP H_KEEP G_KEEP; do
  grep -qx "${SCAN[$a]}" <<<"$IDS" || fail_g "the scan of kept ${a} (${SCAN[$a]}) is missing"
done
api GET "/api/v1/security/scans?per_page=100&repository_id=$(psql_q "SELECT id FROM repositories WHERE key='${INC}'")" >/dev/null
note "global, filtered to ${INC}: total $(total)"
[ "$(total)" = 1 ] || fail_g "the global listing filtered to ${INC} has total $(total), want 1"
finish_case "the global scan listing still holds trashed artifacts"

begin_test "FIX #5244: each repository's scan listing holds only the kept artifact's scan, total 1"
reset_case
for spec in "$INC:I" "$HLM:H" "$GEN:G"; do
  r="${spec%%:*}"; k="${spec#*:}"
  api GET "/api/v1/repositories/${r}/security/scans?per_page=100" >/dev/null
  t="$(total)"; ids="$(scan_ids | tr '\n' ' ')"
  note "${r}: total ${t}, scans ${ids}"
  g="${k}_GONE"; kp="${k}_KEEP"
  [ "$t" = 1 ] || fail_g "${r}: total ${t}, want 1"
  grep -q "${SCAN[$g]}" <<<"$ids" && fail_g "${r}: the trashed artifact's scan is still listed"
  grep -q "${SCAN[$kp]}" <<<"$ids" || fail_g "${r}: the kept artifact's scan is missing"
done
finish_case "a repository scan listing still holds a trashed artifact"

# -----------------------------------------------------------------------------
begin_test "CONTROL: /security/artifacts/{id}/scans still lists each trashed artifact's scan"
reset_case
for a in I_GONE H_GONE G_GONE; do
  c="$(api GET "/api/v1/security/artifacts/${!a}/scans")"
  note "${a}: ${c} $(jqr '[.items[]?.id] | join(",")' "$W/body")"
  [ "$c" = 200 ] && grep -q "${SCAN[$a]}" "$W/body" || fail_g "${a}: its own scan listing answered ${c} without ${SCAN[$a]}"
done
finish_case "an artifact's own scan listing"

begin_test "CONTROL: restoring the generic artifact from the trash puts its scan back in the repository listing"
reset_case
c="$(api POST "/api/v1/admin/trash/${G_GONE}/restore")"
api GET "/api/v1/repositories/${GEN}/security/scans?per_page=100" >/dev/null
note "restore ${c}; ${GEN} listing total $(total)"
is_2xx "$c" || fail_g "the restore answered ${c}: $(head -c 200 "$W/body")"
[ "$(total)" = 2 ] && grep -q "${SCAN[G_GONE]}" "$W/body" || fail_g "after the restore the listing has total $(total) without ${SCAN[G_GONE]}"
finish_case "a restored artifact's scans"

end_suite
