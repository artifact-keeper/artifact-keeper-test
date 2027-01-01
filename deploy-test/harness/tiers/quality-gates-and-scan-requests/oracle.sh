#!/usr/bin/env bash
# =============================================================================
# tiers/quality-gates-and-scan-requests/oracle.sh
#   (artifact-keeper#7663, #7664, #7685, #7701, #7705, #7707, #7708)
#   A second scan request leaves no orphan rows, the metadata score reads npm
#   and PyPI declarations, the newest gate applies, gate limits are checked, and
#   the scan total, the refusal reason and a quality check count correctly. See
#   the manifest for the gates.
#
# run.sh exported BASE_URL, DB_CONTAINER, ADMIN_PASS, RUN_ID, DTF_SLOT,
# DTF_DIR, COMMON_SH and the compose variables.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"; : "${DB_CONTAINER:?}"
: "${DTF_SLOT:?}"; : "${DTF_DIR:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
set +e

BASE="$BASE_URL"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SFX="${DTF_SLOT}x$(printf '%s' "${RUN_ID##*-}$$" | tr -cd '0-9')"

setup_workdir
W="$WORK_DIR"

jqr(){ jq -r "$1" 2>/dev/null || true; }
body(){ head -c 600 "$W/out.json" 2>/dev/null; }
psql_q(){ docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tAc "$1" 2>/dev/null | tr -d '[:space:]' || true; }
psql_x(){ docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -v ON_ERROR_STOP=1 -tAc "$1" >/dev/null 2>&1; }

# call <method> <path> [json body] -> sets CODE, body in $W/out.json
call(){
  local args=(-s --max-time 60 -o "$W/out.json" -w '%{http_code}' -X "$1" -H "$(auth_header)")
  : > "$W/out.json"
  [ $# -ge 3 ] && args+=(-H 'Content-Type: application/json' -d "$3")
  CODE="$(curl "${args[@]}" "$BASE$2" || true)"
}
setup_failed(){ infra_fail "setup failed: $1" "$(body)"; end_suite; exit 1; }

REPOS=(); POLICY=""
cleanup(){
  local x
  [ -n "$POLICY" ] && call DELETE "/api/v1/security/policies/${POLICY}"
  # The quality gates go with their repository.
  for x in ${REPOS[@]+"${REPOS[@]}"}; do call DELETE "/api/v1/repositories/${x}"; done
}

# mk_repo <key> <format> -> sets REPO_ID
mk_repo(){
  create_local_repo "$1" "$2" || setup_failed "create $1"
  REPOS+=("$1")
  REPO_ID="$(psql_q "SELECT id FROM repositories WHERE key = '$1'")"
  [ -n "$REPO_ID" ] || setup_failed "no id for $1"
}
# the_artifact <repository id> <SQL condition> -> sets ART
the_artifact(){
  ART="$(psql_q "SELECT id FROM artifacts WHERE repository_id = '$1' AND NOT is_deleted AND $2")"
  [ "${#ART}" = 36 ] || setup_failed "artifact where $2: '${ART}'"
}
# put_file <repository> <repository id> <name> -> sets ART
put_file(){
  CODE="$(curl -s --max-time 60 -o "$W/out.json" -w '%{http_code}' -X PUT -H "$(auth_header)" \
    -H 'Content-Type: application/octet-stream' --data-binary "$3 ${SFX}" \
    "$BASE/api/v1/repositories/$1/artifacts/dir/$3" || true)"
  case "$CODE" in 2??) ;; *) setup_failed "upload of $3 answered ${CODE}" ;; esac
  the_artifact "$2" "path = 'dir/$3'"
}
# checked <artifact> <n>: it has n check results and a health
# check <artifact> [n] -> runs its quality check after the n results its upload
# wrote; sets CHECK and SCORE
checked(){
  call GET "/api/v1/quality/health/artifacts/$1"; [ "$CODE" = 200 ] || return 1
  call GET "/api/v1/quality/checks?artifact_id=$1"
  [ "$(jqr '[.[] | select(.check_type | startswith("metadata"))] | length' < "$W/out.json")" = "$2" ]
}
checked_by_upload(){ [ "$2" = 0 ] || checked "$1" "$2"; }
check(){
  wait_until "quality check of the upload" 60 checked_by_upload "$1" "${2:-0}" || setup_failed "no quality check by the upload of $1"
  call POST /api/v1/quality/checks/trigger "{\"artifact_id\":\"$1\"}"
  [ "$CODE" = 200 ] || setup_failed "trigger the quality check (HTTP ${CODE})"
  wait_until "quality check of $1" 60 checked "$1" "$(( ${2:-0} + 1 ))" || setup_failed "no quality check of $1"
  CHECK="$(jqr '.[0].id' < "$W/out.json")"; SCORE="$(jqr '.[0].score' < "$W/out.json")"
}
# npm_publish <name> <package.json fields> -> sets ART
npm_publish(){
  local tgz="$1-1.0.0.tgz"
  mkdir -p "$W/$1/package"
  jq -nc --arg n "$1" --argjson f "$2" '{name:$n,version:"1.0.0"} + $f' > "$W/$1/package/package.json"
  tar -czf "$W/$tgz" -C "$W/$1" package
  jq -n --slurpfile p "$W/$1/package/package.json" --arg n "$1" --arg t "$tgz" --arg u "$BASE/npm/${R_NPM}/$1/-/$tgz" \
    --arg s "$(sha1sum "$W/$tgz" | cut -d' ' -f1)" --arg d "$(base64 < "$W/$tgz" | tr -d '\n')" \
    --argjson l "$(wc -c < "$W/$tgz" | tr -d ' ')" \
    '{_id:$n,name:$n,"dist-tags":{latest:"1.0.0"},versions:{"1.0.0":($p[0] + {dist:{tarball:$u,shasum:$s}})},
      _attachments:{($t):{content_type:"application/octet-stream",data:$d,length:$l}}}' > "$W/publish.json"
  CODE="$(curl -s --max-time 60 -o "$W/out.json" -w '%{http_code}' -X PUT -H "$(format_auth_header)" \
    -H 'Content-Type: application/json' --data-binary "@$W/publish.json" "$BASE/npm/${R_NPM}/$1" || true)"
  case "$CODE" in 2??) ;; *) setup_failed "publish $1 answered ${CODE}" ;; esac
  the_artifact "$ID_NPM" "name = '$1'"
}

# =============================================================================
begin_suite "quality-gates-and-scan-requests"
auth_admin
add_exit_handler "cleanup"

begin_test "setup: the backend with the scan queue on and no worker"
docker compose -p "ak-dtf${DTF_SLOT}" -f "${DTF_DIR}/compose.base.yml" -f "${DTF_DIR}/profiles/storage.filesystem.yml" \
  -f "${HERE}/fixtures/scan-queue.yml" up -d --no-deps --force-recreate --wait backend > "$W/out.json" 2>&1 \
  || setup_failed "recreate the backend"
wait_until "backend health" 120 curl -sf --max-time 3 "$BASE/health" || setup_failed "backend health"
auth_admin
pass

# =============================================================================
# #7663: a second scan request
# =============================================================================
# scan <artifact> <bypass_dedup> -> sets QUEUED and IDS (sorted)
scan(){
  call POST /api/v1/security/scan "{\"artifact_id\":\"$1\",\"bypass_dedup\":$2}"
  [ "$CODE" = 200 ] || setup_failed "scan request answered ${CODE}"
  QUEUED="$(jqr '.artifacts_queued' < "$W/out.json")"
  IDS="$(jqr '.scan_result_ids | sort | join(",")' < "$W/out.json")"
}
rows(){ psql_q "SELECT string_agg(id::text, ',' ORDER BY id::text) FROM scan_results WHERE artifact_id = '$1'"; }
count(){ tr ',' '\n' <<<"$1" | grep -c .; }

begin_test "CONTROL: #7663 the first request queues one job that names one row per scanner"
R_SCAN="qg-scan-${SFX}"; mk_repo "$R_SCAN" generic
put_file "$R_SCAN" "$REPO_ID" waiting.bin; A_WAIT="$ART"
put_file "$R_SCAN" "$REPO_ID" running.bin; A_RUN="$ART"
scan "$A_RUN" false; IDS_RUN="$IDS"; Q1="$QUEUED"
scan "$A_WAIT" false; IDS_WAIT="$IDS"
JOB="$(psql_q "SELECT string_agg(p.value, ',' ORDER BY p.value) FROM scan_queue q, jsonb_each_text(q.prepared) p WHERE q.artifact_id = '${A_RUN}' AND q.state = 'pending'")"
if [ "$Q1" = 1 ] && [ "$(count "$IDS_RUN")" -gt 1 ] && [ "$IDS_RUN|$IDS_RUN" = "$(rows "$A_RUN")|$JOB" ]; then pass
else fail "artifacts_queued ${Q1}, ids ${IDS_RUN}, rows $(rows "$A_RUN"), the job names ${JOB}"; fi

begin_test "FIX #7663: a forced request joins the waiting scan and adds no row"
scan "$A_WAIT" true; GOT="$(rows "$A_WAIT")"
if [ "$IDS|$GOT" = "$IDS_WAIT|$IDS_WAIT" ]; then pass
else fail "$(count "$GOT") scan rows after the second request, $(count "$IDS_WAIT") after the first; same ids returned: $([ "$IDS" = "$IDS_WAIT" ] && echo yes || echo no)"; fi

begin_test "FIX #7663: a request made while the scan runs queues nothing and adds no row"
psql_x "UPDATE scan_queue SET state = 'running', claimed_by = 'dtf', claim_token = gen_random_uuid(),
    claim_expires_at = NOW() + interval '1 hour' WHERE artifact_id = '${A_RUN}'" || setup_failed "claim the job"
psql_x "UPDATE scan_results SET status = 'not_applicable', completed_at = NOW() WHERE id = '${IDS_RUN%%,*}'" \
  || setup_failed "settle one scanner"
GOT=""; WANT=""
for forced in false true; do
  scan "$A_RUN" "$forced"
  GOT="${GOT}forced=${forced} queued=${QUEUED} rows=$(count "$(rows "$A_RUN")") same-ids=$([ "$IDS" = "$IDS_RUN" ] && echo yes || echo no); "
  WANT="${WANT}forced=${forced} queued=0 rows=$(count "$IDS_RUN") same-ids=yes; "
done
if [ "$GOT" = "$WANT" ]; then pass; else fail "got ${GOT}expected ${WANT}"; fi

# =============================================================================
# #7664: the metadata score
# =============================================================================
begin_test "CONTROL: #7664 an npm package that declares nothing scores 20"
R_NPM="qg-npm-${SFX}"; mk_repo "$R_NPM" npm; ID_NPM="$REPO_ID"
npm_publish "qgbare${SFX}" '{}'; A_BARE="$ART"
check "$A_BARE"; CHECK_BARE="$CHECK"
if [ "$SCORE" = 20 ]; then pass; else fail "score ${SCORE}" "$(body)"; fi

begin_test "FIX #7664: an npm package with description, license, author and homepage scores 100"
npm_publish "qgfull${SFX}" '{"description":"A demo","license":"MIT","author":{"name":"Sam"},"homepage":"https://example.test"}'
check "$ART"
if [ "$SCORE" = 100 ]; then pass; else fail "score ${SCORE}, expected 100" "$(body)"; fi

begin_test "FIX #7664: a PyPI sdist with summary, license, author and home page scores 100"
R_PYPI="qg-pypi-${SFX}"; mk_repo "$R_PYPI" pypi
P="qgpy${SFX}"; mkdir -p "$W/$P-1.0"
printf 'Metadata-Version: 2.1\nName: %s\nVersion: 1.0\nSummary: A demo\nHome-page: https://example.test\nAuthor: Sam\nLicense: MIT\n' "$P" > "$W/$P-1.0/PKG-INFO"
tar -czf "$W/$P-1.0.tar.gz" -C "$W" "$P-1.0"
CODE="$(curl -s --max-time 60 -o "$W/out.json" -w '%{http_code}' -H "$(format_auth_header)" -F ':action=file_upload' \
  -F protocol_version=1 -F "name=$P" -F version=1.0 -F filetype=sdist -F "content=@$W/$P-1.0.tar.gz" "$BASE/pypi/${R_PYPI}/" || true)"
case "$CODE" in 2??) ;; *) setup_failed "upload of the sdist answered ${CODE}" ;; esac
the_artifact "$REPO_ID" "true"
check "$ART" 1
if [ "$SCORE" = 100 ]; then pass; else fail "score ${SCORE}, expected 100" "$(body)"; fi

# =============================================================================
# #7708: suppressed issues of a check
# =============================================================================
# counts -> "issues/suppressed" of the check in the list, the single and the admin read
counts(){
  local p
  for p in "quality/checks?artifact_id=${A_BARE}" "quality/checks/${CHECK_BARE}" "admin/quality-checks?artifact_id=${A_BARE}"; do
    call GET "/api/v1/$p"
    jqr '(if type == "array" then .[0] else (.items[0]? // .) end) | "\(.issues_count)/\(.suppressed_count)"' < "$W/out.json"
  done | paste -sd' ' -
}
health_issues(){ call GET "/api/v1/quality/health/artifacts/${A_BARE}"; jqr '.total_issues' < "$W/out.json"; }
begin_test "CONTROL: #7708 suppressing an issue lowers the health's count and keeps the check's"
H1="$(health_issues)"
call GET "/api/v1/quality/checks/${CHECK_BARE}/issues"
ISSUE="$(jqr '.[0].id // empty' < "$W/out.json")"
call POST "/api/v1/quality/issues/${ISSUE}/suppress" '{"reason":"dtf 7708"}'; C1="$CODE"
H2="$(health_issues)"; GOT="$(counts)"
if [ "$C1|$H1|$H2" = "200|4|3" ] && [[ "$GOT" == 4/*" "4/*" "4/* ]]; then pass
else fail "suppress ${C1}, health issues ${H1} then ${H2}, check issues/suppressed ${GOT}; expected 200, 4 then 3, 4 in each read"; fi

begin_test "FIX #7708: the three reads of the check say that one issue is suppressed"
if [ "$GOT" = "4/1 4/1 4/1" ]; then pass; else fail "issues/suppressed in the list, the check and the admin list: ${GOT}, expected 4/1 each"; fi

# =============================================================================
# #7685: several enabled gates
# =============================================================================
# gate <name> -> creates an enabled gate for the npm repository, sets GATE
gate(){
  call POST /api/v1/quality/gates "{\"repository_id\":\"${ID_NPM}\",\"name\":\"$1\",\"max_critical_issues\":5}"
  GATE="$(jqr '.id // empty' < "$W/out.json")"
  [ -n "$GATE" ] || setup_failed "create the gate $1 (HTTP ${CODE})"
}
edit(){ call PUT "/api/v1/quality/gates/$1" "$2"; [ "$CODE" = 200 ] || setup_failed "edit a gate (HTTP ${CODE})"; }
applies(){ call POST "/api/v1/quality/gates/evaluate/${A_BARE}"; jqr '.gate_name' < "$W/out.json"; }
begin_test "CONTROL: #7685 a single gate applies, and the older one while the newest is disabled"
gate older; G_OLD="$GATE"; GOT="$(applies)"
gate newest; G_NEW="$GATE"
edit "$G_NEW" '{"is_enabled":false}'; GOT="$GOT $(applies)"
edit "$G_NEW" '{"is_enabled":true}'
if [ "$GOT" = "older older" ]; then pass; else fail "applied: ${GOT}"; fi

begin_test "FIX #7685: the newest gate applies, whichever gate's description was edited last"
GOT="$(applies)"
edit "$G_OLD" '{"description":"edited"}'; GOT="$GOT $(applies)"
edit "$G_NEW" '{"description":"edited"}'; GOT="$GOT $(applies)"
if [ "$GOT" = "newest newest newest" ]; then pass
else fail "applied before an edit, after an edit of the older and of the newest gate: ${GOT}; expected newest every time"; fi

# =============================================================================
# #7705: the range of the limits
# =============================================================================
R_LIM="qg-limits-${SFX}"; mk_repo "$R_LIM" generic; ID_LIM="$REPO_ID"
EDGES='{"min_health_score":100,"min_security_score":0,"min_quality_score":null,"min_metadata_score":100,"max_critical_issues":0,"max_high_issues":0,"max_medium_issues":null}'
limit_gate(){ call POST /api/v1/quality/gates "$(jq -c --arg r "$ID_LIM" '{repository_id:$r,name:"limits"} + .' <<<"$1")"; }
limits(){ call GET "/api/v1/quality/gates/${G_LIM}"; jq -cS --argjson e "$EDGES" '. as $g | $e | with_entries(.value = $g[.key])' "$W/out.json" 2>/dev/null; }
begin_test "CONTROL: #7705 0, 100 and null are stored, and a gate with an old negative limit can be edited"
limit_gate "$EDGES"; G_LIM="$(jqr '.id // empty' < "$W/out.json")"
GOT="$(limits)"
psql_x "UPDATE quality_gates SET max_high_issues = -5 WHERE id = '${G_LIM}'" || setup_failed "store a negative limit"
call PUT "/api/v1/quality/gates/${G_LIM}" '{"description":"edited"}'; C1="$CODE"
call PUT "/api/v1/quality/gates/${G_LIM}" '{"max_high_issues":0}'; C2="$CODE"
if [ "$C1|$C2" = "200|200" ] && [ "$GOT" = "$(jq -cS . <<<"$EDGES")" ]; then pass
else fail "stored ${GOT}, edit ${C1}, repair ${C2}"; fi

begin_test "FIX #7705: a limit outside its range answers 400, names the field and stores nothing"
BAD=""
for limit in min_health_score:101 min_security_score:-1 min_quality_score:101 min_metadata_score:-1 \
  max_critical_issues:-1 max_high_issues:-5 max_medium_issues:-1; do
  f="${limit%%:*}"; json="{\"$f\":${limit#*:}}"
  limit_gate "$json"
  [ "$CODE" = 400 ] && grep -q "$f" "$W/out.json" || BAD="${BAD}create ${limit} ${CODE}, "
  call PUT "/api/v1/quality/gates/${G_LIM}" "$json"
  [ "$CODE" = 400 ] && grep -q "$f" "$W/out.json" || BAD="${BAD}update ${limit} ${CODE}, "
done
N="$(psql_q "SELECT COUNT(*) FROM quality_gates WHERE repository_id = '${ID_LIM}'")"
if [ -z "$BAD" ] && [ "$N" = 1 ] && [ "$(limits)" = "$(jq -cS . <<<"$EDGES")" ]; then pass
else fail "not a 400 naming the field: ${BAD:-none}; gates stored ${N} (expected 1), limits $(limits)"; fi

# =============================================================================
# #7707: the count in the refusal reason
# =============================================================================
# seed_scan <artifact> <scan type>: a completed scan with the same two CVEs
seed_scan(){
  psql_x "WITH s AS (
      INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, findings_count, critical_count,
          high_count, medium_count, low_count, info_count, started_at, completed_at, checksum_sha256)
      SELECT id, repository_id, '$2', 'completed', 2, 0, 2, 0, 0, 0, NOW(), NOW(), checksum_sha256
      FROM artifacts WHERE id = '$1' RETURNING id, artifact_id)
    INSERT INTO scan_findings (scan_result_id, artifact_id, severity, title, cve_id, affected_component, affected_version, source)
    SELECT s.id, s.artifact_id, 'high', '$2: ' || f.cve, f.cve, f.component, '1.0', 'test'
    FROM s, (VALUES ('CVE-2026-0001', 'openssl'), ('CVE-2026-0002', 'zlib')) f(cve, component)" \
    || setup_failed "seed a $2 scan"
}
# reason <artifact> -> the number of findings its policy block states
reason(){
  call GET "/api/v1/admin/holds/policy-blocks?repository_key=${R_POL}"
  jq -r --arg a "$1" '[.items[]? | select(.artifact_id == $a) | .violations[]] | join("; ")' "$W/out.json" 2>/dev/null | sed "s/^Policy '[^']*': //"
}
dl(){ curl -s --max-time 60 -o /dev/null -w '%{http_code}' -H "$(auth_header)" "$BASE/api/v1/repositories/${R_POL}/download/dir/$1" || true; }
begin_test "CONTROL: #7707 two CVEs of one scanner are 2 findings, and both artifacts are refused"
R_POL="qg-policy-${SFX}"; mk_repo "$R_POL" generic
put_file "$R_POL" "$REPO_ID" one.bin; A_ONE="$ART"; seed_scan "$ART" grype
put_file "$R_POL" "$REPO_ID" two.bin; A_TWO="$ART"; seed_scan "$ART" grype; seed_scan "$ART" dependency
call POST /api/v1/security/policies "{\"name\":\"qg-${SFX}\",\"repository_id\":\"${REPO_ID}\",\"max_severity\":\"high\",\"block_unscanned\":false,\"block_on_fail\":false}"
POLICY="$(jqr '.id // empty' < "$W/out.json")"
[ -n "$POLICY" ] || setup_failed "create the scan policy (HTTP ${CODE})"
GOT="$(dl one.bin) $(dl two.bin) $(reason "$A_ONE")"
if [ "$GOT" = "403 403 2 findings at or above high severity" ]; then pass; else fail "downloads and reason: ${GOT}" "$(body)"; fi

begin_test "FIX #7707: the same two CVEs of two scanners are 2 findings"
GOT="$(reason "$A_TWO")"
if [ "$GOT" = "2 findings at or above high severity" ]; then pass; else fail "reason '${GOT}', expected 2 findings" "$(body)"; fi

# =============================================================================
# #7701: Total Scans
# =============================================================================
# totals -> sets DASH and LIST
totals(){
  call GET /api/v1/security/dashboard; DASH="$(jqr '.total_scans' < "$W/out.json")"
  call GET "/api/v1/security/scans?per_page=1"; LIST="$(jqr '.total' < "$W/out.json")"
}
begin_test "CONTROL: #7701 both totals agree, and the list drops the two scans of a deleted artifact"
totals; D1="$DASH"; L1="$LIST"
call DELETE "/api/v1/repositories/${R_POL}/artifacts/dir/two.bin"; C1="$CODE"
totals
if [ "$D1" = "$L1" ] && [ "$LIST" = "$(( L1 - 2 ))" ]; then pass
else fail "before: dashboard ${D1}, list ${L1}; delete ${C1}; list after ${LIST}"; fi

begin_test "FIX #7701: the dashboard's total equals the list's after the delete"
if [ -n "$DASH" ] && [ "$DASH" = "$LIST" ]; then pass; else fail "dashboard ${DASH}, list ${LIST}"; fi

end_suite
