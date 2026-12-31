#!/usr/bin/env bash
# =============================================================================
# tiers/promotion-policy-and-rules/oracle.sh
#   (artifact-keeper#7654, #7691, #7713, #7690, #7692, #7712)
#   A promotion honours a rejection, every enabled scan policy and
#   block_on_fail, warns about an unknown license and low findings, and null
#   removes a promotion rule criterion. See the manifest for the gates.
#
# run.sh exported BASE_URL, DB_CONTAINER, ADMIN_PASS, RUN_ID, DTF_SLOT,
# COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"; : "${DB_CONTAINER:?}"
: "${DTF_SLOT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
set +e

BASE="$BASE_URL"
SFX="${DTF_SLOT}x$(printf '%s' "${RUN_ID##*-}$$" | tr -cd '0-9')"
REL="pp-rel-${SFX}"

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

REPOS=(); POLICIES=(); LICENSE_POLICIES=(); RULES=()
cleanup(){
  local x
  for x in ${RULES[@]+"${RULES[@]}"}; do call DELETE "/api/v1/promotion-rules/${x}"; done
  for x in ${POLICIES[@]+"${POLICIES[@]}"}; do call DELETE "/api/v1/security/policies/${x}"; done
  for x in ${LICENSE_POLICIES[@]+"${LICENSE_POLICIES[@]}"}; do call DELETE "/api/v1/sbom/license-policies/${x}"; done
  for x in ${REPOS[@]+"${REPOS[@]}"}; do call DELETE "/api/v1/repositories/${x}"; done
}

# mk_repo <key> <type> -> sets REPO_ID
mk_repo(){
  create_repo "$1" generic "$2" || setup_failed "create $1"
  REPOS+=("$1")
  REPO_ID="$(psql_q "SELECT id FROM repositories WHERE key = '$1'")"
  [ -n "$REPO_ID" ] || setup_failed "no id for $1"
}
# put_file <repository> <name> <content> -> sets ART
put_file(){
  local c
  c="$(curl -s --max-time 60 -o "$W/out.json" -w '%{http_code}' -X PUT -H "$(auth_header)" \
    -H 'Content-Type: application/octet-stream' --data-binary "$3" \
    "$BASE/api/v1/repositories/$1/artifacts/dir/$2" || true)"
  case "$c" in 2??) ;; *) setup_failed "upload of $2 to $1 answered ${c}" ;; esac
  ART="$(psql_q "SELECT a.id FROM artifacts a JOIN repositories r ON r.id = a.repository_id
    WHERE r.key = '$1' AND a.path = 'dir/$2' AND NOT a.is_deleted")"
  [ -n "$ART" ] || setup_failed "no artifact row for $2 in $1"
}
# seed_scan <artifact> <status> [severity]: a finished scan, with one open finding
seed_scan(){
  psql_x "WITH s AS (
      INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, findings_count,
          critical_count, high_count, medium_count, low_count, info_count,
          started_at, completed_at, checksum_sha256)
      SELECT id, repository_id, 'grype', '$2', $([ -n "${3:-}" ] && echo 1 || echo 0),
          0, $([ "${3:-}" = high ] && echo 1 || echo 0), $([ "${3:-}" = medium ] && echo 1 || echo 0),
          $([ "${3:-}" = low ] && echo 1 || echo 0), 0, NOW(), NOW(), checksum_sha256
      FROM artifacts WHERE id = '$1' RETURNING id, artifact_id)
    INSERT INTO scan_findings (scan_result_id, artifact_id, severity, title, source)
    SELECT id, artifact_id, '${3:-low}', 'dtf seeded', 'test' FROM s WHERE '${3:-}' <> ''" \
    || setup_failed "seed a $2 scan"
}
# seed_sbom <artifact> <SQL text array>
seed_sbom(){
  psql_x "INSERT INTO sbom_documents (artifact_id, repository_id, format, format_version, content, content_hash, licenses)
    SELECT id, repository_id, 'cyclonedx', '1.5', '{}'::jsonb, md5(id::text), $2 FROM artifacts WHERE id = '$1'" \
    || setup_failed "seed an SBOM"
}
# policy <name> <repository id or null> <severity> [block_on_fail] -> sets POLICY
policy(){
  call POST /api/v1/security/policies "$(jq -nc --arg n "pp-$1-${SFX}" --arg r "$2" --arg s "$3" --argjson f "${4:-false}" \
    '{name:$n,repository_id:(if $r == "" then null else $r end),max_severity:$s,block_unscanned:false,block_on_fail:$f}')"
  POLICY="$(jqr '.id // empty' < "$W/out.json")"
  [ -n "$POLICY" ] || setup_failed "create the policy $1 (HTTP ${CODE})"
  POLICIES+=("$POLICY")
}
# rule <name> <source id> <criteria json> -> sets RULE
rule(){
  call POST /api/v1/promotion-rules "$(jq -nc --arg n "pp-$1-${SFX}" --arg s "$2" --arg t "$ID_REL" --argjson c "$3" \
    '{name:$n,source_repo_id:$s,target_repo_id:$t} + $c')"
  RULE="$(jqr '.id // empty' < "$W/out.json")"
  [ -n "$RULE" ] || setup_failed "create the rule $1 (HTTP ${CODE})"
  RULES+=("$RULE")
}
# promote <source> <artifact> [skip_policy_check] -> sets PROMOTED (true, false or
# the HTTP code) and VIOLATED ("rule/severity ..."), answer in $W/out.json
promote(){
  call POST "/api/v1/promotion/repositories/$1/artifacts/$2/promote" \
    "{\"target_repository\":\"${REL}\",\"skip_policy_check\":${3:-false}}"
  if [ "$CODE" = 200 ]; then PROMOTED="$(jqr '.promoted' < "$W/out.json")"; else PROMOTED="HTTP ${CODE}"; fi
  VIOLATED="$(jqr '[.policy_violations[]? | "\(.rule)/\(.severity)"] | join(" ")' < "$W/out.json")"
}
# gate <rule> -> whether that gate passed in the last answer, or "absent"
gate(){ jq -r --arg r "$1" '[.gate_results[]? | select(.rule == $r) | .passed][0] | if . == null then "absent" else tostring end' "$W/out.json" 2>/dev/null; }

# =============================================================================
begin_suite "promotion-policy-and-rules"
auth_admin
add_exit_handler "cleanup"

begin_test "setup: a release repository"
mk_repo "$REL" local; ID_REL="$REPO_ID"
pass

# =============================================================================
# #7654: a rejected artifact
# =============================================================================
begin_test "setup: a staging repository with two rejected artifacts and one that is not"
S="pp-reject-${SFX}"; mk_repo "$S" staging
put_file "$S" single.bin "single ${SFX}"; A_SINGLE="$ART"
put_file "$S" bulk.bin "bulk ${SFX}"; A_BULK="$ART"
put_file "$S" free.bin "free ${SFX}"; A_FREE="$ART"
for a in "$A_SINGLE" "$A_BULK"; do
  call POST "/api/v1/promotion/repositories/${S}/artifacts/${a}/reject" '{"reason":"dtf 7654"}'
  [ "$CODE" = 200 ] || setup_failed "reject answered ${CODE}"
done
pass

begin_test "FIX #7654: a rejected artifact is refused by the single promotion"
promote "$S" "$A_SINGLE"
if [ "$PROMOTED" = false ] && [[ " $VIOLATED" == *" artifact-rejected/"* ]]; then pass
else fail "promoted=${PROMOTED}, violations [${VIOLATED}], expected false with artifact-rejected" "$(body)"; fi

begin_test "FIX #7654: a bulk promotion leaves the rejected artifact out and promotes the other"
call POST "/api/v1/promotion/repositories/${S}/promote" \
  "{\"target_repository\":\"${REL}\",\"artifact_ids\":[\"${A_BULK}\",\"${A_FREE}\"]}"
GOT="${CODE} $(jqr '"\(.promoted)/\(.failed)"' < "$W/out.json")"
IN_REL="$(psql_q "SELECT string_agg(path, ',' ORDER BY path) FROM artifacts WHERE repository_id = '${ID_REL}' AND NOT is_deleted AND path IN ('dir/bulk.bin','dir/free.bin')")"
if [ "$GOT" = "200 1/1" ] && [ "$IN_REL" = dir/free.bin ]; then pass
else fail "HTTP promoted/failed ${GOT}, copies in the release repository: ${IN_REL}; expected 200 1/1 and dir/free.bin" "$(body)"; fi

begin_test "CONTROL: #7654 skip_policy_check and other bytes at the path are promoted"
# Only a repository with versioning takes other bytes at a path (otherwise 409).
psql_x "UPDATE repositories SET versioning_enabled = true WHERE key = '${S}'"
# Paths of their own: on 1.13.8 the ones above are in the release repository.
put_file "$S" skip.bin "skip ${SFX}"; A_SKIP="$ART"
put_file "$S" again.bin "again ${SFX}"; A_AGAIN="$ART"
for a in "$A_SKIP" "$A_AGAIN"; do call POST "/api/v1/promotion/repositories/${S}/artifacts/${a}/reject" '{"reason":"dtf 7654"}'; done
promote "$S" "$A_SKIP" true; P1="$PROMOTED"
put_file "$S" again.bin "other bytes ${SFX}"
promote "$S" "$ART"; P2="$PROMOTED"
if [ "$P1|$P2" = "true|true" ]; then pass; else fail "override promoted=${P1}, other bytes promoted=${P2}" "$(body)"; fi

# =============================================================================
# #7691: every enabled scan policy
# =============================================================================
begin_test "CONTROL: #7691 one policy with max_severity critical lets a high finding through"
S="pp-multi-${SFX}"; mk_repo "$S" staging; ID_MULTI="$REPO_ID"
policy multi-critical "$ID_MULTI" critical; P_CRITICAL="$POLICY"
put_file "$S" one.bin "one ${SFX}"; seed_scan "$ART" completed high
promote "$S" "$ART"
if [ "$PROMOTED" = true ]; then pass; else fail "promoted=${PROMOTED}, violations [${VIOLATED}]" "$(body)"; fi

begin_test "FIX #7691: with a high policy as well the promotion is refused, whichever was saved last"
policy multi-high "$ID_MULTI" high; P_HIGH="$POLICY"
GOT=""
for saved in none high critical; do
  case "$saved" in
    high) call PUT "/api/v1/security/policies/${P_HIGH}" '{"max_severity":"high"}' ;;
    critical) call PUT "/api/v1/security/policies/${P_CRITICAL}" '{"max_severity":"critical"}' ;;
    *) CODE=200 ;;
  esac
  [ "$CODE" = 200 ] || setup_failed "save the ${saved} policy again (HTTP ${CODE})"
  put_file "$S" "saved-${saved}.bin" "saved ${saved} ${SFX}"; seed_scan "$ART" completed high
  promote "$S" "$ART"; GOT="${GOT}${saved}=${PROMOTED} "
done
if [ "$GOT" = "none=false high=false critical=false " ]; then pass
else fail "promoted after saving again: ${GOT}; expected false every time"; fi

begin_test "FIX #7691: a global policy counts next to the repository's own"
S="pp-global-${SFX}"; mk_repo "$S" staging
policy global-own "$REPO_ID" critical
put_file "$S" one.bin "global ${SFX}"; seed_scan "$ART" completed high
policy global-all "" high
promote "$S" "$ART"; GOT="$PROMOTED"; WHY="$VIOLATED"
call DELETE "/api/v1/security/policies/${POLICY}"
if [ "$GOT" = false ] && [[ "$WHY" == *"cve-severity-threshold/high"* ]]; then pass
else fail "promoted=${GOT}, violations [${WHY}], expected false for the global max_severity high"; fi

# =============================================================================
# #7713: block_on_fail
# =============================================================================
begin_test "setup: a staging repository with block_on_fail and an artifact whose scan failed"
S="pp-failed-${SFX}"; mk_repo "$S" staging
put_file "$S" failed.bin "failed ${SFX}"; A_FAILED="$ART"; seed_scan "$ART" failed
put_file "$S" rescanned.bin "rescanned ${SFX}"; A_RESCANNED="$ART"; seed_scan "$ART" failed; seed_scan "$ART" completed
policy on-fail "$REPO_ID" critical true
pass

begin_test "CONTROL: #7713 the download is refused, and a later completed scan lets the promotion through"
DL="$(curl -s --max-time 60 -o "$W/dl" -w '%{http_code}' -H "$(auth_header)" "$BASE/api/v1/repositories/${S}/download/dir/failed.bin" || true)"
promote "$S" "$A_RESCANNED"
if [ "$DL" = 403 ] && [ "$PROMOTED" = true ]; then pass
else fail "download ${DL}, rescanned artifact promoted=${PROMOTED}, expected 403 and true" "$(body)"; fi

begin_test "FIX #7713: the artifact whose scan failed is refused"
promote "$S" "$A_FAILED"
if [ "$PROMOTED" = false ] && [[ "$VIOLATED" == *"block-on-fail/high"* ]]; then pass
else fail "promoted=${PROMOTED}, violations [${VIOLATED}], expected false with block-on-fail" "$(body)"; fi

# =============================================================================
# #7712: low findings (warned about, not refused)
# =============================================================================
begin_test "CONTROL: #7712 a medium finding under max_severity medium is promoted with a warning"
S="pp-medium-${SFX}"; mk_repo "$S" staging
policy medium "$REPO_ID" medium
put_file "$S" medium.bin "medium ${SFX}"; seed_scan "$ART" completed medium
promote "$S" "$ART"
if [ "$PROMOTED|$VIOLATED|$(gate cve-severity-threshold)" = "true|cve-severity-threshold/medium|false" ]; then pass
else fail "promoted=${PROMOTED}, violations [${VIOLATED}], gate passed=$(gate cve-severity-threshold)" "$(body)"; fi

begin_test "FIX #7712: a low finding under max_severity low is promoted with a warning"
S="pp-low-${SFX}"; mk_repo "$S" staging
policy low "$REPO_ID" low
put_file "$S" low.bin "low ${SFX}"; seed_scan "$ART" completed low
promote "$S" "$ART"
if [ "$PROMOTED|$VIOLATED|$(gate cve-severity-threshold)" = "true|cve-severity-threshold/low|false" ]; then pass
else fail "promoted=${PROMOTED}, violations [${VIOLATED}], gate passed=$(gate cve-severity-threshold); expected true, cve-severity-threshold/low, false" "$(body)"; fi

# =============================================================================
# #7692: no known license (warned about, not refused)
# =============================================================================
begin_test "setup: a license policy that blocks and allows only MIT, a rule that allows only MIT"
S_POL="pp-licpol-${SFX}"; mk_repo "$S_POL" staging
call POST /api/v1/sbom/license-policies "$(jq -nc --arg r "$REPO_ID" --arg n "pp-lic-${SFX}" \
  '{repository_id:$r,name:$n,allowed_licenses:["MIT"],denied_licenses:["GPL-3.0-only"],allow_unknown:false,action:"block"}')"
LP="$(jqr '.id // empty' < "$W/out.json")"
[ -n "$LP" ] || setup_failed "create the license policy (HTTP ${CODE})"
LICENSE_POLICIES+=("$LP")
S_RULE="pp-licrule-${SFX}"; mk_repo "$S_RULE" staging
rule license "$REPO_ID" '{"allowed_licenses":["MIT"]}'; R_LIC="$RULE"
pass

begin_test "CONTROL: #7692 a license outside the list is refused by the policy and by the rule"
put_file "$S_POL" gpl.bin "gpl ${SFX}"; seed_sbom "$ART" "ARRAY['GPL-3.0-only']"
promote "$S_POL" "$ART"; P1="$PROMOTED"
put_file "$S_RULE" gpl-rule.bin "gpl rule ${SFX}"; seed_sbom "$ART" "ARRAY['GPL-3.0-only']"
promote "$S_RULE" "$ART"; P2="$PROMOTED"
if [ "$P1|$P2" = "false|false" ]; then pass; else fail "promoted=${P1} under the policy, ${P2} under the rule" "$(body)"; fi

begin_test "FIX #7692: without a known license the policy warns and the promotion goes through"
GOT=""
put_file "$S_POL" empty.bin "empty ${SFX}"; seed_sbom "$ART" "'{}'"
promote "$S_POL" "$ART"; GOT="${PROMOTED}|${VIOLATED}|$(gate license-compliance)"
put_file "$S_POL" nosbom.bin "nosbom ${SFX}"
promote "$S_POL" "$ART"; GOT="${GOT} ${PROMOTED}|${VIOLATED}|$(gate license-compliance)"
WANT="true|license-compliance/medium|false"
if [ "$GOT" = "${WANT} ${WANT}" ]; then pass
else fail "promoted|violations|gate passed, SBOM without a license then no SBOM: '${GOT}'; expected '${WANT}' twice" "$(body)"; fi

begin_test "FIX #7692: without a known license the rule warns, in the dry run too, and the promotion goes through"
put_file "$S_RULE" unknown.bin "unknown ${SFX}"
call POST "/api/v1/promotion-rules/${R_LIC}/evaluate"
DRY="$(jq -r --arg a "$ART" '[.results[]? | select(.artifact_id == $a) | "\(.passed)/\(.warnings | length)"][0] // "absent"' "$W/out.json" 2>/dev/null)"
promote "$S_RULE" "$ART"
if [ "$PROMOTED|$VIOLATED|$DRY" = "true|pp-license-${SFX}/medium|true/1" ]; then pass
else fail "promoted=${PROMOTED}, violations [${VIOLATED}], dry run passed/warnings ${DRY}; expected true, pp-license-${SFX}/medium, true/1" "$(body)"; fi

# =============================================================================
# #7690: removing a rule criterion
# =============================================================================
CRITERIA='{"max_cve_severity":"high","allowed_licenses":["MIT"],"min_staging_hours":48,"max_artifact_age_days":30,"min_health_score":70}'
NULLS="$(jq -nc --argjson c "$CRITERIA" '$c | map_values(null)')"
# criteria -> the rule's stored criteria as sorted JSON
criteria(){
  call GET "/api/v1/promotion-rules/${R_CRIT}"
  jq -cS --argjson c "$CRITERIA" '. as $r | $c | with_entries(.value = $r[.key])' "$W/out.json" 2>/dev/null
}
begin_test "CONTROL: #7690 a rule keeps the criteria a PUT leaves out and refuses for them"
S="pp-criteria-${SFX}"; mk_repo "$S" staging
put_file "$S" new.bin "new ${SFX}"; A_NEW="$ART"
rule criteria "$REPO_ID" "$CRITERIA"; R_CRIT="$RULE"
call PUT "/api/v1/promotion-rules/${R_CRIT}" '{"is_enabled":true}'; C1="$CODE"
KEPT="$(criteria)"
promote "$S" "$A_NEW"
if [ "$C1|$PROMOTED" = "200|false" ] && [ "$KEPT" = "$(jq -cS . <<<"$CRITERIA")" ]; then pass
else fail "PUT ${C1}, promoted=${PROMOTED}, criteria ${KEPT}"; fi

begin_test "FIX #7690: null removes every criterion, and the rule no longer refuses the artifact"
call PUT "/api/v1/promotion-rules/${R_CRIT}" "$NULLS"; C1="$CODE"
GOT="$(criteria)"
promote "$S" "$A_NEW"
if [ "$C1|$PROMOTED" = "200|true" ] && [ "$GOT" = "$(jq -cS . <<<"$NULLS")" ]; then pass
else fail "PUT ${C1}, promoted=${PROMOTED}, criteria ${GOT}, expected 200, true and all null"; fi

end_suite
