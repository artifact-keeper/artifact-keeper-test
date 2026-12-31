#!/usr/bin/env bash
# =============================================================================
# tiers/chunked-uploads-and-admin-edits/oracle.sh
#   (artifact-keeper#7653, #7684, #7665, #7681)
#   A chunked upload records a revision and all three checksums, a curation
#   rule can be created disabled, and null removes a quality gate threshold.
#   See the manifest for the gates.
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
R_VER="cu7653-${SFX}"      # generic, versioned
R_PLAIN="cu7684-${SFX}"    # generic, not versioned
R_SUM="${R_VER}-sum"
R_CUR="cu7665-${SFX}"      # rpm, holds the curation packages

setup_workdir
W="$WORK_DIR"

jqr(){ jq -r "$1" 2>/dev/null || true; }
body(){ head -c 400 "$W/out.json" 2>/dev/null; }
sha_of(){ sha256sum "$1" | cut -d' ' -f1; }
psql_q(){ docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tAc "$1" 2>/dev/null | tr -d '[:space:]' || true; }
psql_x(){ docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -v ON_ERROR_STOP=1 -tAc "$1" >/dev/null 2>&1; }

# call <method> <path> [json body] -> sets CODE, body in $W/out.json
call(){
  local args=(-s --max-time 60 -o "$W/out.json" -w '%{http_code}' -X "$1" -H "$(auth_header)")
  : > "$W/out.json"
  [ $# -ge 3 ] && args+=(-H 'Content-Type: application/json' -d "$3")
  CODE="$(curl "${args[@]}" "$BASE$2" || true)"
}

# put_whole <repository> <path> <file>: one request with the whole body
put_whole(){
  CODE="$(curl -s --max-time 60 -o "$W/out.json" -w '%{http_code}' -X PUT -H "$(auth_header)" \
    -H 'Content-Type: application/octet-stream' --data-binary "@$3" \
    "$BASE/api/v1/repositories/$1/artifacts/$2" || true)"
  case "$CODE" in 2??) return 0 ;; *) UP_ERR="PUT $2 HTTP ${CODE} $(body)"; return 1 ;; esac
}
# put_chunked <repository> <path> <file>: an upload session with one chunk
put_chunked(){
  local size sid
  size="$(wc -c < "$3" | tr -d ' ')"
  call POST /api/v1/uploads "$(jq -nc --arg r "$1" --arg p "$2" --arg c "$(sha_of "$3")" --argjson s "$size" \
    '{repository_key:$r,artifact_path:$p,total_size:$s,checksum_sha256:$c}')"
  sid="$(jqr '.session_id // empty' < "$W/out.json")"
  [ -n "$sid" ] || { UP_ERR="open session HTTP ${CODE} $(body)"; return 1; }
  CODE="$(curl -s --max-time 60 -o "$W/out.json" -w '%{http_code}' -X PATCH -H "$(auth_header)" \
    -H 'Content-Type: application/octet-stream' -H "Content-Range: bytes 0-$((size - 1))/${size}" \
    --data-binary "@$3" "$BASE/api/v1/uploads/${sid}" || true)"
  case "$CODE" in 2??) ;; *) UP_ERR="chunk HTTP ${CODE} $(body)"; return 1 ;; esac
  call PUT "/api/v1/uploads/${sid}/complete"
  case "$CODE" in 2??) return 0 ;; *) UP_ERR="complete HTTP ${CODE} $(body)"; return 1 ;; esac
}
# revisions <path> -> "<revision>:<sha256> ..." newest first, or the HTTP code
revisions(){
  call GET "/api/v1/repositories/${R_VER}/versions/$1"
  if [ "$CODE" = 200 ]; then jqr '[.items[] | "\(.revision):\(.checksum_sha256)"] | join(" ")' < "$W/out.json"
  else echo "HTTP ${CODE}"; fi
}
# revision_sha <path> <revision> -> SHA-256 of the served bytes, or the HTTP code
revision_sha(){
  local c
  c="$(curl -s --max-time 60 -o "$W/rev.bin" -w '%{http_code}' -H "$(auth_header)" \
    "$BASE/api/v1/repositories/${R_VER}/download/$1?version=$2" || true)"
  if [ "$c" = 200 ]; then sha_of "$W/rev.bin"; else echo "HTTP ${c}"; fi
}
# found <algorithm> <checksum> -> paths in R_SUM with that checksum
found(){
  call GET "/api/v1/search/checksum?algorithm=$1&checksum=$2"
  if [ "$CODE" = 200 ]; then
    jq -r --arg k "$R_SUM" '[.artifacts[] | select(.repository_key == $k) | .path] | sort | join(",")' "$W/out.json"
  else echo "HTTP ${CODE}"; fi
}

GATE=""
RULES=()
cleanup(){
  local r
  [ -n "$GATE" ] && call DELETE "/api/v1/quality/gates/${GATE}"
  for r in ${RULES[@]+"${RULES[@]}"}; do call DELETE "/api/v1/curation/rules/${r}"; done
  for r in "$R_VER" "$R_PLAIN" "$R_SUM" "$R_CUR"; do call DELETE "/api/v1/repositories/${r}"; done
}
setup_failed(){ infra_fail "setup failed: $1" "$(body)"; end_suite; exit 1; }

# =============================================================================
begin_suite "chunked-uploads-and-admin-edits"
auth_admin
add_exit_handler "cleanup"

begin_test "setup: a versioned and a plain generic repository, an rpm repository, payloads"
call POST /api/v1/repositories "$(jq -nc --arg k "$R_VER" \
  '{key:$k,name:$k,format:"generic",repo_type:"local",versioning_enabled:true}')"
[ "$(psql_q "SELECT versioning_enabled FROM repositories WHERE key = '${R_VER}'")" = t ] || setup_failed "create ${R_VER} with versioning (HTTP ${CODE})"
create_local_repo "$R_PLAIN" generic || setup_failed "create ${R_PLAIN}"
create_local_repo "$R_CUR" rpm || setup_failed "create ${R_CUR}"
ID_CUR="$(psql_q "SELECT id FROM repositories WHERE key = '${R_CUR}'")"
for f in one two three four five whole-1 whole-2 kept trash; do head -c 4096 /dev/urandom > "$W/$f"; done
pass

# =============================================================================
# #7653: revisions
# =============================================================================
begin_test "CONTROL: #7653 two whole-body uploads of a path are revisions 1 and 2"
if put_whole "$R_VER" dir/mix.bin "$W/whole-1" && put_whole "$R_VER" dir/mix.bin "$W/whole-2"; then
  GOT="$(revisions dir/mix.bin)"
  if [ "$GOT" = "2:$(sha_of "$W/whole-2") 1:$(sha_of "$W/whole-1")" ]; then pass; else fail "revisions: ${GOT}"; fi
else fail "$UP_ERR"; fi

begin_test "FIX #7653: a chunked upload after them is revision 3"
if put_chunked "$R_VER" dir/mix.bin "$W/three"; then
  GOT="$(revisions dir/mix.bin)"
  if [ "$GOT" = "3:$(sha_of "$W/three") 2:$(sha_of "$W/whole-2") 1:$(sha_of "$W/whole-1")" ]; then pass
  else fail "revisions: ${GOT}"; fi
else fail "$UP_ERR"; fi

begin_test "FIX #7653: two chunked uploads of a path are revisions 1 and 2, and revision 1 downloads"
if put_chunked "$R_VER" dir/big.bin "$W/one" && put_chunked "$R_VER" dir/big.bin "$W/two"; then
  GOT="$(revisions dir/big.bin)"; FIRST="$(revision_sha dir/big.bin 1)"
  if [ "$GOT" = "2:$(sha_of "$W/two") 1:$(sha_of "$W/one")" ] && [ "$FIRST" = "$(sha_of "$W/one")" ]; then pass
  else fail "revisions: ${GOT}; revision 1 serves ${FIRST}, uploaded $(sha_of "$W/one")"; fi
else fail "$UP_ERR"; fi

begin_test "FIX #7653: a revision keeps its bytes when the file is deleted and storage GC runs"
# trash.bin has no revision: its row disappearing shows that the GC ran.
ERR=""
put_whole "$R_VER" dir/kept.bin "$W/kept" || ERR="$UP_ERR"
put_whole "$R_PLAIN" dir/trash.bin "$W/trash" || ERR="${ERR} ${UP_ERR}"
BEFORE="$(revision_sha dir/kept.bin 1)"
[ "$BEFORE" = "$(sha_of "$W/kept")" ] || ERR="${ERR} revision 1 serves ${BEFORE} before the delete"
for f in "${R_VER}/artifacts/dir/kept.bin" "${R_PLAIN}/artifacts/dir/trash.bin"; do
  call DELETE "/api/v1/repositories/${f}"
  case "$CODE" in 2??) ;; *) ERR="${ERR} DELETE ${f} HTTP ${CODE}" ;; esac
done
call POST /api/v1/admin/storage-gc '{"dry_run":false}'
[ "$CODE" = 200 ] || ERR="${ERR} storage-gc HTTP ${CODE}"
TRASH_LEFT="$(psql_q "SELECT count(*) FROM artifacts a JOIN repositories r ON r.id = a.repository_id
  WHERE r.key = '${R_PLAIN}' AND a.path = 'dir/trash.bin'")"
[ "$TRASH_LEFT" = 0 ] || ERR="${ERR} the GC did not reclaim the deleted file without a revision"
AFTER="$(revision_sha dir/kept.bin 1)"
if [ -n "$ERR" ]; then fail "precondition:${ERR}"
elif [ "$AFTER" = "$(sha_of "$W/kept")" ]; then pass
else fail "revision 1 serves ${AFTER} after the GC"; fi

# =============================================================================
# #7684: SHA-1 and MD5 of a chunked upload
# =============================================================================
sha1_of(){ sha1sum "$1" | cut -d' ' -f1; }
md5_of(){ md5sum "$1" | cut -d' ' -f1; }

begin_test "setup: demo.bin uploaded whole, then replaced in chunks, and new.bin uploaded in chunks"
# Only a repository with versioning takes other bytes at a path (otherwise 409).
call POST /api/v1/repositories "$(jq -nc --arg k "$R_SUM" \
  '{key:$k,name:$k,format:"generic",repo_type:"local",versioning_enabled:true}')"
case "$CODE" in 2??) ;; *) setup_failed "create ${R_SUM} HTTP ${CODE}" ;; esac
put_whole "$R_SUM" dir/demo.bin "$W/four" || setup_failed "$UP_ERR"
WHOLE_SHA1="$(found sha1 "$(sha1_of "$W/four")")"
put_chunked "$R_SUM" dir/demo.bin "$W/five" || setup_failed "$UP_ERR"
put_chunked "$R_SUM" dir/new.bin "$W/one" || setup_failed "$UP_ERR"
pass

begin_test "CONTROL: #7684 a whole-body upload is found by SHA-1, a chunked one by SHA-256"
S256="$(found sha256 "$(sha_of "$W/one")")"
if [ "$WHOLE_SHA1" = dir/demo.bin ] && [ "$S256" = dir/new.bin ]; then pass
else fail "whole-body by SHA-1: '${WHOLE_SHA1}', chunked by SHA-256: '${S256}'"; fi

begin_test "FIX #7684: a chunked upload is found by its SHA-1 and MD5"
S1="$(found sha1 "$(sha1_of "$W/one")")"; M5="$(found md5 "$(md5_of "$W/one")")"
if [ "$S1" = dir/new.bin ] && [ "$M5" = dir/new.bin ]; then pass
else fail "by SHA-1: '${S1}', by MD5: '${M5}', expected dir/new.bin for both"; fi

begin_test "FIX #7684: a chunked upload over a file takes its own SHA-1 and MD5, not the old ones"
OLD="$(found sha1 "$(sha1_of "$W/four")")|$(found md5 "$(md5_of "$W/four")")"
NEW="$(found sha1 "$(sha1_of "$W/five")")|$(found md5 "$(md5_of "$W/five")")"
if [ "$OLD" = "|" ] && [ "$NEW" = "dir/demo.bin|dir/demo.bin" ]; then pass
else fail "SHA-1|MD5 of the replaced file find '${OLD}' (expected nothing), of the new one '${NEW}'"; fi

# =============================================================================
# #7665: a curation rule created disabled
# =============================================================================
# mk_rule <pattern> <extra json> -> sets RULE, answer in $W/out.json
mk_rule(){
  call POST /api/v1/curation/rules "$(jq -nc --arg s "$ID_CUR" --arg p "$1" --argjson x "$2" \
    '{staging_repo_id:$s,package_pattern:$p,action:"block",reason:"dtf 7665"} + $x')"
  RULE="$(jqr '.id // empty' < "$W/out.json")"
  [ -n "$RULE" ] && RULES+=("$RULE")
}
begin_test "setup: a block rule created with enabled false, one without the field, a matching package each"
mk_rule 'dtfoff*' '{"enabled":false}'; RULE_OFF="$RULE"
[ -n "$RULE_OFF" ] || setup_failed "create the disabled rule (HTTP ${CODE})"
OFF_ANSWER="$(jqr '.enabled' < "$W/out.json")"
mk_rule 'dtfon*' '{}'; RULE_ON="$RULE"
[ -n "$RULE_ON" ] || setup_failed "create the default rule (HTTP ${CODE})"
ON_ANSWER="$(jqr '.enabled' < "$W/out.json")"
for p in dtfoff-pkg dtfon-pkg; do
  psql_x "INSERT INTO curation_packages (staging_repo_id, remote_repo_id, format, package_name, version, upstream_path, status)
    VALUES ('${ID_CUR}', '${ID_CUR}', 'rpm', '${p}', '1.0', '/${p}', 'pending')" || setup_failed "insert the package ${p}"
done
call POST /api/v1/curation/packages/re-evaluate "$(jq -nc --arg s "$ID_CUR" '{staging_repo_id:$s,default_action:"allow"}')"
[ "$CODE" = 200 ] || setup_failed "re-evaluate answered ${CODE}"
pkg_status(){ psql_q "SELECT status FROM curation_packages WHERE staging_repo_id = '${ID_CUR}' AND package_name = '$1'"; }
rule_enabled(){ call GET "/api/v1/curation/rules/$1"; jqr '.enabled' < "$W/out.json"; }
pass

begin_test "CONTROL: #7665 a rule created without enabled is enabled and blocks its package"
GOT="${ON_ANSWER}|$(rule_enabled "$RULE_ON")|$(pkg_status dtfon-pkg)"
if [ "$GOT" = "true|true|blocked" ]; then pass; else fail "answer|stored|package is '${GOT}', expected 'true|true|blocked'"; fi

begin_test "FIX #7665: a rule created with enabled false is stored disabled and does not block"
GOT="${OFF_ANSWER}|$(rule_enabled "$RULE_OFF")|$(pkg_status dtfoff-pkg)"
if [ "$GOT" = "false|false|approved" ]; then pass; else fail "answer|stored|package is '${GOT}', expected 'false|false|approved'"; fi

# =============================================================================
# #7681: removing a quality gate threshold
# =============================================================================
LIMITS='{"description":"limits","min_health_score":80,"min_security_score":70,"min_quality_score":60,"min_metadata_score":50,"max_critical_issues":0,"max_high_issues":3,"max_medium_issues":9}'
CHANGED='{"description":"changed","min_health_score":81,"min_security_score":71,"min_quality_score":61,"min_metadata_score":51,"max_critical_issues":1,"max_high_issues":4,"max_medium_issues":10}'
NULLS="$(jq -nc --argjson l "$LIMITS" '$l | map_values(null)')"
# gate_limits -> the stored description and thresholds, as sorted JSON
gate_limits(){
  call GET "/api/v1/quality/gates/${GATE}"
  jq -cS --argjson l "$LIMITS" '. as $g | $l | with_entries(.value = $g[.key])' "$W/out.json" 2>/dev/null
}
sorted(){ jq -cS . <<<"$1"; }

begin_test "setup: a quality gate with a description and all seven thresholds"
call POST /api/v1/quality/gates "$(jq -nc --arg r "$ID_CUR" --arg n "cu7681-${SFX}" --argjson l "$LIMITS" \
  '{repository_id:$r,name:$n,action:"warn"} + $l')"
GATE="$(jqr '.id // empty' < "$W/out.json")"
[ -n "$GATE" ] || setup_failed "create the gate (HTTP ${CODE})"
[ "$(gate_limits)" = "$(sorted "$LIMITS")" ] || setup_failed "the gate reads $(gate_limits)"
pass

begin_test "CONTROL: #7681 a PUT keeps the fields it leaves out and stores the values it sends"
call PUT "/api/v1/quality/gates/${GATE}" '{"is_enabled":true}'; C1="$CODE"
KEPT="$(gate_limits)"
call PUT "/api/v1/quality/gates/${GATE}" "$CHANGED"; C2="$CODE"
SET="$(gate_limits)"
if [ "$C1|$C2" = "200|200" ] && [ "$KEPT" = "$(sorted "$LIMITS")" ] && [ "$SET" = "$(sorted "$CHANGED")" ]; then pass
else fail "PUT ${C1}, ${C2}" "left out: ${KEPT}
sent: ${SET}"; fi

begin_test "FIX #7681: null removes the description and every threshold"
call PUT "/api/v1/quality/gates/${GATE}" "$NULLS"; C1="$CODE"
GOT="$(gate_limits)"
if [ "$C1" = 200 ] && [ "$GOT" = "$(sorted "$NULLS")" ]; then pass
else fail "PUT ${C1}, the gate still holds values" "$GOT"; fi

end_suite
