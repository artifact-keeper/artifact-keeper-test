#!/usr/bin/env bash
# =============================================================================
# tiers/gradle-delete-stored-metadata/oracle.sh: a lifecycle sweep and a REST
# delete in a Gradle repository drop the stored maven-metadata.xml, as they do
# in a Maven repository (artifact-keeper#6333). See the manifest.
#
# run.sh exports BASE_URL, DB_CONTAINER, ADMIN_PASS, DTF_SLOT, RUN_ID,
# COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${DB_CONTAINER:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"
: "${DTF_SLOT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
# common.sh turns on errexit; every probe here records its outcome instead.
set +e

BASE="$BASE_URL"
SFX="${DTF_SLOT}-${RUN_ID##*-}-$$"
SFX="${SFX//[^a-zA-Z0-9]/}"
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

req(){
  local m="$1" p="$2" d="${3:-}"
  local -a ca=(-s -o "${W}/body" -w '%{http_code}' --max-time 60 -X "$m" -H "Authorization: Bearer ${TOK}")
  [ -n "$d" ] && ca+=(-H 'Content-Type: application/json' --data-binary "$d")
  : >"${W}/body"
  CODE="$(curl "${ca[@]}" "${BASE}${p}" 2>/dev/null)"; [ -n "$CODE" ] || CODE=000
  BODY="$(cat "${W}/body" 2>/dev/null || true)"
}
is_2xx(){ case "$1" in 2??) return 0;; *) return 1;; esac; }
put_bytes(){ # <path> <body> -> CODE
  CODE="$(curl -s -o /dev/null -w '%{http_code}' --max-time 60 -X PUT -H "Authorization: Bearer ${TOK}" \
    --data-binary "$2" "${BASE}$1")"
}
get_body(){ curl -s --max-time 30 -H "Authorization: Bearer ${TOK}" "${BASE}$1"; }
mkrepo(){ # <key> <format> -> id
  req POST /api/v1/repositories "$(jq -nc --arg k "$1" --arg f "$2" \
    '{key:$k,name:$k,format:$f,repo_type:"local",is_public:true}')"
  jqr '.id // empty' <<<"$BODY"
}

GP="com/example/gdm${SFX}"; GID="com.example.gdm${SFX}"; A="demo"
pom(){ printf '<project><modelVersion>4.0.0</modelVersion><groupId>%s</groupId><artifactId>%s</artifactId><version>%s</version></project>' "$GID" "$A" "$1"; }
ga_doc(){ # <version>...: a stored GA document listing them, the last as release
  local vs="" v last=""
  for v in "$@"; do vs="${vs}<version>${v}</version>"; last="$v"; done
  printf '<?xml version="1.0" encoding="UTF-8"?>\n<metadata><groupId>%s</groupId><artifactId>%s</artifactId><versioning><latest>%s</latest><release>%s</release><versions>%s</versions><lastUpdated>20260101120000</lastUpdated></versioning></metadata>' "$GID" "$A" "$last" "$last" "$vs"
}
listed(){ # <document> -> the versions it lists, space-separated
  grep -o '<version>[^<]*</version>' <<<"$1" | sed 's/<[^>]*>//g' | tr '\n' ' ' | sed 's/ $//'
}

# flow <key> <id>: sets <PFX>_* for one repository
flow(){
  local k="$1" id="$2" p="$3" v errs="" pid
  for v in 1.0.0 2.0.0 3.0.0; do
    put_bytes "/maven/${k}/${GP}/${A}/${v}/${A}-${v}.pom" "$(pom "$v")"; [ "$CODE" = 201 ] || errs="${errs} ${v}.pom=${CODE}"
    put_bytes "/maven/${k}/${GP}/${A}/${v}/${A}-${v}.jar" "jar-${v}"; [ "$CODE" = 201 ] || errs="${errs} ${v}.jar=${CODE}"
  done
  put_bytes "/maven/${k}/${GP}/${A}/maven-metadata.xml" "$(ga_doc 1.0.0 2.0.0 3.0.0)"; [ "$CODE" = 201 ] || errs="${errs} doc=${CODE}"
  printf -v "${p}_BEFORE" '%s' "$(listed "$(get_body "/maven/${k}/${GP}/${A}/maven-metadata.xml")")"
  printf -v "${p}_AGED" '%s' "$(psql_q "WITH u AS (UPDATE artifacts SET created_at = NOW() - INTERVAL '60 days' WHERE repository_id = '${id}' AND path LIKE '${GP}/${A}/2.0.0/%' AND is_deleted = false RETURNING 1) SELECT count(*) FROM u")"
  req POST /api/v1/admin/lifecycle "$(jq -nc --arg n "gdm-${p}-${SFX}" --arg r "$id" \
    '{name:$n,policy_type:"max_age_days",config:{days:30},repository_ids:[$r],enabled:true}')"
  pid="$(jqr '.id // empty' <<<"$BODY")"
  req POST "/api/v1/admin/lifecycle/${pid}/execute"
  printf -v "${p}_EX" '%s' "$CODE"; printf -v "${p}_REMOVED" '%s' "$(jqr '.artifacts_removed // empty' <<<"$BODY")"
  req DELETE "/api/v1/admin/lifecycle/${pid}"
  printf -v "${p}_SWEPT" '%s' "$(listed "$(get_body "/maven/${k}/${GP}/${A}/maven-metadata.xml")")"
  # The client publishes the document again (here: as it stood after the sweep), then 3.0.0 goes by REST.
  put_bytes "/maven/${k}/${GP}/${A}/maven-metadata.xml" "$(ga_doc 1.0.0 3.0.0)"; [ "$CODE" = 201 ] || errs="${errs} doc2=${CODE}"
  printf -v "${p}_REPUT" '%s' "$(listed "$(get_body "/maven/${k}/${GP}/${A}/maven-metadata.xml")")"
  local d1 d2
  d1="$(curl -s -o /dev/null -w '%{http_code}' -X DELETE -H "Authorization: Bearer ${TOK}" "${BASE}/api/v1/repositories/${k}/artifacts/${GP}/${A}/3.0.0/${A}-3.0.0.jar")"
  d2="$(curl -s -o /dev/null -w '%{http_code}' -X DELETE -H "Authorization: Bearer ${TOK}" "${BASE}/api/v1/repositories/${k}/artifacts/${GP}/${A}/3.0.0/${A}-3.0.0.pom")"
  printf -v "${p}_DEL" '%s' "${d1} ${d2}"
  printf -v "${p}_DELETED" '%s' "$(listed "$(get_body "/maven/${k}/${GP}/${A}/maven-metadata.xml")")"
  printf -v "${p}_ERR" '%s' "$errs"
}

begin_suite "gradle-delete-stored-metadata"

begin_test "setup: admin login, a Gradle and a Maven repository, the fixture"
TOK="$(curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"${ADMIN_PASS}\"}" | jqr '.access_token // .token // empty')"
[ -n "$TOK" ] || { infra_fail "admin login failed at $BASE"; end_suite; exit 1; }
GR="gdmg${SFX}"; MV="gdmm${SFX}"
GR_ID="$(mkrepo "$GR" gradle)"; MV_ID="$(mkrepo "$MV" maven)"
echo "-- gradle ${GR_ID:-?} maven ${MV_ID:-?}"
if [ -z "$GR_ID" ] || [ -z "$MV_ID" ]; then infra_fail "repository setup failed"; end_suite; exit 1; fi
flow "$GR" "$GR_ID" G
flow "$MV" "$MV_ID" M
note "upload errors: gradle [${G_ERR:-none}] maven [${M_ERR:-none}]"
if [ -n "$G_ERR$M_ERR" ]; then infra_fail "fixture upload failed: ${G_ERR} ${M_ERR}"; end_suite; exit 1; fi
pass

begin_test "CONTROL: the stored documents are served, and each sweep removes exactly the aged 2.0.0 (pom + jar)"
reset_case
note "gradle: before [${G_BEFORE}] aged ${G_AGED} execute ${G_EX} removed ${G_REMOVED}; re-uploaded [${G_REPUT}]"
note "maven:  before [${M_BEFORE}] aged ${M_AGED} execute ${M_EX} removed ${M_REMOVED}; re-uploaded [${M_REPUT}]"
for p in G M; do
  b="${p}_BEFORE"; a="${p}_AGED"; e="${p}_EX"; r="${p}_REMOVED"; u="${p}_REPUT"
  [ "${!b}" = "1.0.0 2.0.0 3.0.0" ] || fail_g "${p}: the stored document before the sweep lists [${!b}]"
  [ "${!a}" = 2 ] || fail_g "${p}: aging touched ${!a} rows, want 2"
  { is_2xx "${!e}" && [ "${!r}" = 2 ]; } || fail_g "${p}: the sweep answered ${!e}, removed '${!r}' (want 2)"
  [ "${!u}" = "1.0.0 3.0.0" ] || fail_g "${p}: the re-uploaded document lists [${!u}]"
done
finish_case "the fixture or sweep is not as expected"

begin_test "CONTROL: in the Maven repository the sweep and the REST delete each drop the stored document"
reset_case
note "maven: after the sweep [${M_SWEPT}]; REST DELETE ${M_DEL}; after the delete [${M_DELETED}]"
[ "$M_SWEPT" = "1.0.0 3.0.0" ] || fail_g "maven: after the sweep the document lists [${M_SWEPT}], want [1.0.0 3.0.0]"
[ "$M_DEL" = "200 200" ] || [ "$M_DEL" = "204 204" ] || fail_g "maven: REST DELETE answered ${M_DEL}"
[ "$M_DELETED" = "1.0.0" ] || fail_g "maven: after the delete the document lists [${M_DELETED}], want [1.0.0]"
finish_case "the Maven baseline is not as expected"

begin_test "FIX #6333: after a lifecycle sweep of the Gradle repository, maven-metadata.xml no longer lists the swept 2.0.0"
reset_case
note "gradle: after the sweep [${G_SWEPT}]"
[ "$G_SWEPT" = "1.0.0 3.0.0" ] || fail_g "after the sweep the document lists [${G_SWEPT}], want [1.0.0 3.0.0] (the stored document was not dropped)"
finish_case "a sweep of a Gradle repository leaves the stored maven-metadata.xml advertising a removed version"

begin_test "FIX #6333: after a REST delete in the Gradle repository, maven-metadata.xml no longer lists the deleted 3.0.0"
reset_case
note "gradle: REST DELETE ${G_DEL}; after the delete [${G_DELETED}]"
[ "$G_DEL" = "200 200" ] || [ "$G_DEL" = "204 204" ] || fail_g "REST DELETE answered ${G_DEL}"
[ "$G_DELETED" = "1.0.0" ] || fail_g "after the delete the document lists [${G_DELETED}], want [1.0.0] (the stored document was not dropped)"
finish_case "a REST delete in a Gradle repository leaves the stored maven-metadata.xml advertising a removed version"

end_suite
