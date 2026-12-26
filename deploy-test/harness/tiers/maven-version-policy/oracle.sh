#!/usr/bin/env bash
# shellcheck disable=SC2016  # jq $variables
# =============================================================================
# tiers/maven-version-policy/oracle.sh
#   Per-repository Maven version policy (artifact-keeper#5872, PR #6190): a
#   release repository refuses a SNAPSHOT `mvn deploy` with a reason mvn
#   prints, a snapshot repository refuses a release, group and artifact level
#   maven-metadata.xml pass both, and a repository without a policy (`mixed`)
#   behaves as before. See the manifest for the cases and the gates.
#
# run.sh exported BASE_URL, DB_CONTAINER, ADMIN_PASS, RUN_ID, DTF_SLOT,
# RELEASE_GATE=1, JUNIT_OUTPUT_DIR, COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${DB_CONTAINER:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"; : "${DTF_SLOT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
# common.sh turns on errexit; every probe here records its outcome instead.
set +e

BASE="$BASE_URL"
SUF="${DTF_SLOT}-${RUN_ID##*-}-$$"
setup_workdir
W="$WORK_DIR"
MVN_CTR="ak-dtf${DTF_SLOT}-client-maven"
INT="http://backend:8080/maven"
GROUP="io.dtf.vp"
GPATH="io/dtf/vp"
ART="lib"
REL="mvp-rel-${SUF}"
SNAP="mvp-snap-${SUF}"
MIX="mvp-mix-${SUF}"
NPMR="mvp-npm-${SUF}"

jqr(){ jq -r "$@" 2>/dev/null || true; }
psql_q(){ docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -Atc "$1" 2>/dev/null | tr -d '[:space:]'; }

FAILS=0
DETAIL=""
fail_g(){ echo "   !!! GATE-FAIL: $1"; FAILS=$((FAILS+1)); DETAIL="${DETAIL}GATE-FAIL: $1
"; }
note(){ echo "   $1"; DETAIL="${DETAIL}$1
"; }
reset_case(){ FAILS=0; DETAIL=""; }
finish_case(){ if [ "$FAILS" -eq 0 ]; then pass; else fail "$1" "$DETAIL"; fi; }

# req <METHOD> <PATH> [JSON body]: sets CODE and BODY (admin bearer)
req(){
  local m="$1" p="$2" d="${3:-}"
  local -a ca=(-s -o "${W}/body" -w '%{http_code}' --max-time 60 -X "$m" -H "Authorization: Bearer ${TOK}")
  [ -n "$d" ] && ca+=(-H 'Content-Type: application/json' --data-binary "$d")
  : >"${W}/body"
  CODE="$(curl "${ca[@]}" "${BASE}${p}" 2>/dev/null)"; [ -n "$CODE" ] || CODE=000
  BODY="$(cat "${W}/body" 2>/dev/null || true)"
}
# put_raw <PATH> <data>: sets CODE and BODY
put_raw(){
  : >"${W}/body"
  CODE="$(curl -s -o "${W}/body" -w '%{http_code}' --max-time 60 -X PUT \
    -H "Authorization: Bearer ${TOK}" --data-binary "$2" "${BASE}$1" 2>/dev/null)"
  [ -n "$CODE" ] || CODE=000
  BODY="$(cat "${W}/body" 2>/dev/null || true)"
}
is_2xx(){ case "$1" in 2??) return 0;; *) return 1;; esac; }
policy_of(){ req GET "/api/v1/repositories/$1"; jqr '.version_policy // "absent"' <<<"$BODY"; }
stored_count(){ # <repo key> <SQL LIKE on path>: live artifact rows
  psql_q "SELECT count(*) FROM artifacts a JOIN repositories r ON r.id = a.repository_id
          WHERE r.key = '$1' AND a.path LIKE '$2' AND NOT a.is_deleted"
}

mvn_sh(){ docker exec -i "$MVN_CTR" bash -s 2>&1; }
# settings_sh <repo key> <local repo dir>: shell text writing a settings.xml
# whose `dtf` mirror lets plain HTTP through to <repo> (Maven 3.8.1+ blocks it)
settings_sh(){
  cat <<EOF
mkdir -p '$2' /tmp/dtf-mvp
cat > /tmp/dtf-mvp/settings.xml <<'XML'
<settings xmlns="http://maven.apache.org/SETTINGS/1.0.0">
  <localRepository>$2</localRepository>
  <mirrors>
    <mirror><id>dtf-allow-http</id><url>${INT}/$1</url><mirrorOf>dtf</mirrorOf><blocked>false</blocked></mirror>
  </mirrors>
  <servers>
    <server><id>dtf</id><username>admin</username><password>${ADMIN_PASS}</password></server>
    <server><id>dtf-allow-http</id><username>admin</username><password>${ADMIN_PASS}</password></server>
  </servers>
</settings>
XML
EOF
}
# mvn_deploy <repo key> <version>: a real `mvn deploy:deploy-file` of a marker
# jar with a generated POM. Sets MVN_OUT, returns mvn's exit code
mvn_deploy(){
  local repo="$1" ver="$2" rc
  MVN_OUT="$({ settings_sh "$repo" "/tmp/dtf-mvp/m2-deploy-$RANDOM"; cat <<EOF
set -e
rm -rf /tmp/dtf-mvp/jar && mkdir -p /tmp/dtf-mvp/jar/dtf
printf '%s\n' 'DTF-MVP-${repo}-${ver}' > /tmp/dtf-mvp/jar/dtf/marker.txt
( cd /tmp/dtf-mvp/jar && jar cf /tmp/dtf-mvp/${ART}-${ver}.jar dtf )
mvn -B -ntp --settings /tmp/dtf-mvp/settings.xml deploy:deploy-file \
  -Dfile=/tmp/dtf-mvp/${ART}-${ver}.jar -DgroupId=${GROUP} -DartifactId=${ART} \
  -Dversion=${ver} -Dpackaging=jar -DgeneratePom=true \
  -DrepositoryId=dtf -Durl=${INT}/${repo}
EOF
  } | mvn_sh)"
  rc=$?
  printf '%s\n' "$MVN_OUT" > "${W}/mvn-deploy-${repo}-${ver}.log"
  return "$rc"
}
# mvn_get <repo key> <version>: a real `mvn dependency:get` into an empty
# local repository. Sets MVN_OUT, returns mvn's exit code
mvn_get(){
  local repo="$1" ver="$2" rc
  MVN_OUT="$({ settings_sh "$repo" "/tmp/dtf-mvp/m2-get-$RANDOM"; cat <<EOF
set -e
mvn -B -ntp --settings /tmp/dtf-mvp/settings.xml dependency:get \
  -DremoteRepositories=dtf::default::${INT}/${repo} \
  -Dartifact=${GROUP}:${ART}:${ver} -Dtransitive=false
EOF
  } | mvn_sh)"
  rc=$?
  printf '%s\n' "$MVN_OUT" > "${W}/mvn-get-${repo}-${ver}.log"
  return "$rc"
}
tail_out(){ printf '%s\n' "$MVN_OUT" | grep -E 'ERROR|BUILD' | head -5; }

begin_suite "maven-version-policy"

# =============================================================================
begin_test "setup: admin session, the Maven client, release / snapshot / default Maven repositories and an npm one"
TOK="$(curl -s --max-time 15 -X POST "${BASE}/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "$(jq -nc --arg p "$ADMIN_PASS" '{username:"admin",password:$p}')" | jqr '.access_token // empty')"
[ -n "$TOK" ] || { infra_fail "no admin session"; end_suite; exit 1; }
docker exec "$MVN_CTR" mvn -v >/dev/null 2>&1 || { infra_fail "mvn missing in ${MVN_CTR}"; end_suite; exit 1; }
mkrepo(){ # <key> <format> [policy]: keeps the create answer in CREATE_<n>
  req POST /api/v1/repositories "$(jq -nc --arg k "$1" --arg f "$2" --arg p "${3:-}" \
    '{key:$k,name:$k,format:$f,repo_type:"local"} + (if $p == "" then {} else {version_policy:$p} end)')"
}
mkrepo "$REL" maven release
is_2xx "$CODE" || { infra_fail "creating ${REL} answered ${CODE}: ${BODY:0:200}"; end_suite; exit 1; }
CREATED_REL="$(jqr '.version_policy // "absent"' <<<"$BODY")"
mkrepo "$SNAP" maven snapshot
is_2xx "$CODE" || { infra_fail "creating ${SNAP} answered ${CODE}: ${BODY:0:200}"; end_suite; exit 1; }
CREATED_SNAP="$(jqr '.version_policy // "absent"' <<<"$BODY")"
mkrepo "$MIX" maven
is_2xx "$CODE" || { infra_fail "creating ${MIX} answered ${CODE}: ${BODY:0:200}"; end_suite; exit 1; }
mkrepo "$NPMR" npm
is_2xx "$CODE" || { infra_fail "creating ${NPMR} answered ${CODE}: ${BODY:0:200}"; end_suite; exit 1; }
pass

# =============================================================================
begin_test "FIX #5872: the policy is returned on create and GET, a repository created without one reads mixed"
reset_case
[ "$CREATED_REL" = "release" ] || fail_g "create of ${REL} returned version_policy=${CREATED_REL}, want release"
[ "$CREATED_SNAP" = "snapshot" ] || fail_g "create of ${SNAP} returned version_policy=${CREATED_SNAP}, want snapshot"
p="$(policy_of "$REL")";  [ "$p" = "release" ]  || fail_g "GET ${REL} version_policy=${p}, want release"
p="$(policy_of "$SNAP")"; [ "$p" = "snapshot" ] || fail_g "GET ${SNAP} version_policy=${p}, want snapshot"
p="$(policy_of "$MIX")";  [ "$p" = "mixed" ]    || fail_g "GET ${MIX} version_policy=${p}, want mixed"
finish_case "the version policy did not round-trip"

# =============================================================================
begin_test "FIX #5872: a SNAPSHOT mvn deploy to a release repository fails with the reason, nothing of it is stored"
reset_case
if mvn_deploy "$REL" "1.0-SNAPSHOT"; then
  fail_g "mvn deploy of 1.0-SNAPSHOT to ${REL} succeeded"
else
  printf '%s\n' "$MVN_OUT" | grep -q "accepts release versions only" \
    || fail_g "mvn did not print the reason; it printed: $(tail_out)"
  printf '%s\n' "$MVN_OUT" | grep -q "400" || fail_g "mvn did not report a 400: $(tail_out)"
fi
n="$(stored_count "$REL" '%-SNAPSHOT/%')"
[ "$n" = "0" ] || fail_g "${REL} holds ${n} SNAPSHOT artifact rows after the refused deploy"
finish_case "a SNAPSHOT reached a release repository"

begin_test "FIX #5872: the REST upload refuses a SNAPSHOT in a release repository with 400 VERSION_POLICY_REFUSED"
reset_case
put_raw "/api/v1/repositories/${REL}/artifacts/${GPATH}/${ART}/2.0-SNAPSHOT/${ART}-2.0-SNAPSHOT.jar" "rest-bytes"
[ "$CODE" = "400" ] || fail_g "REST PUT of a SNAPSHOT answered ${CODE}, want 400"
c="$(jqr '.code // empty' <<<"$BODY")"
[ "$c" = "VERSION_POLICY_REFUSED" ] || fail_g "REST refusal code=${c:-none}, want VERSION_POLICY_REFUSED (${BODY:0:200})"
jqr '.message // empty' <<<"$BODY" | grep -q "accepts release versions only" \
  || fail_g "REST refusal message does not name the policy: ${BODY:0:200}"
finish_case "the REST upload took a SNAPSHOT into a release repository"

begin_test "CONTROL: a release mvn deploy to the release repository succeeds and resolves"
reset_case
mvn_deploy "$REL" "1.0.0" || fail_g "mvn deploy of 1.0.0 to ${REL} failed: $(tail_out)"
mvn_get "$REL" "1.0.0" || fail_g "mvn dependency:get of 1.0.0 from ${REL} failed: $(tail_out)"
finish_case "a release did not deploy to the release repository"

begin_test "CONTROL: group and artifact level maven-metadata.xml pass a release and a snapshot repository"
reset_case
GMETA='<?xml version="1.0" encoding="UTF-8"?><metadata><plugins/></metadata>'
AMETA="<?xml version=\"1.0\" encoding=\"UTF-8\"?><metadata><groupId>${GROUP}</groupId><artifactId>meta</artifactId><versioning><versions><version>1.0.0</version><version>1.1-SNAPSHOT</version></versions></versioning></metadata>"
for r in "$REL" "$SNAP"; do
  put_raw "/maven/${r}/${GPATH}/maven-metadata.xml" "$GMETA"
  is_2xx "$CODE" || fail_g "group level maven-metadata.xml PUT to ${r} answered ${CODE}: ${BODY:0:200}"
  put_raw "/maven/${r}/${GPATH}/meta/maven-metadata.xml" "$AMETA"
  is_2xx "$CODE" || fail_g "artifact level maven-metadata.xml PUT to ${r} answered ${CODE}: ${BODY:0:200}"
done
finish_case "a policy refused metadata that belongs to no single version"

# =============================================================================
begin_test "FIX #5872: a release mvn deploy to a snapshot repository fails with the reason, nothing of it is stored"
reset_case
if mvn_deploy "$SNAP" "1.0.0"; then
  fail_g "mvn deploy of 1.0.0 to ${SNAP} succeeded"
else
  printf '%s\n' "$MVN_OUT" | grep -q "accepts snapshot versions only" \
    || fail_g "mvn did not print the reason; it printed: $(tail_out)"
fi
n="$(stored_count "$SNAP" "${GPATH}/${ART}/1.0.0/%")"
[ "$n" = "0" ] || fail_g "${SNAP} holds ${n} release artifact rows after the refused deploy"
finish_case "a release reached a snapshot repository"

begin_test "CONTROL: a SNAPSHOT mvn deploy to the snapshot repository succeeds and resolves"
reset_case
mvn_deploy "$SNAP" "1.0-SNAPSHOT" || fail_g "mvn deploy of 1.0-SNAPSHOT to ${SNAP} failed: $(tail_out)"
mvn_get "$SNAP" "1.0-SNAPSHOT" || fail_g "mvn dependency:get of 1.0-SNAPSHOT from ${SNAP} failed: $(tail_out)"
finish_case "a SNAPSHOT did not deploy to the snapshot repository"

# =============================================================================
begin_test "CONTROL: a repository without a policy (mixed) takes a release and a SNAPSHOT as before"
reset_case
mvn_deploy "$MIX" "1.0.0" || fail_g "mvn deploy of 1.0.0 to ${MIX} failed: $(tail_out)"
mvn_deploy "$MIX" "1.0-SNAPSHOT" || fail_g "mvn deploy of 1.0-SNAPSHOT to ${MIX} failed: $(tail_out)"
mvn_get "$MIX" "1.0-SNAPSHOT" || fail_g "mvn dependency:get of 1.0-SNAPSHOT from ${MIX} failed: $(tail_out)"
finish_case "the default policy changed behaviour"

begin_test "FIX #5872: switching a mixed repository to release keeps its SNAPSHOT readable and refuses the next one"
reset_case
req PATCH "/api/v1/repositories/${MIX}" '{"version_policy":"release"}'
is_2xx "$CODE" || fail_g "PATCH version_policy=release on ${MIX} answered ${CODE}: ${BODY:0:200}"
p="$(policy_of "$MIX")"; [ "$p" = "release" ] || fail_g "GET ${MIX} after PATCH version_policy=${p}, want release"
mvn_get "$MIX" "1.0-SNAPSHOT" || fail_g "the SNAPSHOT stored before the switch no longer resolves: $(tail_out)"
if mvn_deploy "$MIX" "1.1-SNAPSHOT"; then
  fail_g "mvn deploy of 1.1-SNAPSHOT to ${MIX} succeeded after the switch to release"
else
  printf '%s\n' "$MVN_OUT" | grep -q "accepts release versions only" \
    || fail_g "mvn did not print the reason; it printed: $(tail_out)"
fi
finish_case "the switch to release did not hold"

# =============================================================================
begin_test "FIX #5872: a policy on an npm repository is 400 on create and on update"
reset_case
req POST /api/v1/repositories "$(jq -nc --arg k "${NPMR}-p" '{key:$k,name:$k,format:"npm",repo_type:"local",version_policy:"release"}')"
[ "$CODE" = "400" ] || fail_g "create of an npm repository with version_policy=release answered ${CODE}, want 400"
req PATCH "/api/v1/repositories/${NPMR}" '{"version_policy":"snapshot"}'
[ "$CODE" = "400" ] || fail_g "PATCH version_policy=snapshot on ${NPMR} answered ${CODE}, want 400"
finish_case "an npm repository took a Maven version policy"

end_suite
