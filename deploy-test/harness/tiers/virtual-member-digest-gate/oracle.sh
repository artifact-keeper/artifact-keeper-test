#!/usr/bin/env bash
# =============================================================================
# tiers/virtual-member-digest-gate/oracle.sh  (artifact-keeper#7320)
#   A Remote member's corrupt file through a Virtual is not kept in its cache,
#   for npm, Maven and Cargo, nor a corrupt OCI layer on a Remote. See the
#   manifest.
#
# run.sh exported BASE_URL, ADMIN_PASS, RUN_ID, DTF_SLOT, TRIVY_PORT (the
# mock's control port), COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${DTF_SLOT:?}"; : "${RUN_ID:?}"; : "${TRIVY_PORT:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
set +e

begin_suite "virtual-member-digest-gate-7320"
auth_admin
setup_workdir
W="$WORK_DIR"

SUF="${DTF_SLOT}x${RUN_ID##*-}"
NPM_R="dtf-vmd-npm-r-${SUF}";   NPM_V="dtf-vmd-npm-v-${SUF}"
LCK_R="dtf-vmd-lck-r-${SUF}";   LCK_V="dtf-vmd-lck-v-${SUF}"  # npm ci from a lockfile only
MVN_R="dtf-vmd-mvn-r-${SUF}";   MVN_V="dtf-vmd-mvn-v-${SUF}"
CRG_R="dtf-vmd-crg-r-${SUF}";   CRG_V="dtf-vmd-crg-v-${SUF}"
OCI_R="dtf-vmd-oci-r-${SUF}"
MOCK="http://127.0.0.1:${TRIVY_PORT}"
UP="http://172.16.${DTF_SLOT}.87"
INT="http://backend:8080"
C_NPM="ak-dtf${DTF_SLOT}-client-npm"
C_MVN="ak-dtf${DTF_SLOT}-client-maven"
C_CRG="ak-dtf${DTF_SLOT}-client-cargo"
TMP="/tmp/vmd-${SUF}"

cleanup() {
  local k
  for k in "$NPM_V" "$LCK_V" "$MVN_V" "$CRG_V" "$NPM_R" "$LCK_R" "$MVN_R" "$CRG_R" "$OCI_R"; do
    api_delete "/api/v1/repositories/${k}" >/dev/null 2>&1 || true
  done
  for c in "$C_NPM" "$C_MVN" "$C_CRG"; do
    docker exec "$c" sh -c "rm -rf ${TMP}" >/dev/null 2>&1 || true
  done
}
add_exit_handler "cleanup"

mode() { curl -s --max-time 10 "${MOCK}/__mode?set=$1" 2>/dev/null; }
sha256() { sha256sum "$1" | cut -d' ' -f1; }

# Each attempt runs in a fresh directory with an empty client cache, so every
# download goes through the backend.

# npm_try STEP -> exit code; output in $W/npm.STEP.log
npm_try() {
  local d="${TMP}/npm-$1"
  docker exec "$C_NPM" sh -c "rm -rf ${d} && mkdir -p ${d} && cd ${d} && \
    printf '{\"name\":\"consumer\",\"version\":\"1.0.0\"}' > package.json && \
    npm install dtf-vmd@1.0.0 --registry=${INT}/npm/${NPM_V}/ --cache ${d}/cache \
      --no-audit --no-fund && node -e 'console.log(require(\"dtf-vmd\"))'" > "$W/npm.$1.log" 2>&1
}

# npm_ci_try STEP -> exit code; output in $W/npm-ci.STEP.log. `npm ci` from a
# lockfile asks for the tarball alone, never the packument, so the member's
# packument is not in its cache. Needs INTEGRITY (the good tarball's SRI).
npm_ci_try() {
  local d="${TMP}/npm-ci-$1"
  printf '{"name":"consumer","version":"1.0.0","dependencies":{"dtf-vmd":"1.0.0"}}' > "$W/package.json"
  printf '{"name":"consumer","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"consumer","version":"1.0.0","dependencies":{"dtf-vmd":"1.0.0"}},"node_modules/dtf-vmd":{"version":"1.0.0","resolved":"%s/npm/%s/dtf-vmd/-/dtf-vmd-1.0.0.tgz","integrity":"%s"}}}' \
    "$INT" "$LCK_V" "$INTEGRITY" > "$W/package-lock.json"
  docker exec "$C_NPM" sh -c "rm -rf ${d} && mkdir -p ${d}" >/dev/null 2>&1
  docker cp "$W/package.json" "${C_NPM}:${d}/package.json" >/dev/null 2>&1
  docker cp "$W/package-lock.json" "${C_NPM}:${d}/package-lock.json" >/dev/null 2>&1
  docker exec "$C_NPM" sh -c "cd ${d} && npm ci --registry=${INT}/npm/${LCK_V}/ --cache ${d}/cache \
    --no-audit --no-fund && node -e 'console.log(require(\"dtf-vmd\"))'" > "$W/npm-ci.$1.log" 2>&1
}

# mvn_try STEP -> exit code; output in $W/mvn.STEP.log. -C fails on a checksum
# mismatch instead of warning.
mvn_try() {
  local d="${TMP}/mvn-$1"
  docker exec "$C_MVN" sh -c "rm -rf ${d} && mkdir -p ${d}/repo && cat > ${d}/settings.xml <<EOF
<settings xmlns=\"http://maven.apache.org/SETTINGS/1.0.0\">
  <localRepository>${d}/repo</localRepository>
  <mirrors><mirror><id>dtf-allow-http</id><url>${INT}/maven/${MVN_V}</url>
    <mirrorOf>dtf</mirrorOf><blocked>false</blocked></mirror></mirrors>
</settings>
EOF
mvn -B -q -C --settings ${d}/settings.xml dependency:get \
  -DremoteRepositories=dtf::default::${INT}/maven/${MVN_V} \
  -Dartifact=com.example.vmd:vmd:1.0.0 -Dtransitive=false && \
sha1sum ${d}/repo/com/example/vmd/vmd/1.0.0/vmd-1.0.0.jar" > "$W/mvn.$1.log" 2>&1
}

# cargo_try STEP -> exit code; output in $W/cargo.STEP.log. `cargo fetch`
# checks each crate against the index cksum the Virtual serves.
cargo_try() {
  local d="${TMP}/cargo-$1"
  docker exec -e CARGO_HOME="${d}/home" "$C_CRG" sh -c "rm -rf ${d} && mkdir -p ${d}/home ${d}/app/src && \
    printf '[registries.dtf]\nindex = \"sparse+${INT}/cargo/${CRG_V}/\"\n' > ${d}/home/config.toml && \
    printf '[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ndtf-vmd = { version = \"=1.0.0\", registry = \"dtf\" }\n' > ${d}/app/Cargo.toml && \
    : > ${d}/app/src/lib.rs && cd ${d}/app && cargo fetch && \
    grep -h marker ${d}/home/registry/src/*/dtf-vmd-1.0.0/src/lib.rs" > "$W/cargo.$1.log" 2>&1
}

# oci_try STEP -> "<http code> <sha256 of the body>"
OCI_LAYER=""
oci_try() {
  local f="$W/oci.$1.blob" code
  code=$(curl -s --max-time 60 -o "$f" -w '%{http_code}' -H "$(auth_header)" \
    "${BASE_URL}/v2/${OCI_R}/dtf/vmd/blobs/sha256:${OCI_LAYER}" 2>/dev/null || echo 000)
  echo "$code $(sha256 "$f")"
}

# =============================================================================
begin_test "setup: a Virtual over one Remote for npm (two: install and ci), Maven and Cargo, and an OCI Remote"
err=""
[ "$(mode corrupt)" = corrupt ] || err+=" mock"
create_repo "$NPM_R" npm remote "$UP" || err+=" npm-remote"
create_repo "$MVN_R" maven remote "$UP" || err+=" maven-remote"
create_repo "$CRG_R" cargo remote "$UP" || err+=" cargo-remote"
create_repo "$OCI_R" docker remote "$UP" || err+=" oci-remote"
create_repo "$LCK_R" npm remote "$UP" || err+=" npm-lockfile-remote"
for pair in "$NPM_V:npm:$NPM_R" "$LCK_V:npm:$LCK_R" "$MVN_V:maven:$MVN_R" "$CRG_V:cargo:$CRG_R"; do
  IFS=: read -r v fmt r <<<"$pair"
  create_repo "$v" "$fmt" virtual || err+=" ${fmt}-virtual"
  api_post "/api/v1/repositories/${v}/members" "{\"member_key\":\"${r}\"}" >/dev/null 2>&1 || err+=" ${fmt}-member"
done
OCI_LAYER=$(curl -s --max-time 10 "${MOCK}/__good/oci" | sha256sum | cut -d' ' -f1)
if [ -n "$err" ]; then infra_fail "setup failed:${err}"; end_suite; fi
pass

# =============================================================================
begin_test "CONTROL: the mock's good files match the digests its own metadata publishes"
curl -s --max-time 10 -o "$W/good.tgz" "${MOCK}/__good/npm"
curl -s --max-time 10 -o "$W/good.jar" "${MOCK}/__good/maven"
curl -s --max-time 10 -o "$W/good.crate" "${MOCK}/__good/cargo"
npm_int=$(curl -s --max-time 10 "${MOCK}/dtf-vmd" | jq -r '.versions["1.0.0"].dist.integrity')
jar_sha1=$(curl -s --max-time 10 "${MOCK}/com/example/vmd/vmd/1.0.0/vmd-1.0.0.jar.sha1")
cksum=$(curl -s --max-time 10 "${MOCK}/dt/f-/dtf-vmd" | jq -r '.cksum')
want_int="sha512-$(openssl dgst -sha512 -binary "$W/good.tgz" | base64 -w0)"
INTEGRITY="$want_int"
if [ "$npm_int" = "$want_int" ] && [ "$jar_sha1" = "$(sha1sum "$W/good.jar" | cut -d' ' -f1)" ] \
   && [ "$cksum" = "$(sha256 "$W/good.crate")" ] && [ -n "$OCI_LAYER" ]; then pass
else fail "integrity ${npm_int} vs ${want_int}, sha1 ${jar_sha1}, cksum ${cksum}, layer ${OCI_LAYER}"; fi

# =============================================================================
# The upstream serves corrupt files: each client refuses what it gets.
npm_try corrupt; n1=$?
npm_ci_try corrupt; i1=$?
mvn_try corrupt; m1=$?
cargo_try corrupt; c1=$?
o1=$(oci_try corrupt)
begin_test "CONTROL: each client refuses the corrupt file (npm install, npm ci, mvn -C, cargo fetch, the OCI digest)"
if [ "$n1" != 0 ] && [ "$i1" != 0 ] && [ "$m1" != 0 ] && [ "$c1" != 0 ] && [ "${o1#* }" != "$OCI_LAYER" ]; then pass
else fail "npm rc=${n1} npm ci rc=${i1} mvn rc=${m1} cargo rc=${c1} oci ${o1}" "$(tail -3 "$W/npm.corrupt.log"; tail -3 "$W/mvn.corrupt.log"; tail -3 "$W/cargo.corrupt.log")"; fi

# The upstream is repaired. Nothing is invalidated on the backend.
sleep 2 # the tee writers of the corrupt fills have settled
[ "$(mode good)" = good ] || infra_fail "could not repair the mock"

npm_try good; n2=$?
begin_test "FIX #7320: npm install through the Virtual gets the repaired tarball"
if [ "$n2" = 0 ] && grep -q good-7320 "$W/npm.good.log"; then pass
else fail "npm rc=${n2}" "$(tail -6 "$W/npm.good.log")"; fi

npm_ci_try good; i2=$?
begin_test "FIX #7320: npm ci from a lockfile (no packument read) through the Virtual gets the repaired tarball"
if [ "$i2" = 0 ] && grep -q good-7320 "$W/npm-ci.good.log"; then pass
else fail "npm ci rc=${i2}" "$(tail -6 "$W/npm-ci.good.log")"; fi

mvn_try good; m2=$?
begin_test "CONTROL: mvn -C dependency:get through the Virtual gets the repaired jar (main checks the member .sha1 since #7525)"
if [ "$m2" = 0 ] && grep -q "^${jar_sha1} " "$W/mvn.good.log"; then pass
else fail "mvn rc=${m2}" "$(tail -6 "$W/mvn.good.log")"; fi

cargo_try good; c2=$?
begin_test "FIX #7320: cargo fetch through the Virtual gets the repaired crate"
if [ "$c2" = 0 ] && grep -q good-7320 "$W/cargo.good.log"; then pass
else fail "cargo rc=${c2}" "$(tail -6 "$W/cargo.good.log")"; fi

o2=$(oci_try good)
begin_test "FIX #7320: a blob GET on the OCI Remote answers the digest's bytes after the repair"
if [ "$o2" = "200 ${OCI_LAYER}" ]; then pass
else fail "blob GET ${o2}, want 200 ${OCI_LAYER}"; fi

end_suite
