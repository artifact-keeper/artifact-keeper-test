#!/usr/bin/env bash
# =============================================================================
# tiers/maven-virtual-anon-challenge/oracle.sh  (artifact-keeper#6593, #6494)
#   An anonymous request to a public Maven Virtual whose only member is private
#   gets a 401 challenge, so Maven retries with its credentials. See the
#   manifest for the gates.
# =============================================================================
# run.sh has stood up `storage.filesystem client.maven` and exported BASE_URL,
# ADMIN_USER, ADMIN_PASS, RUN_ID, DTF_SLOT, COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"; : "${DTF_SLOT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
# common.sh turns on `set -e`, every probe below is judged explicitly.
set +e

SUF="$(printf '%s' "${DTF_SLOT}${RUN_ID##*-}$$" | tr -cd 'a-z0-9')"
PRIV="mvc-priv-${SUF}"     # hosted, private, holds the artifact
VIRT="mvc-virt-${SUF}"     # public Virtual over PRIV
PUB="mvc-pub-${SUF}"       # hosted, public
VPUB="mvc-vpub-${SUF}"     # public Virtual over PUB
VEMPTY="mvc-vempty-${SUF}" # public Virtual with no members
GA_PATH="io/dtf6494/lib/1.0"
JAR="${GA_PATH}/lib-1.0.jar"
JDK_ACCEPT='text/html, image/gif, image/jpeg, *; q=.2, */*; q=.2'
MVN_CTR="ak-dtf${DTF_SLOT}-client-maven"
INT_URL="http://backend:8080/maven/${VIRT}/"

WORK="$(mktemp -d -t dtf-mvc-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

jqr() { jq -r "$1" 2>/dev/null || true; }
snip() { head -c 300 "$1" 2>/dev/null | tr -d '\n'; }
code_to_file() { # URL OUTFILE [curl args...]
  local url="$1" out="$2"; shift 2
  curl -s -o "$out" -w '%{http_code}' "${CURL_TIMEOUT_ARGS[@]}" "$@" "$url" 2>/dev/null || echo 000
}
api() { # PATH OUTFILE [curl args...] (admin bearer)
  local p="$1" out="$2"; shift 2
  code_to_file "${BASE_URL}$p" "$out" -H "Authorization: Bearer ${ADMIN_TOKEN}" "$@"
}
mk_repo() { # KEY TYPE IS_PUBLIC
  api /api/v1/repositories "$WORK/mk.json" -X POST -H 'Content-Type: application/json' \
    -d "{\"key\":\"$1\",\"name\":\"$1\",\"format\":\"maven\",\"repo_type\":\"$2\",\"is_public\":$3}"
}
add_member() { # VIRTUAL MEMBER
  api "/api/v1/repositories/$1/members" "$WORK/mem.json" -X POST -H 'Content-Type: application/json' \
    -d "{\"member_key\":\"$2\",\"priority\":1}"
}
mput() { # REPO PATH FILE (admin Basic, as mvn deploy does)
  code_to_file "${BASE_URL}/maven/$1/$2" "$WORK/put.out" -u "admin:${ADMIN_PASS}" -X PUT --data-binary "@$3"
}
# anon REPO PATH [curl args...] -> CODE, CHAL ("basic bearer" present in the
# WWW-Authenticate values), sets $WORK/anon.body
anon() {
  local repo="$1" p="$2"; shift 2
  : >"$WORK/anon.h"
  CODE="$(code_to_file "${BASE_URL}/maven/${repo}/${p}" "$WORK/anon.body" -D "$WORK/anon.h" "$@")"
  CHALS="$(tr -d '\r' <"$WORK/anon.h" | grep -i '^www-authenticate:' | cut -d: -f2- | sed 's/^ *//' | tr '\n' '|')"
  CHAL=""
  printf '%s' "$CHALS" | grep -qi '\(^\||\)basic ' && CHAL="basic"
  printf '%s' "$CHALS" | grep -qi '\(^\||\)bearer' && CHAL="${CHAL:+$CHAL }bearer"
}
mvn_in() { docker exec "$MVN_CTR" sh -c "$1"; }

begin_suite "maven-virtual-anon-challenge"

# ===========================================================================
# SETUP
# ===========================================================================
begin_test "setup: a public Virtual over a private hosted member holding io.dtf6494:lib:1.0, a public pair, an empty Virtual"
auth_admin
ERR=""
for spec in "$PRIV local false" "$VIRT virtual true" "$PUB local true" "$VPUB virtual true" "$VEMPTY virtual true"; do
  set -- $spec
  c="$(mk_repo "$1" "$2" "$3")"
  case "$c" in 2??) ;; *) ERR="${ERR} create $1=${c} $(snip "$WORK/mk.json");" ;; esac
done
for pair in "$VIRT $PRIV" "$VPUB $PUB"; do
  set -- $pair
  c="$(add_member "$1" "$2")"
  case "$c" in 2??) ;; *) ERR="${ERR} member $2 of $1=${c} $(snip "$WORK/mem.json");" ;; esac
done
printf 'dtf 6494 jar %s\n' "$SUF" > "$WORK/lib.jar"
cat > "$WORK/lib.pom" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>io.dtf6494</groupId>
  <artifactId>lib</artifactId>
  <version>1.0</version>
  <packaging>jar</packaging>
</project>
EOF
for r in "$PRIV" "$PUB"; do
  for f in jar pom; do
    c="$(mput "$r" "${GA_PATH}/lib-1.0.${f}" "$WORK/lib.${f}")"
    case "$c" in 2??) ;; *) ERR="${ERR} PUT ${r} ${f}=${c} $(snip "$WORK/put.out");" ;; esac
  done
done
docker exec "$MVN_CTR" sh -c 'command -v mvn' >/dev/null 2>&1 || ERR="${ERR} no mvn in ${MVN_CTR};"
[ -z "$ERR" ] || { infra_fail "setup:${ERR}"; end_suite; }
echo "   private ${PRIV}, Virtual ${VIRT}, public ${PUB} under ${VPUB}, empty ${VEMPTY}"
pass

# ===========================================================================
# #6593: the anonymous challenge
# ===========================================================================
begin_test "FIX #6593: an anonymous GET through the public Virtual over a private member answers 401 with Basic and Bearer"
anon "$VIRT" "$JAR"
if [ "$CODE" = "401" ] && [ "$CHAL" = "basic bearer" ]; then pass; else
  fail "anonymous GET ${VIRT}/${JAR}: ${CODE}, WWW-Authenticate '${CHALS}', want 401 with Basic and Bearer (main: 404 no accessible members) body: $(snip "$WORK/anon.body")"
fi

begin_test "FIX #6593: the JDK default Accept (Maven wagon, Ivy, sbt) gets 401 with Basic and Bearer"
anon "$VIRT" "$JAR" -H "Accept: ${JDK_ACCEPT}"
if [ "$CODE" = "401" ] && [ "$CHAL" = "basic bearer" ]; then pass; else
  fail "JDK Accept: ${CODE}, WWW-Authenticate '${CHALS}', want 401 with Basic and Bearer (a Bearer-only answer leaves the JDK clients without credentials)"
fi

begin_test "FIX #6593: a browser request (Sec-Fetch-Mode) gets 401 with the Bearer challenge only"
anon "$VIRT" "$JAR" -H 'Sec-Fetch-Mode: navigate' -H 'Sec-Fetch-Site: none' -H 'Accept: text/html,application/xhtml+xml,*/*;q=0.8'
if [ "$CODE" = "401" ] && [ "$CHAL" = "bearer" ]; then pass; else
  fail "Sec-Fetch-Mode: ${CODE}, WWW-Authenticate '${CHALS}', want 401 with Bearer only (Basic opens a native login dialog)"
fi

# ===========================================================================
# #6494: a real Maven with credentials
# ===========================================================================
begin_test "FIX #6494: mvn dependency:get with credentials in settings.xml resolves io.dtf6494:lib:1.0 through the Virtual"
M="/tmp/mvc-${SUF}"
mvn_in "rm -rf '$M' && mkdir -p '$M/repo' && cat > '$M/settings.xml' <<EOF
<settings xmlns=\"http://maven.apache.org/SETTINGS/1.0.0\">
  <localRepository>$M/repo</localRepository>
  <mirrors>
    <mirror><id>dtf-allow-http</id><url>${INT_URL}</url><mirrorOf>dtf</mirrorOf><blocked>false</blocked></mirror>
  </mirrors>
  <servers>
    <server><id>dtf</id><username>admin</username><password>${ADMIN_PASS}</password></server>
    <server><id>dtf-allow-http</id><username>admin</username><password>${ADMIN_PASS}</password></server>
  </servers>
</settings>
EOF" >/dev/null 2>&1
mvn_in "mvn -B -s '$M/settings.xml' org.apache.maven.plugins:maven-dependency-plugin:3.8.1:get -DremoteRepositories='dtf::default::${INT_URL}' -Dartifact=io.dtf6494:lib:1.0 -Dtransitive=false" >"$WORK/mvn.log" 2>&1
rc=$?
got="$(docker exec "$MVN_CTR" sh -c "cat '$M/repo/${JAR}'" 2>/dev/null || true)"
want="$(cat "$WORK/lib.jar")"
if [ "$rc" = "0" ] && [ "$got" = "$want" ]; then pass; else
  fail "mvn rc=${rc}, resolved jar '${got:0:60}', want '${want}' (main: 404 without a challenge, Maven never sends the credentials): $(grep -E 'from dtf-allow-http: .*lib-1.0' "$WORK/mvn.log" | head -2 | tr '\n' ' ') $(grep -E '^\[ERROR\] Failed' "$WORK/mvn.log" | head -1 | head -c 500)"
fi

# ===========================================================================
# CONTROLS
# ===========================================================================
begin_test "CONTROL: the admin reads the jar through the Virtual"
c="$(code_to_file "${BASE_URL}/maven/${VIRT}/${JAR}" "$WORK/adm.body" -u "admin:${ADMIN_PASS}")"
if [ "$c" = "200" ] && cmp -s "$WORK/adm.body" "$WORK/lib.jar"; then pass; else
  fail "admin GET ${VIRT}/${JAR}: ${c} $(snip "$WORK/adm.body")"
fi

begin_test "CONTROL: a public Virtual over a public hosted member serves the anonymous caller"
anon "$VPUB" "$JAR" -H "Accept: ${JDK_ACCEPT}"
if [ "$CODE" = "200" ] && cmp -s "$WORK/anon.body" "$WORK/lib.jar" && [ -z "$CHAL" ]; then pass; else
  fail "anonymous GET ${VPUB}/${JAR}: ${CODE}, WWW-Authenticate '${CHALS}' $(snip "$WORK/anon.body")"
fi

begin_test "CONTROL: a public Virtual with no members keeps its anonymous 404, no Basic challenge"
anon "$VEMPTY" "$JAR"
case "$CHAL" in *basic*) basic=1 ;; *) basic=0 ;; esac
if [ "$CODE" = "404" ] && [ "$basic" = "0" ]; then pass; else
  fail "anonymous GET ${VEMPTY}/${JAR}: ${CODE}, WWW-Authenticate '${CHALS}', want 404 without Basic"
fi

end_suite
