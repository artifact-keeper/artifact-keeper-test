#!/usr/bin/env bash
# =============================================================================
# tiers/maven-metadata-races/oracle.sh: maven-metadata.xml after deploys that
# overlap a delete or each other (artifact-keeper#6974), filesystem storage.
# =============================================================================
# The scripted cases run a client's read, the change it misses and the
# client's write in that order, the way `mvn deploy` does them, so they are
# deterministic. The real-client cases use `mvn` in the client-maven container.
#
# run.sh exported BASE_URL, ADMIN_PASS, DTF_SLOT, COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"; : "${DTF_SLOT:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"

BASE="$BASE_URL"
SUF="$RANDOM$RANDOM"
REPO="mrace$SUF"
GID="io.dtf.race$SUF"
GPATH="io/dtf/race$SUF"
CTR="ak-dtf${DTF_SLOT}-client-maven"
INT_URL="http://backend:8080/maven/$REPO"
WS="/tmp/dtf-race"

jqr(){ jq -r "$1" 2>/dev/null; }
login(){ curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"$1\",\"password\":\"$2\"}" | jqr '.access_token // .token // empty'; }

# mput <path> <body> -> HTTP code
mput(){ curl -s -o /dev/null -w '%{http_code}' -X PUT "$BASE/maven/$REPO/$1" -H "Authorization: Bearer $TOK" --data-binary "$2"; }

pom(){ printf '<project><modelVersion>4.0.0</modelVersion><groupId>%s</groupId><artifactId>%s</artifactId><version>%s</version></project>' "$GID" "$1" "$2"; }

# deploy <artifact> <version>: pom and jar through the Maven PUT route
deploy(){
  local c
  c=$(mput "$GPATH/$1/$2/$1-$2.pom" "$(pom "$1" "$2")"); [ "$c" = 201 ] || { echo "PUT $1-$2.pom: $c"; return 1; }
  c=$(mput "$GPATH/$1/$2/$1-$2.jar" "jar $1 $2"); [ "$c" = 201 ] || { echo "PUT $1-$2.jar: $c"; return 1; }
}

# undeploy <artifact> <version>: both files through the artifact delete API
undeploy(){
  local f c
  for f in "$1-$2.pom" "$1-$2.jar"; do
    c=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE "$BASE/api/v1/repositories/$REPO/artifacts/$GPATH/$1/$2/$f" -H "Authorization: Bearer $TOK")
    [ "$c" = 200 ] || [ "$c" = 204 ] || { echo "DELETE $f: $c"; return 1; }
  done
}

# listed <artifact>: the versions the index lists, space separated
listed(){
  curl -s "$BASE/maven/$REPO/$GPATH/$1/maven-metadata.xml" -H "Authorization: Bearer $TOK" \
    | grep -o '<version>[^<]*</version>' | sed 's/<[^>]*>//g' | tr '\n' ' ' | sed 's/ $//'
}

# client_index <artifact> <deployed> <read versions...>: what the deploy plugin uploads
client_index(){
  local a="$1" d="$2" v vs=""; shift 2
  for v in "$@" "$d"; do vs="$vs<version>$v</version>"; done
  printf '<?xml version="1.0" encoding="UTF-8"?><metadata><groupId>%s</groupId><artifactId>%s</artifactId><versioning><latest>%s</latest><release>%s</release><versions>%s</versions><lastUpdated>20261201000000</lastUpdated></versioning></metadata>' "$GID" "$a" "$d" "$d" "$vs"
}

# client_write <artifact> <deployed> <read versions...>: the deploy, then its index upload
client_write(){
  local a="$1" d="$2" c
  deploy "$a" "$d" || return 1
  c=$(mput "$GPATH/$a/maven-metadata.xml" "$(client_index "$@")"); [ "$c" = 201 ] || { echo "PUT index: $c"; return 1; }
}

cexec(){ timeout "${2:-300}" docker exec "$CTR" bash -c "$1" 2>&1; }

mvn_settings(){
  cexec "mkdir -p $WS/m2 && cat > $WS/settings.xml <<XML
<settings>
  <localRepository>$WS/m2</localRepository>
  <mirrors><mirror><id>dtf-allow-http</id><url>$INT_URL</url><mirrorOf>dtf</mirrorOf><blocked>false</blocked></mirror></mirrors>
  <servers>
    <server><id>dtf</id><username>admin</username><password>$ADMIN_PASS</password></server>
    <server><id>dtf-allow-http</id><username>admin</username><password>$ADMIN_PASS</password></server>
  </servers>
</settings>
XML"
}

# mvn_files <artifact> <versions...>: a jar and pom per version inside the container
mvn_files(){
  local a="$1" v; shift
  for v in "$@"; do
    cexec "set -e; d=$WS/src/$a-$v; mkdir -p \$d/x; echo $a-$v > \$d/x/marker.txt; (cd \$d && jar cf $a-$v.jar x)
printf '%s' '$(pom "$a" "$v")' > \$d/$a-$v.pom" >/dev/null || return 1
  done
}

mvn_deploy_cmd(){ echo "mvn -B -q --settings $WS/settings.xml deploy:deploy-file -Dfile=$WS/src/$1-$2/$1-$2.jar -DpomFile=$WS/src/$1-$2/$1-$2.pom -DrepositoryId=dtf -Durl=$INT_URL"; }

begin_suite "maven-metadata-races-filesystem"

TOK=$(login admin "$ADMIN_PASS")
if [ -z "$TOK" ]; then begin_test "setup"; fail "admin login failed at $BASE"; end_suite; exit 1; fi
curl -s -X POST "$BASE/api/v1/repositories" -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' \
  -d "{\"key\":\"$REPO\",\"name\":\"$REPO\",\"format\":\"maven\",\"repo_type\":\"local\"}" >/dev/null

# --- FIX MD1 --------------------------------------------------------------
begin_test "FIX #6974 MD1: a deploy that read the index before a delete does not list the deleted version again (#6974)"
md1(){
  deploy a1 1.0.0 && deploy a1 2.0.0 || return 1
  mput "$GPATH/a1/maven-metadata.xml" "$(client_index a1 2.0.0 1.0.0)" >/dev/null
  read -r -a READ <<< "$(listed a1)"
  [ "${READ[*]}" = "1.0.0 2.0.0" ] || { echo "the client's read: ${READ[*]}"; return 1; }
  undeploy a1 2.0.0 || return 1
  client_write a1 3.0.0 "${READ[@]}" || return 1
  local got; got=$(listed a1)
  [ "$got" = "1.0.0 3.0.0" ] || { echo "listed: '$got', want '1.0.0 3.0.0'"; return 1; }
}
if out=$(md1); then pass; else fail "$out"; fi

# --- FIX range through a real client ------------------------------------------
begin_test "FIX #6974 MD1 real client: mvn resolves [1.0.0,3.0.0) to 1.0.0, not the deleted 2.0.0 (#6974)"
if ! out=$(mvn_settings); then
  fail "settings: $out"
elif out=$(cexec "rm -rf $WS/m2/io && mvn -B -q --settings $WS/settings.xml dependency:get -DremoteRepositories=dtf::default::$INT_URL '-Dartifact=$GID:a1:[1.0.0,3.0.0)' && ls $WS/m2/io/dtf/race$SUF/a1/"); then
  if echo "$out" | grep -q '^1.0.0$' && ! echo "$out" | grep -q '^2.0.0$'; then pass; else fail "resolved: $out"; fi
else
  fail "mvn dependency:get failed: $(echo "$out" | grep -m1 -E 'Failed|Could not|not found' || echo "$out" | tail -3)"
fi

# --- FIX MD2 --------------------------------------------------------------
begin_test "FIX #6974 MD2: two deploys that read the same index keep both versions listed (#6974)"
md2(){
  deploy a2 1.0.0 || return 1
  mput "$GPATH/a2/maven-metadata.xml" "$(client_index a2 1.0.0)" >/dev/null
  local ra rb
  read -r -a ra <<< "$(listed a2)"
  read -r -a rb <<< "$(listed a2)"
  client_write a2 2.0.0 "${ra[@]}" && client_write a2 3.0.0 "${rb[@]}" || return 1
  local got; got=$(listed a2)
  [ "$got" = "1.0.0 2.0.0 3.0.0" ] || { echo "listed: '$got', want '1.0.0 2.0.0 3.0.0'"; return 1; }
}
if out=$(md2); then pass; else fail "$out"; fi

# --- control: one real deploy ------------------------------------------------
begin_test "control: a sequential mvn deploy:deploy-file is listed"
if out=$(mvn_files a3 1.0.0 2.0.0 3.0.0 4.0.0 5.0.0 6.0.0 && cexec "$(mvn_deploy_cmd a3 1.0.0)"); then
  got=$(listed a3)
  if [ "$got" = "1.0.0" ]; then pass; else fail "listed: '$got', want '1.0.0'"; fi
else
  fail "mvn deploy failed: $(echo "$out" | tail -5)"
fi

# --- FIX real parallel deploys and a delete ------------------------------------
begin_test "FIX #6974 real clients: five parallel mvn deploys and a delete leave exactly the stored versions listed (#6974)"
par(){
  local cmds="" v
  for v in 2.0.0 3.0.0 4.0.0 5.0.0 6.0.0; do cmds="$cmds ( $(mvn_deploy_cmd a3 $v) > $WS/deploy-$v.log 2>&1 || echo FAILED $v ) &"; done
  cexec "$cmds wait" > "${JUNIT_OUTPUT_DIR:-/tmp}/race-par-$SUF.log" 2>&1 &
  local pid=$!
  sleep 2
  undeploy a3 1.0.0 || return 1
  wait "$pid"
  grep -q FAILED "${JUNIT_OUTPUT_DIR:-/tmp}/race-par-$SUF.log" && { cat "${JUNIT_OUTPUT_DIR:-/tmp}/race-par-$SUF.log"; return 1; }
  local stored="" c
  for v in 1.0.0 2.0.0 3.0.0 4.0.0 5.0.0 6.0.0; do
    c=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/maven/$REPO/$GPATH/a3/$v/a3-$v.jar" -H "Authorization: Bearer $TOK")
    [ "$c" = 200 ] && stored="$stored $v"
  done
  stored="${stored# }"
  local got; got=$(listed a3)
  [ "$stored" = "2.0.0 3.0.0 4.0.0 5.0.0 6.0.0" ] || { echo "stored jars: '$stored'"; return 1; }
  [ "$got" = "$stored" ] || { echo "listed: '$got', stored: '$stored'"; return 1; }
}
if out=$(par); then pass; else fail "$out"; fi

end_suite
