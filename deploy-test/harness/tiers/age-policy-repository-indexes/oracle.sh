#!/usr/bin/env bash
# =============================================================================
# tiers/age-policy-repository-indexes/oracle.sh  (artifact-keeper#7250)
#   The Package Age Policy holds a Helm, Alpine or RPM Remote's package files,
#   never the repository index a client resolves them from. See the manifest
#   for the gates.
#
# run.sh exported BASE_URL, ADMIN_PASS, RUN_ID, DTF_SLOT, COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${DTF_SLOT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"

begin_suite "age-policy-repository-indexes-7250"
auth_admin
setup_workdir

SUF="${DTF_SLOT}x${RUN_ID##*-}"
R_HELM="dtf-helmhold-${SUF}"; R_APK="dtf-apkhold-${SUF}"; R_RPM="dtf-rpmhold-${SUF}"
MOCK="ak-dtf${DTF_SLOT}-mock-agepolicy-idx"
HELM_CLI="ak-dtf${DTF_SLOT}-client-helm"
APK_CLI="ak-dtf${DTF_SLOT}-client-apk"
UP="http://mock-agepolicy-idx"
CDIR="/tmp/dtf7250-${SUF}"

cleanup() {
  local r
  for r in "$R_HELM" "$R_APK" "$R_RPM"; do
    api_delete "/api/v1/repositories/${r}" >/dev/null 2>&1 || true
  done
  docker exec "$HELM_CLI" sh -c "helm repo remove dtf7250-${SUF}; rm -rf ${CDIR}" >/dev/null 2>&1 || true
  docker exec "$APK_CLI" rm -rf "$CDIR" >/dev/null 2>&1 || true
}
add_exit_handler "cleanup"

# api METHOD PATH [BODY] -> http code, body in $WORK_DIR/api.out
api() {
  curl -s -o "${WORK_DIR}/api.out" -w '%{http_code}' --max-time 30 -X "$1" \
    -H "$(auth_header)" -H 'Content-Type: application/json' ${3:+-d "$3"} \
    "${BASE_URL}$2" 2>/dev/null || echo 000
}
mk_held() { # key format upstream
  local payload c
  payload=$(jq -n --arg k "$1" --arg f "$2" --arg u "$3" \
    '{key:$k, name:$k, format:$f, repo_type:"remote", is_public:true, upstream_url:$u}')
  c=$(api POST /api/v1/repositories "$payload"); case "$c" in 2??) ;; *) echo "create:${c}"; return;; esac
  c=$(api PATCH "/api/v1/repositories/$1" '{"quarantine_enabled":true,"quarantine_duration_minutes":1440}')
  case "$c" in 2??) ;; *) echo "policy:${c}:$(head -c 120 "${WORK_DIR}/api.out")";; esac
}
get() { # PATH OUT -> http code
  curl -s -o "$2" -w '%{http_code}' --max-time 40 -H "$(auth_header)" "${BASE_URL}$1" 2>/dev/null || echo 000
}
held() { case "$1" in 409|451) return 0;; *) return 1;; esac; }
body() { head -c 600 "$1" 2>/dev/null | tr -d '\0'; }
up_sha() { # upstream path -> sha256 of the mock's bytes
  docker exec "$MOCK" python3 -c "import hashlib,sys,urllib.request; print(hashlib.sha256(urllib.request.urlopen('http://127.0.0.1'+sys.argv[1]).read()).hexdigest())" "$1" 2>/dev/null || true
}

# =============================================================================
begin_test "setup: Helm, Alpine and RPM Remotes, each with a 1440 min hold"
e1="$(mk_held "$R_HELM" helm "${UP}/helm")"
e2="$(mk_held "$R_APK" alpine "${UP}/alpine")"
e3="$(mk_held "$R_RPM" rpm "${UP}/rpm")"
SETUP_ERR="${e1:+ helm-${e1}}${e2:+ alpine-${e2}}${e3:+ rpm-${e3}}"
APK_ARCH="$(docker exec "$APK_CLI" apk --print-arch 2>/dev/null || true)"
SHA_CHART="$(up_sha /helm/pkgs/dtfage-1.0.0.tgz)"
SHA_APK="$(up_sha "/alpine/v3.21/main/${APK_ARCH}/dtfold-1.0-r0.apk")"
SHA_RPM="$(up_sha /rpm/Packages/dtfold-1.0-1.x86_64.rpm)"
for s in "$SHA_CHART" "$SHA_APK" "$SHA_RPM"; do [ "${#s}" = 64 ] || SETUP_ERR="${SETUP_ERR} mock-sha"; done
if [ -n "$SETUP_ERR" ]; then infra_fail "setup failed:${SETUP_ERR} (apk arch '${APK_ARCH}')"; end_suite; fi
pass

# =============================================================================
# Helm. The upstream index lists the charts under pkgs/, AK rewrites the URLs
# to its own charts/ route and resolves each download from the index.
F="${WORK_DIR}/index.yaml"; st=$(get "/helm/${R_HELM}/index.yaml" "$F")
n=$(grep -cE '^ *version: "?(1|2)\.0\.0"?$' "$F" 2>/dev/null || true)
begin_test "FIX #7250: the Helm index.yaml answers 200 with dtfage 1.0.0 and 2.0.0"
if [ "$st" = "200" ] && [ "$n" = "2" ]; then pass
else fail "HTTP ${st}, versions found: ${n:-0}" "$(body "$F")"; fi

out="$(timeout 120 docker exec "$HELM_CLI" sh -c "mkdir -p ${CDIR} && helm repo add dtf7250-${SUF} http://backend:8080/helm/${R_HELM} >/dev/null && helm pull dtf7250-${SUF}/dtfage --version 1.0.0 -d ${CDIR} && sha256sum ${CDIR}/dtfage-1.0.0.tgz" 2>&1 || true)"
got="$(printf '%s\n' "$out" | awk '/dtfage-1.0.0.tgz$/ {print $1}' | tail -1)"
begin_test "FIX #7250: a real helm pull gets the 400 day old dtfage 1.0.0 through the index"
if [ "$got" = "$SHA_CHART" ]; then pass
else fail "sha256 ${got:-none} (want ${SHA_CHART})" "$(printf '%s' "$out" | tail -c 600)"; fi

F="${WORK_DIR}/young.tgz"; st=$(get "/helm/${R_HELM}/charts/dtfage-2.0.0.tgz" "$F")
begin_test "CONTROL: the hour old dtfage 2.0.0 chart stays held"
if held "$st"; then pass
else fail "HTTP ${st} (want 409 or 451)" "$(body "$F")"; fi

# =============================================================================
# Alpine. The upstream index is passed through as is (unsigned, so apk runs
# with --allow-untrusted).
F="${WORK_DIR}/APKINDEX.tar.gz"; st=$(get "/alpine/${R_APK}/v3.21/main/x86_64/APKINDEX.tar.gz" "$F")
p="$(tar -xzOf "$F" APKINDEX 2>/dev/null | grep '^P:' | sort | tr '\n' ' ' || true)"
begin_test "FIX #7250: the Alpine APKINDEX.tar.gz answers 200 and lists dtfold and dtfyoung"
if [ "$st" = "200" ] && [ "$p" = "P:dtfold P:dtfyoung " ]; then pass
else fail "HTTP ${st}, packages: ${p:-none}" "$(body "$F")"; fi

out="$(timeout 120 docker exec "$APK_CLI" sh -c "mkdir -p ${CDIR} && apk --allow-untrusted --no-cache --repositories-file /dev/null --repository http://backend:8080/alpine/${R_APK}/v3.21/main fetch -o ${CDIR} dtfold && sha256sum ${CDIR}/dtfold-1.0-r0.apk" 2>&1 || true)"
got="$(printf '%s\n' "$out" | awk '/dtfold-1.0-r0.apk$/ {print $1}' | tail -1)"
begin_test "FIX #7250: a real apk fetch gets the 400 day old dtfold 1.0-r0 through the APKINDEX"
if [ "$got" = "$SHA_APK" ]; then pass
else fail "sha256 ${got:-none} (want ${SHA_APK})" "$(printf '%s' "$out" | tail -c 600)"; fi

F="${WORK_DIR}/young.apk"; st=$(get "/alpine/${R_APK}/v3.21/main/x86_64/dtfyoung-2.0-r0.apk" "$F")
begin_test "CONTROL: the hour old dtfyoung 2.0-r0 .apk stays held"
if held "$st"; then pass
else fail "HTTP ${st} (want 409 or 451)" "$(body "$F")"; fi

# =============================================================================
# RPM. The primary is content-addressed, its name comes from repomd.xml, the
# package's from the primary.
F="${WORK_DIR}/repomd.xml"; st=$(get "/rpm/${R_RPM}/repodata/repomd.xml" "$F")
href="$(grep -oE 'href="repodata/[0-9a-f]{64}-primary\.xml\.gz"' "$F" 2>/dev/null | cut -d'"' -f2 || true)"
F2="${WORK_DIR}/primary.xml.gz"; st2=000; [ -n "$href" ] && st2=$(get "/rpm/${R_RPM}/${href}" "$F2")
pkg="$(gzip -dc "$F2" 2>/dev/null | grep -oE 'href="Packages/dtfold-[^"]*"' | cut -d'"' -f2 || true)"
begin_test "FIX #7250: the RPM repomd.xml and the primary it names answer 200"
if [ "$st" = "200" ] && [ "$st2" = "200" ] && [ -n "$pkg" ]; then pass
else fail "repomd HTTP ${st}, primary ${href:-none} HTTP ${st2}" "$(body "$F")"; fi

F="${WORK_DIR}/old.rpm"; st=000; got=""
[ -n "$pkg" ] && st=$(get "/rpm/${R_RPM}/${pkg}" "$F")
[ "$st" = "200" ] && got="$(sha256sum "$F" | cut -d' ' -f1)"
begin_test "FIX #7250: the 400 day old dtfold 1.0-1 downloads at the primary's location"
if [ "$got" = "$SHA_RPM" ]; then pass
else fail "location ${pkg:-none} HTTP ${st}, sha256 ${got:-none} (want ${SHA_RPM})" "$(body "$F")"; fi

F="${WORK_DIR}/young.rpm"; st=$(get "/rpm/${R_RPM}/Packages/dtfyoung-2.0-1.x86_64.rpm" "$F")
begin_test "CONTROL: the hour old dtfyoung 2.0-1 .rpm stays held"
if held "$st"; then pass
else fail "HTTP ${st} (want 409 or 451)" "$(body "$F")"; fi

end_suite
