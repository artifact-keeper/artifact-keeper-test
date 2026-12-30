#!/usr/bin/env bash
# =============================================================================
# tiers/rpm-repodata-content-hrefs/oracle.sh: a client holding an older
# repomd.xml still gets the documents it names (artifact-keeper#6975)
# =============================================================================
# run.sh has stood up `filesystem + client.dnf` on this slot and exported
# BASE_URL, ADMIN_USER/ADMIN_PASS, RUN_ID, RELEASE_GATE=1, DTF_SLOT,
# DB_CONTAINER, COMMON_SH. See the manifest for the gates.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${DTF_SLOT:?}"; : "${DB_CONTAINER:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"

begin_suite "rpm-repodata-content-hrefs-6975"
auth_admin
setup_workdir

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CDNF="ak-dtf${DTF_SLOT}-client-dnf"
BACKEND_INTERNAL="http://backend:8080"
REPO="dtf-rpmhref-${RUN_ID}"
REPO2="dtf-rpmhref-req-${RUN_ID}"
FIX="${DTF_DIR}/fixtures/rpm"
LIB="akdep-lib-1.0-1.noarch.rpm"
APP="akdep-app-2.0-1.noarch.rpm"
PORT=18975

stop_mirror() {
  docker exec "$CDNF" sh -c '[ -s /tmp/held.pid ] && kill "$(cat /tmp/held.pid)"; rm -f /tmp/held.pid /tmp/held.log' >/dev/null 2>&1 || true
}
cleanup() {
  stop_mirror
  docker exec "$CDNF" sh -c 'rm -f /etc/yum.repos.d/dtfheld*.repo /etc/yum.repos.d/dtfdirect.repo; rpm -e akdep-app akdep-lib' >/dev/null 2>&1 || true
  api_delete "/api/v1/repositories/${REPO}" >/dev/null 2>&1 || true
  api_delete "/api/v1/repositories/${REPO2}" >/dev/null 2>&1 || true
}
add_exit_handler "cleanup"

code() { curl -s -o /dev/null -w '%{http_code}' --max-time 60 "$@" 2>/dev/null || echo 000; }
# publish FILE [REPO]
publish() {
  code -X PUT -H "$(auth_header)" --upload-file "${FIX}/$1" "${BASE_URL}/rpm/${2:-$REPO}/packages/$1"
}
rebuild() {
  curl -s -o "${WORK_DIR}/rebuild.json" -w '%{http_code}' --max-time 330 -X POST -H "$(auth_header)" \
    "${BASE_URL}/api/v1/repositories/${REPO}/rpm/repodata/rebuild?wait=true" 2>/dev/null || echo 000
}
revision() { jq -r '.revision // empty' "${WORK_DIR}/rebuild.json" 2>/dev/null || true; }
# save_repomd FILE [REPO]
save_repomd() { curl -s -o "$1" --max-time 60 "${BASE_URL}/rpm/${2:-$REPO}/repodata/repomd.xml" 2>/dev/null; }
# patch_mode MODE REPO
patch_mode() {
  code -X PATCH -H "$(auth_header)" -H 'Content-Type: application/json' \
    -d "{\"repodata_mode\":\"$1\"}" "${BASE_URL}/api/v1/repositories/$2"
}
# dnf_via NAME BASEURL PACKAGE: a fresh dnf repository NAME at BASEURL, makecache
# and install PACKAGE (makecache only when PACKAGE is empty). Log in /tmp/NAME.log.
dnf_via() {
  local script='
set -e
cat > /etc/yum.repos.d/'"$1"'.repo <<REPO
['"$1"']
name='"$1"'
baseurl='"$2"'
enabled=1
gpgcheck=0
repo_gpgcheck=0
metadata_expire=0
REPO
dnf -y --disablerepo="*" --enablerepo='"$1"' makecache >/tmp/'"$1"'.log 2>&1
if [ -n "'"$3"'" ]; then
  dnf -y --disablerepo="*" --enablerepo='"$1"' install '"$3"' >>/tmp/'"$1"'.log 2>&1
  rpm -q '"$3"' >/dev/null
fi
'
  timeout 300 docker exec "$CDNF" bash -c "$script"
}
dnf_log() { docker exec "$CDNF" sh -c "tail -n 12 /tmp/$1.log; echo '-- mirror log:'; tail -n 8 /tmp/held.log" 2>/dev/null || true; }
# hold REPOMD: start the held-repomd mirror in the client on PORT
hold() {
  stop_mirror
  docker cp "$1" "${CDNF}:/tmp/held-repomd.xml" >/dev/null &&
  docker cp "${HERE}/fixtures/held_repomd.py" "${CDNF}:/tmp/held_repomd.py" >/dev/null &&
  docker exec -d "$CDNF" python3 /tmp/held_repomd.py "$BACKEND_INTERNAL" "$PORT" /tmp/held-repomd.xml /tmp/held.log /tmp/held.pid &&
  for _ in $(seq 1 20); do
    docker exec "$CDNF" sh -c "curl -s -o /dev/null http://127.0.0.1:${PORT}/rpm/${REPO}/repodata/repomd.xml" && return 0
    sleep 0.5
  done
  return 1
}

OK=1
begin_test "setup: public hosted RPM repository, fixture RPMs, dnf client"
if [ ! -s "${FIX}/${LIB}" ] || [ ! -s "${FIX}/${APP}" ]; then
  OK=0; infra_fail "fixture RPMs missing under ${FIX}"
elif ! create_repo "$REPO" rpm local || ! create_repo "$REPO2" rpm local; then
  OK=0; infra_fail "could not create hosted RPM repositories ${REPO} and ${REPO2}"
elif ! docker exec "$CDNF" python3 -c 'import http.server' >/dev/null 2>&1; then
  OK=0; infra_fail "no python3 in ${CDNF}"
else
  pass
fi

begin_test "CONTROL: akdep-lib built as revision N, akdep-app as a later revision with another repomd.xml"
if [ "$OK" = "1" ]; then
  c1="$(publish "$LIB")"; r1="$(rebuild)"; rev1="$(revision)"
  save_repomd "${WORK_DIR}/repomd-n.xml"
  c2="$(publish "$APP")"; r2="$(rebuild)"; rev2="$(revision)"
  save_repomd "${WORK_DIR}/repomd-n1.xml"
  if [ "$c1" = "201" ] && [ "$c2" = "201" ] && [ "$r1" = "200" ] && [ "$r2" = "200" ] \
     && [ -n "$rev1" ] && [ -n "$rev2" ] && [ "$rev2" -gt "$rev1" ] \
     && [ -s "${WORK_DIR}/repomd-n.xml" ] && ! cmp -s "${WORK_DIR}/repomd-n.xml" "${WORK_DIR}/repomd-n1.xml"; then
    pass
  else
    OK=0
    fail "publish ${c1}/${c2}; rebuild ${r1}/${r2}; revisions ${rev1:-?} then ${rev2:-?}"
  fi
else
  fail "skipped: setup failed"
fi

begin_test "FIX #6975: repomd.xml names its documents by checksum"
if [ "$OK" = "1" ]; then
  hrefs="$(grep -o 'location href="[^"]*"' "${WORK_DIR}/repomd-n1.xml" | sed 's/location href="//; s/"$//')"
  bad="$(printf '%s\n' "$hrefs" | grep -Ev '^repodata/[0-9a-f]{64}-(primary|filelists|other|updateinfo)\.xml\.gz$' || true)"
  if [ "$(printf '%s\n' "$hrefs" | grep -c .)" = "4" ] && [ -z "$bad" ]; then
    pass
  else
    fail "hrefs: $(printf '%s ' $hrefs). Before #6975 they are fixed names (repodata/primary.xml.gz)"
  fi
else
  fail "skipped: setup failed"
fi

begin_test "FIX #6975: precomputed, dnf holding revision N's repomd.xml installs akdep-lib after revision N+1 is built"
if [ "$OK" = "1" ] && hold "${WORK_DIR}/repomd-n.xml"; then
  if dnf_via dtfheldpre "http://127.0.0.1:${PORT}/rpm/${REPO}/" akdep-lib; then
    pass
  else
    fail "dnf failed on the documents revision N's repomd.xml names. Before #6975 they are the fixed names, now holding revision N+1: checksum mismatch" \
      "$(dnf_log dtfheldpre)"
  fi
else
  fail "skipped: setup failed or the held-repomd mirror did not start"
fi

begin_test "CONTROL: dnf against the backend directly installs akdep-app"
if [ "$OK" = "1" ]; then
  if dnf_via dtfdirect "${BACKEND_INTERNAL}/rpm/${REPO}/" akdep-app; then
    pass
  else
    fail "dnf against the backend failed" "$(dnf_log dtfdirect)"
  fi
else
  fail "skipped: setup failed"
fi

begin_test "FIX #6975: on_request, dnf holding the previous render's repomd.xml installs akdep-lib after akdep-app is published"
if [ "$OK" = "1" ]; then
  pc="$(patch_mode on_request "$REPO2")"
  c1="$(publish "$LIB" "$REPO2")"
  save_repomd "${WORK_DIR}/repomd-m.xml" "$REPO2"
  c2="$(publish "$APP" "$REPO2")"
  save_repomd "${WORK_DIR}/repomd-m1.xml" "$REPO2"
  if [ "$pc" != "200" ] || [ "$c1" != "201" ] || [ "$c2" != "201" ] || cmp -s "${WORK_DIR}/repomd-m.xml" "${WORK_DIR}/repomd-m1.xml"; then
    fail "PATCH on_request ${pc}; publish ${c1}/${c2}; repomd.xml changed: $(cmp -s "${WORK_DIR}/repomd-m.xml" "${WORK_DIR}/repomd-m1.xml" && echo no || echo yes)"
  elif ! docker exec "$CDNF" rpm -e akdep-app akdep-lib >/dev/null 2>&1 || ! hold "${WORK_DIR}/repomd-m.xml"; then
    fail "could not remove the earlier install, or the held-repomd mirror did not start"
  elif dnf_via dtfheldreq "http://127.0.0.1:${PORT}/rpm/${REPO2}/" akdep-lib; then
    pass
  else
    fail "dnf failed on the documents the previous render's repomd.xml names. Before #6975: checksum mismatch" \
      "$(dnf_log dtfheldreq)"
  fi
else
  fail "skipped: setup failed"
fi

end_suite
