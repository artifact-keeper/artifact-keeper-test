#!/usr/bin/env bash
# =============================================================================
# tiers/gitlfs-batch-object-cap/oracle.sh  (artifact-keeper#7163)
#   A Git LFS batch names at most 1000 objects, an anonymous download batch of
#   1001 on a public repository answers 413 with the LFS error body. See the
#   manifest for the gates.
#
# run.sh exported BASE_URL, ADMIN_USER, ADMIN_PASS, RUN_ID, DTF_SLOT,
# COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"; : "${DTF_SLOT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
# common.sh turns on errexit. A client that fails (git push, git lfs pull) is
# an observation this oracle records and judges, never a reason to abort.
set +e

BASE="$BASE_URL"
ADMIN="${ADMIN_USER:-admin}"
LFS_CLIENT="ak-dtf${DTF_SLOT}-client-gitlfs"

setup_workdir
W="$WORK_DIR"

jqr(){ jq -r "$1" 2>/dev/null || true; }

FAILS=0
DETAIL=""
fail_g(){ echo "   !!! GATE-FAIL: $1"; FAILS=$((FAILS+1)); DETAIL="${DETAIL}GATE-FAIL: $1
"; }
note(){ echo "   $1"; DETAIL="${DETAIL}$1
"; }
reset_case(){ FAILS=0; DETAIL=""; }
finish_case(){ if [ "$FAILS" -eq 0 ]; then pass; else fail "$1" "$DETAIL"; fi; }
hval(){ awk -v k="$(echo "$1" | tr '[:upper:]' '[:lower:]')" 'BEGIN{FS=": "} tolower($1)==k {sub(/^[^:]*: /,""); print; exit}'; }

mk_repo(){ # <key> <format> <type> <public>
  curl -s --max-time 30 -X POST "$BASE/api/v1/repositories" -H "Authorization: Bearer $TOK" \
    -H 'Content-Type: application/json' \
    -d "$(jq -n --arg k "$1" --arg f "$2" --arg t "$3" --argjson p "$4" \
      '{key:$k,name:$k,format:$f,repo_type:$t,is_public:$p}')" | jqr '.key // empty'
}

# anon_batch <count> <outfile> <headers-file> -> http code. An anonymous
# download batch naming the pushed object first, then <count>-1 distinct oids
# the repository does not hold.
anon_batch(){
  jq -n --arg oid "$P_OID" --argjson sz "$P_SIZE" --argjson n "$1" \
    '{operation:"download",transfers:["basic"],
      objects:([{oid:$oid,size:$sz}] + [range(1;$n) | tostring | {oid:(("0" * (64 - length)) + .), size:1}])}' \
    > "$W/batch-$1.json"
  curl -s --max-time 60 -o "$2" -D "$3" -w '%{http_code}' -X POST \
    -H 'Content-Type: application/vnd.git-lfs+json' -H 'Accept: application/vnd.git-lfs+json' -H 'Expect:' \
    --data-binary "@$W/batch-$1.json" "$BASE/lfs/${R_LFSP}/objects/batch" || true
}

# =============================================================================
begin_suite "gitlfs-batch-object-cap-7163"

begin_test "setup: admin login, a public Git LFS repository, the git-lfs client"
TOK="$(curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"${ADMIN}\",\"password\":\"${ADMIN_PASS}\"}" | jqr '.access_token // .token // empty')"
if [ -z "$TOK" ]; then infra_fail "admin login failed at $BASE"; end_suite; fi
R_LFSP="lfscap-${DTF_SLOT}x${RUN_ID##*-}"
SETUP_ERR=""
[ "$(mk_repo "$R_LFSP" gitlfs local true)" = "$R_LFSP" ] || SETUP_ERR="${SETUP_ERR} ${R_LFSP}"
ready=0
for _i in $(seq 1 60); do
  docker exec "$LFS_CLIENT" sh -c 'command -v git-lfs && command -v bash' >/dev/null 2>&1 && ready=1 && break
  sleep 2
done
[ "$ready" = 1 ] || SETUP_ERR="${SETUP_ERR} git-lfs never appeared in ${LFS_CLIENT}"
if [ -n "$SETUP_ERR" ]; then infra_fail "setup failed:${SETUP_ERR}"; end_suite; fi
pass

cleanup_repo(){ curl -s -o /dev/null --max-time 30 -X DELETE -H "Authorization: Bearer $TOK" "$BASE/api/v1/repositories/${R_LFSP}" || true; }
add_exit_handler "cleanup_repo"

# =============================================================================
begin_test "CONTROL: a real git push uploads an LFS object to the public repository with credentials"
reset_case
out="$(docker exec "$LFS_CLIENT" bash -c "set -e
git config --global user.email dtf@example.invalid
git config --global user.name 'DTF Rig'
git config --global credential.helper store
git config --global init.defaultBranch main
printf 'http://%s:%s@backend:8080\n' '${ADMIN}' '$(printf '%s' "$ADMIN_PASS" | jq -sRr @uri)' > /root/.git-credentials
git lfs install --skip-repo >/dev/null
rm -rf /srv/cbare /srv/cwork
git init -q --bare /srv/cbare
git init -q /srv/cwork && cd /srv/cwork
printf '[lfs]\n\turl = http://backend:8080/lfs/${R_LFSP}\n' > .lfsconfig
git lfs track '*.bin' >/dev/null
head -c 65536 /dev/urandom > pub.bin
git add .gitattributes .lfsconfig pub.bin
git commit -qm pub
git remote add origin file:///srv/cbare
timeout 120 git push -q -u origin main 2>&1
git lfs pointer --file pub.bin 2>/dev/null | sed -n 's#^oid sha256:##p'
stat -c %s pub.bin" 2>&1)"; rc=$?
P_OID="$(echo "$out" | grep -E '^[0-9a-f]{64}$' | tail -1)"
P_SIZE="$(echo "$out" | tail -1 | tr -cd '0-9')"
note "git push rc ${rc}; oid=${P_OID} size=${P_SIZE}"
[ "$rc" -eq 0 ] && [ -n "$P_OID" ] && [ -n "$P_SIZE" ] || { fail_g "git push (LFS upload) to the public repo failed"; note "$(echo "$out" | tail -8)"; P_OID=""; }
finish_case "public LFS upload control failed"

# =============================================================================
begin_test "FIX #7163: an anonymous download batch of 1001 objects answers 413 with the LFS error body"
reset_case
if [ -z "$P_OID" ]; then
  fail_g "no LFS object to name (the upload control failed)"
else
  c="$(anon_batch 1001 "$W/b1001.out" "$W/b1001.h")"
  ct="$(tr -d '\r' < "$W/b1001.h" | hval Content-Type)"
  msg="$(jqr '.message // empty' < "$W/b1001.out")"
  n="$(jqr '.objects // [] | length' < "$W/b1001.out")"
  note "1001 objects: HTTP ${c}; Content-Type ${ct:-none}; message '${msg}'; objects ${n:-none}"
  [ "$c" = "413" ] || fail_g "the batch answered ${c}, want 413"
  case "$ct" in application/vnd.git-lfs+json*) ;; *) fail_g "Content-Type '${ct}', want application/vnd.git-lfs+json";; esac
  [ -n "$msg" ] || fail_g "no message in the body: $(head -c 200 "$W/b1001.out")"
  [ "${n:-0}" = "0" ] || fail_g "the refused batch listed ${n} objects"
fi
finish_case "#7163 a 1001 object batch was not refused"

begin_test "CONTROL: the same anonymous batch with 1000 objects answers 200 listing 1000, the pushed object with a download action"
reset_case
if [ -z "$P_OID" ]; then
  fail_g "no LFS object to name (the upload control failed)"
else
  c="$(anon_batch 1000 "$W/b1000.out" "$W/b1000.h")"
  n="$(jqr '.objects | length' < "$W/b1000.out")"
  first="$(jqr '.objects[0].oid // empty' < "$W/b1000.out")"
  href="$(jqr '.objects[0].actions.download.href // empty' < "$W/b1000.out")"
  note "1000 objects: HTTP ${c}; objects ${n:-none}; first ${first:-none}; href ${href:-none}"
  [ "$c" = "200" ] || fail_g "the batch answered ${c}: $(head -c 200 "$W/b1000.out")"
  [ "$n" = "1000" ] || fail_g "the batch listed ${n:-no} objects, want 1000"
  [ "$first" = "$P_OID" ] || fail_g "the first object is ${first:-none}, want ${P_OID}"
  case "$href" in */lfs/${R_LFSP}/objects/${P_OID}) ;; *) fail_g "download href '${href}' does not name the pushed object";; esac
fi
finish_case "the 1000 object batch was not answered"

begin_test "CONTROL: a real 'git lfs pull' with no credentials fetches the pushed object from the public repository"
reset_case
if [ -z "$P_OID" ]; then
  fail_g "no LFS object to pull (the upload control failed)"
else
  # An empty HOME: no credential helper, no stored credential, no prompt.
  out="$(docker exec -e HOME=/srv/canon -e GIT_TERMINAL_PROMPT=0 "$LFS_CLIENT" bash -c "set -e
rm -rf /srv/canon /srv/cpull && mkdir -p /srv/canon
git lfs install --skip-repo >/dev/null
GIT_LFS_SKIP_SMUDGE=1 git clone -q file:///srv/cbare /srv/cpull
cd /srv/cpull && rm -rf .git/lfs
timeout 60 git lfs pull 2>&1
sha256sum pub.bin | cut -d' ' -f1" 2>&1)"; rc=$?
  got="$(echo "$out" | grep -E '^[0-9a-f]{64}$' | tail -1)"
  note "anonymous git lfs pull rc ${rc}; pulled sha ${got:-none}"
  [ "$rc" -eq 0 ] || { fail_g "anonymous git lfs pull failed"; note "$(echo "$out" | tail -6)"; }
  [ "$got" = "$P_OID" ] || fail_g "the pulled blob sha ${got:-none} != the pushed OID"
fi
finish_case "anonymous git lfs pull from the public repository failed"

end_suite
