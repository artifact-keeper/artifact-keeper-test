#!/usr/bin/env bash
# =============================================================================
# tiers/virtual-members-holds-and-gems/oracle.sh
#   (artifact-keeper#7693, #7716, #7682, #7694)
#   Editing the members of a virtual repository, releasing scan-policy holds
#   on a policy change, and the platforms of hosted gems. See the manifest for
#   the gates.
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
SCAN_WAIT=180

setup_workdir
W="$WORK_DIR"

jqr(){ jq -r "$1" 2>/dev/null || true; }
body(){ head -c 400 "$W/out.json" 2>/dev/null; }
psql_q(){ docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tAc "$1" 2>/dev/null | tr -d '[:space:]' || true; }

# call <token> <method> <path> [json body] -> sets CODE, body in $W/out.json
call(){
  local args=(-s --max-time 60 -o "$W/out.json" -w '%{http_code}' -X "$2" -H "Authorization: Bearer $1")
  : > "$W/out.json"
  [ $# -ge 4 ] && args+=(-H 'Content-Type: application/json' -d "$4")
  CODE="$(curl "${args[@]}" "$BASE$3" || true)"
}
setup_failed(){ infra_fail "setup failed: $1" "$(body)"; end_suite; exit 1; }

REPOS=(); POLICIES=(); USER_ID=""
cleanup(){
  local x
  for x in ${POLICIES[@]+"${POLICIES[@]}"}; do call "$ADMIN_TOKEN" DELETE "/api/v1/security/policies/${x}"; done
  for x in ${REPOS[@]+"${REPOS[@]}"}; do call "$ADMIN_TOKEN" DELETE "/api/v1/repositories/${x}"; done
  [ -z "$USER_ID" ] || call "$ADMIN_TOKEN" DELETE "/api/v1/users/${USER_ID}"
}
repo_id(){ psql_q "SELECT id FROM repositories WHERE key = '$1'"; }
# mk_repo <key> <format> <type> <visibility>
mk_repo(){
  call "$ADMIN_TOKEN" POST /api/v1/repositories "$(jq -nc --arg k "$1" --arg f "$2" --arg t "$3" --arg v "$4" \
    '{key:$k,name:$k,format:$f,repo_type:$t,visibility:$v}')"
  case "$CODE" in 2??) REPOS=("$1" ${REPOS[@]+"${REPOS[@]}"}) ;; *) setup_failed "create $1 (HTTP ${CODE})" ;; esac
}

# =============================================================================
begin_suite "virtual-members-holds-and-gems"
auth_admin
add_exit_handler "cleanup"

# =============================================================================
# #7693 and #7716: members of a virtual repository, edited by its own admin
# =============================================================================
A="vm-a-${SFX}"; HIDDEN="vm-hidden-${SFX}"; B="vm-b-${SFX}"; INTERNAL="vm-internal-${SFX}"; OTHER="vm-other-${SFX}"
V_HID="vm-virt-hidden-${SFX}"; V_INT="vm-virt-internal-${SFX}"
# grant <repository> <actions json>
grant(){
  call "$ADMIN_TOKEN" POST /api/v1/permissions "$(jq -nc --arg u "$USER_ID" --arg r "$(repo_id "$1")" --argjson a "$2" \
    '{principal_type:"user",principal_id:$u,target_type:"repository",target_id:$r,actions:$a}')"
  case "$CODE" in 2??) ;; *) setup_failed "grant $2 on $1 (HTTP ${CODE})" ;; esac
}
# put_members <token> <virtual> <key>...: the full list, in this order
put_members(){
  local tok="$1" v="$2"; shift 2
  call "$tok" PUT "/api/v1/repositories/${v}/members" \
    "$(jq -nc '{members:[$ARGS.positional | to_entries[] | {member_key:.value,priority:(.key + 1)}]}' --args "$@")"
}
# stored <virtual> -> its member keys in priority order
stored(){
  psql_q "SELECT string_agg(m.key, ',' ORDER BY vm.priority) FROM virtual_repo_members vm
    JOIN repositories v ON v.id = vm.virtual_repo_id JOIN repositories m ON m.id = vm.member_repo_id WHERE v.key = '$1'"
}

begin_test "setup: two virtual repositories and a user who is admin of both and cannot read every member"
for r in "$A" "$HIDDEN" "$B"; do mk_repo "$r" generic local private; done
for r in "$INTERNAL" "$OTHER"; do mk_repo "$r" generic local internal; done
mk_repo "$V_HID" generic virtual private
mk_repo "$V_INT" generic virtual private
put_members "$ADMIN_TOKEN" "$V_HID" "$A" "$HIDDEN" "$B"
put_members "$ADMIN_TOKEN" "$V_INT" "$INTERNAL" "$A"
[ "$(stored "$V_HID")" = "$A,$HIDDEN,$B" ] && [ "$(stored "$V_INT")" = "$INTERNAL,$A" ] || setup_failed "members (HTTP ${CODE})"
USER_ID="$(create_test_user "vm-user-${SFX}" "Dtf-Vm-${SFX}-Aa1!" "vm-user-${SFX}@test.local")"
[ -n "$USER_ID" ] || setup_failed "create the user"
grant "$V_HID" '["read","admin"]'; grant "$V_INT" '["read","admin"]'
grant "$A" '["read"]'; grant "$B" '["read"]'
TOK="$(login_as "vm-user-${SFX}" "Dtf-Vm-${SFX}-Aa1!")"
[ -n "$TOK" ] || setup_failed "sign in"
call "$TOK" GET "/api/v1/repositories/${V_HID}/members"
if [ "$CODE" != 200 ] || ! grep -q "$A" "$W/out.json" || grep -q "$HIDDEN" "$W/out.json"; then
  setup_failed "the user's member list (HTTP ${CODE}) should name ${A} and not ${HIDDEN}"
fi
pass

begin_test "FIX #7693: a reorder keeps the member the caller cannot see, in its place, and does not name it"
put_members "$TOK" "$V_HID" "$B" "$A"
GOT="$(stored "$V_HID")"; NAMED=no; grep -q "$HIDDEN" "$W/out.json" && NAMED=yes
if [ "$CODE" = 200 ] && [ "$GOT" = "$B,$HIDDEN,$A" ] && [ "$NAMED" = no ]; then pass
else fail "PUT ${CODE}, members now [${GOT}], hidden member named in the answer: ${NAMED}; expected [$B,$HIDDEN,$A]" "$(body)"; fi

begin_test "CONTROL: #7693 a caller who sees every member still replaces the full set"
put_members "$ADMIN_TOKEN" "$V_HID" "$A" "$B"
GOT="$(stored "$V_HID")"
if [ "$CODE" = 200 ] && [ "$GOT" = "$A,$B" ]; then pass; else fail "PUT ${CODE}, members now [${GOT}]" "$(body)"; fi

begin_test "CONTROL: #7716 attaching an internal repository without a read grant is refused"
call "$TOK" POST "/api/v1/repositories/${V_INT}/members" "{\"member_key\":\"${OTHER}\",\"priority\":9}"
GOT="$(stored "$V_INT")"
if [ "$CODE" = 403 ] && [ "$GOT" = "$INTERNAL,$A" ]; then pass
else fail "POST ${CODE}, members now [${GOT}], expected 403 and no change" "$(body)"; fi

begin_test "FIX #7716: the virtual's admin moves an internal member without a grant on it"
put_members "$TOK" "$V_INT" "$A" "$INTERNAL"
GOT="$(stored "$V_INT")"
if [ "$CODE" = 200 ] && [ "$GOT" = "$A,$INTERNAL" ]; then pass
else fail "PUT ${CODE}, members now [${GOT}], expected 200 and [$A,$INTERNAL]" "$(body)"; fi

begin_test "FIX #7716: the virtual's admin removes that member"
call "$TOK" DELETE "/api/v1/repositories/${V_INT}/members/${INTERNAL}"
GOT="$(stored "$V_INT")"
if [[ "$CODE" == 2?? ]] && [ "$GOT" = "$A" ]; then pass
else fail "DELETE ${CODE}, members now [${GOT}], expected 2xx and [$A]" "$(body)"; fi

# =============================================================================
# #7694: platforms of hosted gems
# =============================================================================
R_GEM="vm-gems-${SFX}"; GEM="dtfgem${SFX}"
begin_test "setup: a gem for arm64-darwin and x86_64-linux and a pure Ruby one"
mk_repo "$R_GEM" rubygems local public
python3 - "$W" "$GEM" <<'PY' || setup_failed "build the gems"
import gzip, io, sys, tarfile
out, name = sys.argv[1:]
def member(tar, path, data):
    info = tarfile.TarInfo(path)
    info.size = len(data)
    tar.addfile(info, io.BytesIO(data))
for gem, platform in ((name, "arm64-darwin"), (name, "x86_64-linux"), (f"{name}plain", "ruby")):
    spec = f"""--- !ruby/object:Gem::Specification
name: {gem}
version: !ruby/object:Gem::Version
  version: 1.0.0
platform: {platform}
authors:
- DTF
date: 2026-01-01 00:00:00.000000000 Z
dependencies: []
files: []
require_paths:
- lib
rubygems_version: 3.5.0
specification_version: 4
summary: built for {platform}
""".encode()
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as tar:
        member(tar, f"lib/{gem}.rb", b"")
    suffix = "" if platform == "ruby" else f"-{platform}"
    with tarfile.open(f"{out}/{gem}-1.0.0{suffix}.gem", "w") as tar:
        member(tar, "metadata.gz", gzip.compress(spec))
        member(tar, "data.tar.gz", data.getvalue())
PY
for f in "${GEM}-1.0.0-arm64-darwin" "${GEM}-1.0.0-x86_64-linux" "${GEM}plain-1.0.0"; do
  c="$(curl -s --max-time 60 -o "$W/out.json" -w '%{http_code}' -X POST -H "$(auth_header)" \
    -H 'Content-Type: application/octet-stream' --data-binary "@$W/${f}.gem" "$BASE/gems/${R_GEM}/api/v1/gems" || true)"
  case "$c" in 2??) ;; *) setup_failed "push of ${f} answered ${c}" ;; esac
done
pass
# platforms <path> -> the platforms in a JSON answer, sorted
platforms(){
  call "$ADMIN_TOKEN" GET "/gems/${R_GEM}/$1"
  if [ "$CODE" = 200 ]; then jqr '[.[].platform] | sort | join(",")' < "$W/out.json"; else echo "HTTP ${CODE}"; fi
}
# marshal <path> <word>... -> the words found in an answer of Ruby Marshal data
# (its strings are stored as plain bytes), gzip or zlib compressed
marshal(){
  local path="$1"; shift
  call "$ADMIN_TOKEN" GET "/gems/${R_GEM}/${path}"
  [ "$CODE" = 200 ] || { echo "HTTP ${CODE}"; return; }
  python3 - "$W/out.json" "$@" <<'PY'
import sys, zlib
data = zlib.decompress(open(sys.argv[1], "rb").read(), 47)
print(",".join(word for word in sys.argv[2:] if word.encode() in data))
PY
}

begin_test "CONTROL: #7694 a pure Ruby gem is listed as ruby and its quick gemspec is served"
GOT="$(platforms "api/v1/versions/${GEM}plain.json")|$(marshal "quick/Marshal.4.8/${GEM}plain-1.0.0.gemspec.rz" "${GEM}plain")"
if [ "$GOT" = "ruby|${GEM}plain" ]; then pass; else fail "platform|name in the quick gemspec: '${GOT}'"; fi

begin_test "FIX #7694: the version list, the dependency list and the spec indexes carry each gem's platform"
GOT="$(platforms "api/v1/versions/${GEM}.json") $(platforms "api/v1/dependencies?gems=${GEM}")"
IDX="$(marshal specs.4.8.gz arm64-darwin x86_64-linux) $(marshal latest_specs.4.8.gz arm64-darwin x86_64-linux)"
BOTH="arm64-darwin,x86_64-linux"
if [ "$GOT" = "$BOTH $BOTH" ] && [ "$IDX" = "$BOTH $BOTH" ]; then pass
else fail "versions and dependencies: '${GOT}'; specs and latest_specs: '${IDX}'; expected ${BOTH} in all four"; fi

begin_test "FIX #7694: the quick gemspec of a platform is that variant's, and there is none for plain ruby"
GOT=""
for p in arm64-darwin x86_64-linux; do
  GOT="${GOT}$(marshal "quick/Marshal.4.8/${GEM}-1.0.0-${p}.gemspec.rz" "built for arm64-darwin" "built for x86_64-linux")|"
done
call "$ADMIN_TOKEN" GET "/gems/${R_GEM}/quick/Marshal.4.8/${GEM}-1.0.0.gemspec.rz"; GOT="${GOT}${CODE}"
if [ "$GOT" = "built for arm64-darwin|built for x86_64-linux|404" ]; then pass
else fail "arm64-darwin|x86_64-linux|no platform: '${GOT}'"; fi

# =============================================================================
# #7682: scan-policy holds after a policy change
#   H_TWO is held under two policies, H_ONE under one.
# =============================================================================
H_TWO="vm-held-two-${SFX}"; H_ONE="vm-held-one-${SFX}"
# publish_lodash <repository>: a synthetic lodash 4.17.4, its bytes unique per repository
publish_lodash(){
  local d="$W/npm-$1" c
  mkdir -p "$d/package"
  echo '{"name":"lodash","version":"4.17.4","main":"index.js","license":"MIT"}' > "$d/package/package.json"
  echo "module.exports = '$1';" > "$d/package/index.js"
  tar czf "$d/pkg.tgz" -C "$d" package
  base64 -w0 < "$d/pkg.tgz" > "$d/pkg.b64"
  jq -nc --rawfile b "$d/pkg.b64" --argjson s "$(wc -c < "$d/pkg.tgz" | tr -d ' ')" \
    --arg t "$BASE/npm/$1/lodash/-/lodash-4.17.4.tgz" \
    '{name:"lodash","dist-tags":{latest:"4.17.4"},versions:{"4.17.4":{name:"lodash",version:"4.17.4",dist:{tarball:$t}}},
      _attachments:{"lodash-4.17.4.tgz":{content_type:"application/octet-stream",data:$b,length:$s}}}' > "$d/publish.json"
  c="$(curl -s --max-time 60 -o "$W/out.json" -w '%{http_code}' -X PUT -H "$(auth_header)" \
    -H 'Content-Type: application/json' --data-binary "@$d/publish.json" "$BASE/npm/$1/lodash" || true)"
  case "$c" in 2??) ;; *) setup_failed "publish to $1 answered ${c}" ;; esac
}
# policy <repository> <severity> -> sets POLICY
policy(){
  call "$ADMIN_TOKEN" POST /api/v1/security/policies "$(jq -nc --arg n "$1-$2" --arg r "$(repo_id "$1")" --arg s "$2" \
    '{name:$n,repository_id:$r,max_severity:$s,block_unscanned:false,block_on_fail:false}')"
  POLICY="$(jqr '.id // empty' < "$W/out.json")"
  [ -n "$POLICY" ] || setup_failed "create the $2 policy of $1 (HTTP ${CODE})"
  POLICIES+=("$POLICY")
}
artifact_in(){
  psql_q "SELECT a.id FROM artifacts a JOIN repositories r ON r.id = a.repository_id
    WHERE r.key = '$1' AND NOT a.is_deleted AND a.path LIKE '%lodash-4.17.4.tgz' LIMIT 1"
}
hold(){ psql_q "SELECT COALESCE(quarantine_status, 'none') || '/' || COALESCE(quarantine_source, 'none') FROM artifacts WHERE id = '$(artifact_in "$1")'"; }
download(){ curl -s --max-time 60 -o "$W/dl" -w '%{http_code}' -H "$(auth_header)" "$BASE/npm/$1/lodash/-/lodash-4.17.4.tgz" || true; }
held(){ [ "$(hold "$1")" = "quarantined/scan_policy" ]; }
served(){ [ "$(download "$1")" = 200 ]; }

begin_test "setup: lodash 4.17.4 held by a scan policy in two npm repositories"
for r in "$H_TWO" "$H_ONE"; do mk_repo "$r" npm local private; done
policy "$H_TWO" low; P_TWO_LOW="$POLICY"
policy "$H_TWO" high; P_TWO_HIGH="$POLICY"
policy "$H_ONE" low; P_ONE="$POLICY"
for r in "$H_TWO" "$H_ONE"; do
  publish_lodash "$r"
  call "$ADMIN_TOKEN" POST /api/v1/security/scan "{\"artifact_id\":\"$(artifact_in "$r")\"}"
  case "$CODE" in 2??) ;; *) setup_failed "scan in $r answered ${CODE}" ;; esac
done
for r in "$H_TWO" "$H_ONE"; do
  WAIT_UNTIL_INTERVAL=2 wait_until "the hold in $r" "$SCAN_WAIT" held "$r" || setup_failed "no scan-policy hold in $r: $(hold "$r")"
  # A scan still running could place the hold again after it is released.
  scans_done(){ [ "$(psql_q "SELECT count(*) FROM scan_results WHERE artifact_id = '$(artifact_in "$r")' AND status IN ('pending','running')")" = 0 ]; }
  WAIT_UNTIL_INTERVAL=2 wait_until "the scans in $r" "$SCAN_WAIT" scans_done || setup_failed "the scans in $r did not finish"
  c="$(download "$r")"; [ "$c" = 403 ] || setup_failed "the held file in $r answers ${c}"
done
pass

call "$ADMIN_TOKEN" PUT "/api/v1/security/policies/${P_TWO_LOW}" '{"is_enabled":false}'; C_TWO="$CODE"
call "$ADMIN_TOKEN" DELETE "/api/v1/security/policies/${P_ONE}"; C_ONE="$CODE"

begin_test "FIX #7682: deleting the only policy releases the hold"
if [[ "$C_ONE" == 2?? ]] && wait_until "the file in ${H_ONE} served" 45 served "$H_ONE" && ! held "$H_ONE"; then pass
else fail "DELETE ${C_ONE}; the download answers $(download "$H_ONE"), hold $(hold "$H_ONE")" "$(head -c 300 "$W/dl")"; fi

# The releases run one after the other, so the one above comes after this one's.
begin_test "CONTROL: #7682 the hold stays while another enabled policy refuses the artifact"
c="$(download "$H_TWO")"
if [ "$C_TWO" = 200 ] && [ "$c" = 403 ] && held "$H_TWO"; then pass
else fail "PUT ${C_TWO}; the download answers ${c}, hold $(hold "$H_TWO"), expected 403 and quarantined/scan_policy"; fi

begin_test "FIX #7682: disabling the last policy that refuses the artifact releases the hold"
call "$ADMIN_TOKEN" PUT "/api/v1/security/policies/${P_TWO_HIGH}" '{"is_enabled":false}'; C_TWO="$CODE"
if [ "$C_TWO" = 200 ] && wait_until "the file in ${H_TWO} served" 45 served "$H_TWO" && ! held "$H_TWO"; then pass
else fail "PUT ${C_TWO}; the download answers $(download "$H_TWO"), hold $(hold "$H_TWO")" "$(head -c 300 "$W/dl")"; fi

end_suite
