#!/usr/bin/env bash
# =============================================================================
# tiers/vscode-hosted-gallery-flags/oracle.sh (artifact-keeper#6514)
# =============================================================================
# See the manifest for the bug and the gates.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"; : "${DTF_DIR:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
# common.sh turns on errexit; a failing client command is an observation here.
set +e

BASE="$BASE_URL"
MAKE_VSIX="${DTF_DIR}/harness/tiers/vscode-gallery-protocol/fixtures/make_vsix.py"
WORK="$(mktemp -d -t dtf-vgf-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
SUF="$(echo "${RUN_ID##*-}" | tr 'A-Z_' 'a-z-' | tr -cd 'a-z0-9' | tail -c 8)$$"
H="vgf-h-${SUF}"
V="vgf-v-${SUF}"
P="dtfflags"

jqr(){ jq -r "$1" 2>/dev/null || true; }
basic(){ printf 'Authorization: Basic %s' "$(printf '%s:%s' admin "$ADMIN_PASS" | base64 | tr -d '\n')"; }
mk(){ # <key> <type> -> HTTP code
  curl -s --max-time 30 -o /dev/null -w '%{http_code}' -X POST "$BASE/api/v1/repositories" -H "$(basic)" \
    -H 'Content-Type: application/json' \
    -d "$(jq -nc --arg k "$1" --arg t "$2" '{key:$k,name:$k,format:"vscode",repo_type:$t,is_public:true}')" || echo 000
}
publish(){ # <repo> <file> -> HTTP code
  curl -s --max-time 60 -o "$WORK/pub.o" -w '%{http_code}' -X POST -H "$(basic)" \
    -H 'Content-Type: application/octet-stream' --data-binary @"$2" \
    "$BASE/vscode/$1/api/extensions" 2>/dev/null || echo 000
}
gq(){ # <repo> <json body> <out> -> HTTP code (anonymous, as VS Code asks)
  curl -s --max-time 60 -o "$3" -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
    -H 'Accept: application/json;api-version=3.0-preview.1' \
    -d "$2" "$BASE/vscode/$1/gallery/extensionquery" 2>/dev/null || echo 000
}
q_name(){ jq -cn --arg v "$1" --argjson f "$2" '{filters:[{criteria:[{filterType:7,value:$v}],pageNumber:1,pageSize:10}],flags:$f}'; }
q_search(){ jq -cn --arg v "$1" --argjson f "$2" '{filters:[{criteria:[{filterType:8,value:"Microsoft.VisualStudio.Code"},{filterType:10,value:$v}],pageNumber:1,pageSize:50,sortBy:0,sortOrder:0}],flags:$f}'; }
# flags_of <out> -> one line per extension: "<publisher>.<name> <type of flags> <flags>"
flags_of(){ jq -r '.results[0].extensions[]? | "\(.publisher.publisherName).\(.extensionName) \(.flags | type) \(.flags)"' "$1" 2>/dev/null; }
# all_public <out> -> 0 when the answer lists at least one extension and every one has flags "public"
all_public(){ jq -e '(.results[0].extensions | length) > 0 and all(.results[0].extensions[]; .flags == "public")' "$1" >/dev/null 2>&1; }

begin_suite "vscode-hosted-gallery-flags (#6514, #7329)"

begin_test "setup: a hosted vscode repository with one published extension, a Virtual over it"
ERR=""
python3 -I "$MAKE_VSIX" "$WORK/a.vsix" "$P" flagsdemo 1.2.0 --description "flags demo" >/dev/null 2>&1 || ERR+=" vsix;"
[ -s "$WORK/a.vsix" ] || ERR+=" vsix missing;"
case "$(mk "$H" local)" in 200|201) ;; *) ERR+=" create ${H};" ;; esac
case "$(mk "$V" virtual)" in 200|201) ;; *) ERR+=" create ${V};" ;; esac
c="$(curl -s --max-time 30 -o /dev/null -w '%{http_code}' -X POST "$BASE/api/v1/repositories/${V}/members" -H "$(basic)" \
  -H 'Content-Type: application/json' -d "{\"member_key\":\"${H}\",\"priority\":1}")"
case "$c" in 2*) ;; *) ERR+=" member -> ${c};" ;; esac
c="$(publish "$H" "$WORK/a.vsix")"
case "$c" in 2*) ;; *) ERR+=" publish -> ${c}: $(head -c 200 "$WORK/pub.o");" ;; esac
if [ -n "$ERR" ]; then infra_fail "setup failed:${ERR}"; end_suite; exit $?; fi
pass

cn="$(gq "$H" "$(q_name "${P}.flagsdemo" 19)" "$WORK/name.json")"
cs="$(gq "$H" "$(q_search flagsdemo 914)" "$WORK/search.json")"
cv="$(gq "$V" "$(q_search flagsdemo 914)" "$WORK/virt.json")"

begin_test "CONTROL: the hosted gallery lists the extension by name and by search, with its version and VSIX asset"
v_name="$(jqr '.results[0].extensions[0].versions[0].version // empty' < "$WORK/name.json")"
asset="$(jqr '[.results[0].extensions[0].versions[0].files[]? | select(.assetType == "Microsoft.VisualStudio.Services.VSIXPackage")] | length' < "$WORK/name.json")"
ids="$(jqr '[.results[0].extensions[]? | .publisher.publisherName + "." + .extensionName] | join(",")' < "$WORK/search.json")"
if [ "$cn" = "200" ] && [ "$v_name" = "1.2.0" ] && [ "${asset:-0}" -ge 1 ] && [ "$cs" = "200" ] && [ "$ids" = "${P}.flagsdemo" ]; then pass
else fail "by name ${cn} version=${v_name:-none} vsix-assets=${asset:-0}; search ${cs} ids=${ids:-none}" "$(head -c 600 "$WORK/name.json")"; fi

begin_test "FIX #6514: a hosted extensionquery by name answers \"flags\":\"public\" on every extension"
if [ "$cn" = "200" ] && all_public "$WORK/name.json"; then pass
else fail "#6514: by-name answer ${cn}, flags: $(flags_of "$WORK/name.json" | tr '\n' ';')"; fi

begin_test "FIX #6514: VS Code's own search query (flags 914) on the hosted repo answers \"flags\":\"public\""
if [ "$cs" = "200" ] && all_public "$WORK/search.json"; then pass
else fail "#6514: search answer ${cs}, flags: $(flags_of "$WORK/search.json" | tr '\n' ';')"; fi

begin_test "FIX #6514: a Virtual over the hosted repository answers \"flags\":\"public\" too"
if [ "$cv" = "200" ] && all_public "$WORK/virt.json"; then pass
else fail "#6514: virtual answer ${cv}, flags: $(flags_of "$WORK/virt.json" | tr '\n' ';')" "$(head -c 400 "$WORK/virt.json")"; fi

begin_test "FIX #7329: latest keeps the newest listed build of each platform on Local and Virtual"
ERR=""
for build in 1.0.0:linux-x64 2.0.0:darwin-arm64 3.0.0:linux-x64; do
  file="$WORK/$build.vsix"
  python3 -I "$MAKE_VSIX" "$file" "$P" platforms "${build%:*}" --target "${build#*:}" || ERR+=" fixture $build;"
  c="$(publish "$H" "$file")"
  case "$c" in 2*) ;; *) ERR+=" publish $build -> $c;" ;; esac
done
if [ -n "$ERR" ]; then infra_fail "platform setup failed:$ERR"; end_suite; exit $?; fi

# Compare the complete set, so a response with both Linux releases fails too.
builds_of(){
  jq -r '(.results[0].extensions[0] // .) | [.versions[] | .version + ":" + .targetPlatform] | sort | join(",")' "$1"
}
expected="2.0.0:darwin-arm64,3.0.0:linux-x64"
for repo in "$H" "$V"; do
  c="$(curl -s --max-time 30 -o "$WORK/latest.json" -w '%{http_code}' "$BASE/vscode/$repo/gallery/$P/platforms/latest")"
  got="$(builds_of "$WORK/latest.json")"
  echo "$repo latest HTTP $c: $got"
  if [ "$c" != 200 ] || [ "$got" != "$expected" ]; then ERR+=" $repo latest ($c) $got;"; fi
  for flags in 515 3; do
    want="$expected"
    if [ "$flags" = 3 ]; then want="1.0.0:linux-x64,$expected"; fi
    c="$(gq "$repo" "$(q_name "$P.platforms" "$flags")" "$WORK/platforms.json")"
    got="$(builds_of "$WORK/platforms.json")"
    echo "$repo flags $flags HTTP $c: $got"
    if [ "$c" != 200 ] || [ "$got" != "$want" ]; then ERR+=" $repo flags $flags ($c) $got;"; fi
  done
done
if [ -z "$ERR" ]; then pass; else fail "unexpected platform builds:$ERR"; fi

end_suite
