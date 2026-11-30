#!/usr/bin/env bash
# =============================================================================
# tiers/npm-attestations-url-in-repo/oracle.sh  (artifact-keeper#6572)
#   A proxied packument's dist.attestations.url points at the repository, so
#   the pathname npm keeps reaches that repository's attestation endpoint.
# See the manifest for the bug and the gates.
#
# run.sh exported BASE_URL, ADMIN_PASS, RUN_ID, DTF_SLOT, TRIVY_PORT (the
# mock's published control port), RELEASE_GATE=1, JUNIT_OUTPUT_DIR, COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"
: "${DTF_SLOT:?}"; : "${TRIVY_PORT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
set +e

BASE="$BASE_URL"
ORIGIN="$(printf '%s' "$BASE" | sed -E 's#^(https?://[^/]+).*#\1#')"
MOCK="http://127.0.0.1:${TRIVY_PORT}"
# The address the BACKEND reaches the mock at (profiles/upstreams.mock-files.yml).
UP="http://172.16.${DTF_SLOT}.76"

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

# q <s>: <s> as a query value (the mock matches the request path as sent, so a
# %2f in a stored path must reach it as %2f)
q(){ jq -rn --arg s "$1" '$s|@uri'; }
mock_put(){ # <path> <file> [content-type] -> stored byte count
  curl -s --max-time 30 -X PUT --data-binary @"$2" \
    "${MOCK}/__file?path=$(q "$1")&ctype=$(q "${3:-application/octet-stream}")" | jqr '.bytes // empty'
}
up_n(){ curl -s --max-time 5 "${MOCK}/__requests?path=$(q "$1")" | jqr '(.get // 0) + (.head // 0)'; }
auth(){ printf 'Authorization: Bearer %s' "$TOK"; }
# get <url> <out> -> http code
get(){
  rm -f "$2"
  local c
  c="$(curl -s --max-time 60 -o "$2" -w '%{http_code}' -H "$(auth)" -H 'Accept: application/json' "$1" 2>/dev/null || true)"
  [ -f "$2" ] || : > "$2"
  echo "${c:-000}"
}
mk(){ # <json body> -> http code
  curl -s -o "$W/mk.json" -w '%{http_code}' -X POST "$BASE/api/v1/repositories" -H "$(auth)" \
    -H 'Content-Type: application/json' -d "$1"
}
# pathname <url>: what npm keeps of an attestation URL
pathname(){ printf '%s' "$1" | sed -E 's#^[a-zA-Z][a-zA-Z0-9+.-]*://[^/]*##; s#[?\#].*$##'; }

begin_suite "npm-attestations-url-in-repo"

begin_test "setup: admin login, packuments with attestations on the mock, an npm Remote and a Virtual over it"
TOK="$(curl -s -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"${ADMIN_PASS}\"}" | jqr '.access_token // .token // empty')"
[ -n "$TOK" ] || { infra_fail "admin login failed at $BASE"; end_suite; exit 1; }
[ "$(curl -s --max-time 5 "${MOCK}/__readyz" || true)" = "ok" ] || {
  infra_fail "mock upstream not reachable on ${MOCK} (profiles/upstreams.mock-files.yml)"; end_suite; exit 1; }
SUF="$(echo "${RUN_ID##*-}" | tr 'A-Z_' 'a-z-' | tr -cd 'a-z0-9' | tail -c 8)$$"
REMOTE="nau-remote-${SUF}"
VIRT="nau-virt-${SUF}"
PKG="dtfatt${SUF}"                # unscoped
SCOPE="@dtfatt${SUF}"; SNAME="prov"
SPKG="${SCOPE}/${SNAME}"          # scoped
SETUP_ERR=""

# The tarball of the unscoped package (also the bytes of the scoped one)
mkdir -p "$W/pkg/package"
jq -n --arg n "$PKG" '{name:$n,version:"1.0.0"}' > "$W/pkg/package/package.json"
tar -C "$W/pkg" -czf "$W/pkg.tgz" package
INTEGRITY="sha512-$(openssl dgst -sha512 -binary "$W/pkg.tgz" | base64 -w0)"
SHASUM="$(sha1sum "$W/pkg.tgz" | awk '{print $1}')"
# The attestation bundles the upstream serves (only their shape matters here)
bundle(){ jq -nc --arg s "$1" '{attestations:[{predicateType:"https://slsa.dev/provenance/v1",bundle:{dtf:$s}}]}'; }
bundle "${PKG}@1.0.0" > "$W/att.json"
bundle "${SPKG}@1.0.0" > "$W/satt.json"
SPKG_ENC="${SCOPE}%2f${SNAME}"
# packument <name> <encoded spec> <tarball url> -> JSON. 1.0.0 has attestations,
# 0.9.0 has none.
packument(){
  jq -n --arg n "$1" --arg att "${UP}/npm/-/npm/v1/attestations/$2@1.0.0" --arg tb "$3" \
        --arg i "$INTEGRITY" --arg sh "$SHASUM" '{
    name:$n, "dist-tags":{latest:"1.0.0"},
    time:{"0.9.0":"2025-01-01T00:00:00.000Z","1.0.0":"2025-06-01T00:00:00.000Z"},
    versions:{
      "0.9.0":{name:$n,version:"0.9.0",dist:{tarball:$tb,integrity:$i,shasum:$sh}},
      "1.0.0":{name:$n,version:"1.0.0",dist:{tarball:$tb,integrity:$i,shasum:$sh,
        attestations:{url:$att,provenance:{predicateType:"https://slsa.dev/provenance/v1"}}}}}}'
}
packument "$PKG" "$PKG" "${UP}/npm/${PKG}/-/${PKG}-1.0.0.tgz" > "$W/p.json"
packument "$SPKG" "$SPKG_ENC" "${UP}/npm/${SPKG}/-/${SNAME}-1.0.0.tgz" > "$W/sp.json"
[ -n "$(mock_put "/npm/${PKG}" "$W/p.json" application/json)" ] || SETUP_ERR="${SETUP_ERR} mock:packument"
# A scoped name reaches the upstream with its slash encoded or not; serve both.
for p in "/npm/${SPKG_ENC}" "/npm/${SCOPE}%2F${SNAME}" "/npm/${SPKG}"; do
  [ -n "$(mock_put "$p" "$W/sp.json" application/json)" ] || SETUP_ERR="${SETUP_ERR} mock:${p}"
done
[ -n "$(mock_put "/npm/${PKG}/-/${PKG}-1.0.0.tgz" "$W/pkg.tgz")" ] || SETUP_ERR="${SETUP_ERR} mock:tarball"
[ -n "$(mock_put "/npm/-/npm/v1/attestations/${PKG}@1.0.0" "$W/att.json" application/json)" ] || SETUP_ERR="${SETUP_ERR} mock:att"
for p in "${SPKG_ENC}" "${SCOPE}%2F${SNAME}" "${SPKG}"; do
  [ -n "$(mock_put "/npm/-/npm/v1/attestations/${p}@1.0.0" "$W/satt.json" application/json)" ] || SETUP_ERR="${SETUP_ERR} mock:satt"
done
c="$(mk "$(jq -nc --arg k "$REMOTE" --arg u "${UP}/npm/" '{key:$k,name:$k,format:"npm",repo_type:"remote",is_public:false,upstream_url:$u}')")"
case "$c" in 2??) ;; *) SETUP_ERR="${SETUP_ERR} remote:${c}:$(head -c 200 "$W/mk.json")";; esac
c="$(mk "$(jq -nc --arg k "$VIRT" --arg m "$REMOTE" '{key:$k,name:$k,format:"npm",repo_type:"virtual",is_public:false,member_repos:[{repo_key:$m,priority:1}]}')")"
case "$c" in 2??) ;; *) SETUP_ERR="${SETUP_ERR} virtual:${c}:$(head -c 200 "$W/mk.json")";; esac
echo "-- upstream ${UP}/npm/; remote ${REMOTE}; virtual ${VIRT}; packages ${PKG} ${SPKG}"
if [ -n "$SETUP_ERR" ]; then infra_fail "setup failed:${SETUP_ERR}"; end_suite; exit 1; fi
pass

# att_count: attestation requests the mock has seen, any spelling
att_count(){
  local t=0 p n
  for p in "${PKG}" "${SPKG_ENC}" "${SCOPE}%2F${SNAME}" "${SPKG}"; do
    n="$(up_n "/npm/-/npm/v1/attestations/${p}@1.0.0")"; t=$(( t + ${n:-0} ))
  done
  echo "$t"
}

# check_repo <repo key> <package> <path-encoded package> <expected bundle file>
check_repo(){
  local repo="$1" name="$2" enc="$3" want="$4" c url path a0 a1 wantdtf
  c="$(get "$BASE/npm/${repo}/${enc}" "$W/pk.json")"
  url="$(jq -r '.versions["1.0.0"].dist.attestations.url // empty' "$W/pk.json" 2>/dev/null)"
  note "${repo} ${name}: packument ${c}; dist.attestations.url = ${url:-<none>}"
  [ "$c" = "200" ] || { fail_g "${repo}: the packument of ${name} answered ${c}"; return; }
  [ -n "$url" ] || { fail_g "${repo}: ${name}@1.0.0 lost its dist.attestations"; return; }
  path="$(pathname "$url")"
  case "$path" in
    "/npm/${repo}/-/npm/v1/attestations/"*) ;;
    *) fail_g "${repo}: the attestation URL's pathname ${path} is outside /npm/${repo}/ (npm asks ${ORIGIN}${path})";;
  esac
  case "$url" in "${UP}"*) fail_g "${repo}: the attestation URL is still the upstream's";; esac
  a0="$(att_count)"
  c="$(get "${ORIGIN}${path}" "$W/att.out")"
  a1="$(att_count)"
  wantdtf="$(jq -r '.attestations[0].bundle.dtf' "$want")"
  note "${repo} ${name}: GET ${path} -> ${c} $(head -c 160 "$W/att.out"); upstream attestation requests ${a0} -> ${a1}"
  [ "$c" = "200" ] || fail_g "${repo}: npm's request for ${name}'s attestations answered ${c} (E404), want 200"
  [ "${a1:-0}" -gt "${a0:-0}" ] || fail_g "${repo}: the upstream never saw the attestation request for ${name}"
  [ "$(jq -r '.attestations[0].bundle.dtf // empty' "$W/att.out" 2>/dev/null)" = "$wantdtf" ] \
    || fail_g "${repo}: the attestation answer is not the upstream's bundle for ${name}@1.0.0"
}

# -----------------------------------------------------------------------------
begin_test "FIX #6572: through the Remote, dist.attestations.url is in the repository and answers the upstream's bundle"
reset_case
check_repo "$REMOTE" "$PKG" "$PKG" "$W/att.json"
check_repo "$REMOTE" "$SPKG" "$SPKG_ENC" "$W/satt.json"
finish_case "the Remote advertises an attestation URL npm cannot reach"

begin_test "FIX #6572: through a Virtual, dist.attestations.url is in the repository and answers the upstream's bundle"
reset_case
check_repo "$VIRT" "$PKG" "$PKG" "$W/att.json"
check_repo "$VIRT" "$SPKG" "$SPKG_ENC" "$W/satt.json"
finish_case "the Virtual advertises an attestation URL npm cannot reach"

# -----------------------------------------------------------------------------
begin_test "CONTROL: the Remote's and the Virtual's attestation endpoint answer the bundle when asked directly"
reset_case
for r in "$REMOTE" "$VIRT"; do
  c="$(get "$BASE/npm/${r}/-/npm/v1/attestations/${PKG}@1.0.0" "$W/d.out")"
  note "${r}: /-/npm/v1/attestations/${PKG}@1.0.0 -> ${c}"
  [ "$c" = "200" ] && [ "$(jq -r '.attestations[0].bundle.dtf // empty' "$W/d.out" 2>/dev/null)" = "${PKG}@1.0.0" ] \
    || fail_g "${r}: the attestation endpoint answered ${c} $(head -c 160 "$W/d.out")"
done
finish_case "the attestation endpoint itself"

begin_test "CONTROL: provenance is kept, a version without attestations gains none, the tarball matches its integrity"
reset_case
c="$(get "$BASE/npm/${REMOTE}/${PKG}" "$W/pk.json")"
prov="$(jq -r '.versions["1.0.0"].dist.attestations.provenance.predicateType // empty' "$W/pk.json")"
none="$(jq -r '.versions["0.9.0"].dist | has("attestations")' "$W/pk.json")"
tb="$(jq -r '.versions["1.0.0"].dist.tarball // empty' "$W/pk.json")"
note "packument ${c}; provenance ${prov:-<none>}; 0.9.0 has attestations: ${none}; tarball ${tb}"
[ "$prov" = "https://slsa.dev/provenance/v1" ] || fail_g "dist.attestations.provenance was not kept"
[ "$none" = "false" ] || fail_g "0.9.0 gained a dist.attestations"
c="$(get "${ORIGIN}$(pathname "$tb")" "$W/dl.tgz")"
got="sha512-$(openssl dgst -sha512 -binary "$W/dl.tgz" | base64 -w0)"
note "tarball ${c}, integrity match: $([ "$got" = "$INTEGRITY" ] && echo yes || echo no)"
[ "$c" = "200" ] && [ "$got" = "$INTEGRITY" ] || fail_g "the tarball answered ${c} or does not match dist.integrity"
finish_case "the rest of the packument"

end_suite
