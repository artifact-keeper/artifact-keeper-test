#!/usr/bin/env bash
# =============================================================================
# tiers/npm-deprecate/oracle.sh: real `npm deprecate` and un-deprecate against
#   a hosted npm repository, served directly and through a Virtual
#   (artifact-keeper#6365)
# =============================================================================
# run.sh has stood up `storage.filesystem client.npm` with
# RATE_LIMIT_ENABLED=false and exported BASE_URL, DB_CONTAINER, ADMIN_USER,
# ADMIN_PASS, RUN_ID, DTF_SLOT, RELEASE_GATE=1, JUNIT_OUTPUT_DIR, COMMON_SH.
# npm runs inside ak-dtf<slot>-client-npm against http://backend:8080, the
# packument reads are host curl.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${DTF_SLOT:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"

# common.sh enables errexit: every capture below guards its own failure so a
# 400 on main cannot end the oracle without a JUnit case.

SUF="${RUN_ID##*-}-$$"
SLOT="${DTF_SLOT}"
NPM_CTR="ak-dtf${SLOT}-client-npm"
AUTH="${ADMIN_USER}:${ADMIN_PASS}"

HOSTED="npmdep-${SLOT}-${SUF}"
OTHER="npmdepo-${SLOT}-${SUF}"
VIRT="npmdepv-${SLOT}-${SUF}"
PKG="dtfdep"
SCOPED="@dtfd/dep"
MSG="use 1.1.0 (dtf ${SUF})"
SMSG="scoped is gone (dtf ${SUF})"
VMSG="deprecated through the Virtual (dtf ${SUF})"
ABBREV="application/vnd.npm.install-v1+json"

WORK="$(mktemp -d -t dtf-npmdep-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

npm_sh() { docker exec -i "$NPM_CTR" bash -s 2>&1; }
code() { curl -s -o "$WORK/last" -w '%{http_code}' --max-time 60 "$@" 2>/dev/null || echo 000; }

mkrepo() {
  curl -sf --max-time 60 -u "$AUTH" -X POST -H 'Content-Type: application/json' \
    -d "$1" "${BASE_URL}/api/v1/repositories" 2>/dev/null | jq -r '.id // empty' 2>/dev/null || true
}

# The `deprecated` of REPO PKG VERSION as served, `<none>` when absent.
# ACCEPT empty for the full packument.
deprecated_of() { # repo pkg version [accept]
  local hdr=()
  [ -n "${4:-}" ] && hdr=(-H "Accept: $4")
  curl -s --max-time 60 -u "$AUTH" "${hdr[@]}" "${BASE_URL}/npm/$1/$2" 2>/dev/null \
    | jq -r --arg v "$3" '.versions[$v] | if . == null then "<no version>" elif has("deprecated") then .deprecated else "<none>" end' 2>/dev/null \
    || echo "<unreadable>"
}

npmrc_for() { # repo dir
  local b64; b64="$(printf '%s' "$AUTH" | base64 | tr -d '\n')"
  cat <<RCEOF
mkdir -p '$2' && cat > '$2/.npmrc' <<'RC'
registry=http://backend:8080/npm/$1/
@dtfd:registry=http://backend:8080/npm/$1/
//backend:8080/npm/$1/:_auth=${b64}
RC
RCEOF
}

npm_publish() { # repo name version
  local d="/tmp/pub-${SUF}"
  { npmrc_for "$1" "$d"
    cat <<EOS
cd '$d' && rm -rf p && mkdir p && cp .npmrc p/ && cd p
printf '{"name":"%s","version":"%s","license":"MIT","files":["index.js"]}' '$2' '$3' > package.json
printf 'module.exports = "%s@%s";\n' '$2' '$3' > index.js
npm publish --registry 'http://backend:8080/npm/$1/' --no-audit --no-fund 2>&1
EOS
  } | npm_sh
}

# npm deprecate SPEC MESSAGE in REPO; prints npm's output then "rc=<n>".
npm_deprecate() { # repo spec message
  local d="/tmp/dep-${SUF}"
  { npmrc_for "$1" "$d"
    printf "cd '%s' && npm deprecate '%s' '%s' --registry 'http://backend:8080/npm/%s/' 2>&1; echo rc=\$?\n" "$d" "$2" "$3" "$1"
  } | npm_sh
}

npm_install() { # repo spec
  local d="/tmp/inst-${SUF}-$RANDOM"
  { npmrc_for "$1" "$d"
    cat <<EOS
cd '$d' && printf '{"name":"c","version":"0.0.0","private":true}' > package.json
npm install '$2' --registry 'http://backend:8080/npm/$1/' --cache '$d/cache' --no-audit --no-fund --no-package-lock 2>&1
EOS
  } | npm_sh
}

begin_suite "npm-deprecate (#6365)"
auth_admin

# =============================================================================
# SETUP
# =============================================================================
begin_test "SETUP: npm client, two hosted npm repositories and a Virtual over both"
SETUP_ERR=""
docker exec "$NPM_CTR" npm --version >/dev/null 2>&1 || SETUP_ERR="npm missing in ${NPM_CTR};"
HID="$(mkrepo "{\"key\":\"${HOSTED}\",\"name\":\"${HOSTED}\",\"format\":\"npm\",\"repo_type\":\"local\",\"is_public\":false}")"
[ -n "$HID" ] || SETUP_ERR="${SETUP_ERR} create ${HOSTED} failed;"
OID="$(mkrepo "{\"key\":\"${OTHER}\",\"name\":\"${OTHER}\",\"format\":\"npm\",\"repo_type\":\"local\",\"is_public\":false}")"
[ -n "$OID" ] || SETUP_ERR="${SETUP_ERR} create ${OTHER} failed;"
VID="$(mkrepo "{\"key\":\"${VIRT}\",\"name\":\"${VIRT}\",\"format\":\"npm\",\"repo_type\":\"virtual\",\"is_public\":false,\"member_repos\":[{\"repo_key\":\"${HOSTED}\",\"priority\":1},{\"repo_key\":\"${OTHER}\",\"priority\":2}]}")"
[ -n "$VID" ] || SETUP_ERR="${SETUP_ERR} create ${VIRT} failed;"
if [ -z "$SETUP_ERR" ]; then pass; else
  infra_fail "setup could not complete: ${SETUP_ERR}"; end_suite; exit $?
fi

begin_test "CONTROL: real npm publishes ${PKG} 1.0.0 and 1.1.0 and ${SCOPED} 1.0.0, and ${PKG} 0.9.0 to the second member, none deprecated"
PUB_ERR=""
for spec in "${PKG}:1.0.0" "${PKG}:1.1.0" "${SCOPED}:1.0.0"; do
  out="$(npm_publish "$HOSTED" "${spec%:*}" "${spec##*:}")" || PUB_ERR="${PUB_ERR} ${spec}: $(tail -3 <<<"$out" | tr '\n' ' ');"
done
out="$(npm_publish "$OTHER" "$PKG" 0.9.0)" || PUB_ERR="${PUB_ERR} ${PKG}:0.9.0 on ${OTHER}: $(tail -3 <<<"$out" | tr '\n' ' ');"
d0="$(deprecated_of "$HOSTED" "$PKG" 1.0.0)"
# Warm the Virtual's packument cache before any deprecation
v0="$(deprecated_of "$VIRT" "$PKG" 1.0.0)"
if [ -z "$PUB_ERR" ] && [ "$d0" = "<none>" ] && [ "$v0" = "<none>" ]; then pass; else
  infra_fail "npm publish precondition failed: ${PUB_ERR} hosted=${d0} virtual=${v0}"; end_suite; exit $?
fi

# =============================================================================
# npm deprecate
# =============================================================================
out="$(npm_deprecate "$HOSTED" "${PKG}@1.0.0" "$MSG")"
rc="$(grep -o '^rc=[0-9]*' <<<"$out" | tail -1)"

begin_test "FIX #6365: npm deprecate ${PKG}@1.0.0 exits 0"
if [ "$rc" = "rc=0" ]; then pass; else fail "npm deprecate ${rc}" "$(tail -5 <<<"$out")"; fi

begin_test "FIX #6365: the full packument carries the message on 1.0.0 only"
got="$(deprecated_of "$HOSTED" "$PKG" 1.0.0)"; other="$(deprecated_of "$HOSTED" "$PKG" 1.1.0)"
if [ "$got" = "$MSG" ] && [ "$other" = "<none>" ]; then pass; else
  fail "1.0.0 deprecated='${got}' (want '${MSG}'), 1.1.0 deprecated='${other}' (want <none>)"
fi

begin_test "FIX #6365: the abbreviated packument carries the message"
got="$(deprecated_of "$HOSTED" "$PKG" 1.0.0 "$ABBREV")"
if [ "$got" = "$MSG" ]; then pass; else fail "abbreviated 1.0.0 deprecated='${got}' (want '${MSG}')"; fi

begin_test "FIX #6365: the Virtual serves the message in the full and abbreviated packument"
full="$(deprecated_of "$VIRT" "$PKG" 1.0.0)"; abbr="$(deprecated_of "$VIRT" "$PKG" 1.0.0 "$ABBREV")"
if [ "$full" = "$MSG" ] && [ "$abbr" = "$MSG" ]; then pass; else
  fail "Virtual full='${full}', abbreviated='${abbr}' (want '${MSG}')"
fi

begin_test "FIX #6365: real npm install ${PKG}@1.0.0 warns with the message"
out="$(npm_install "$HOSTED" "${PKG}@1.0.0" || true)"
if grep -qiF "deprecated ${PKG}@1.0.0: ${MSG}" <<<"$out"; then pass; else
  fail "no deprecation warning from npm install" "$(tail -5 <<<"$out")"
fi

out="$(npm_deprecate "$HOSTED" "${SCOPED}@1.0.0" "$SMSG")"
begin_test "FIX #6365: npm deprecate on the scoped ${SCOPED}@1.0.0"
got="$(deprecated_of "$HOSTED" "$SCOPED" 1.0.0)"
if [ "$got" = "$SMSG" ]; then pass; else
  fail "scoped 1.0.0 deprecated='${got}' (want '${SMSG}')" "$(tail -3 <<<"$out")"
fi

# =============================================================================
# un-deprecate
# =============================================================================
out="$(npm_deprecate "$HOSTED" "${PKG}@1.0.0" "")"
begin_test "FIX #6365: npm deprecate ${PKG}@1.0.0 \"\" clears the message, hosted and through the Virtual"
h="$(deprecated_of "$HOSTED" "$PKG" 1.0.0)"; ha="$(deprecated_of "$HOSTED" "$PKG" 1.0.0 "$ABBREV")"
v="$(deprecated_of "$VIRT" "$PKG" 1.0.0)"
if grep -q '^rc=0' <<<"$out" && [ "$h" = "<none>" ] && [ "$ha" = "<none>" ] && [ "$v" = "<none>" ]; then pass; else
  fail "after un-deprecate: hosted='${h}', abbreviated='${ha}', virtual='${v}' (want <none>), npm $(grep -o '^rc=[0-9]*' <<<"$out")" "$(tail -3 <<<"$out")"
fi

# =============================================================================
# through the Virtual: npm sends the merged packument, 0.9.0 lives on the
# second member
# =============================================================================
out="$(npm_deprecate "$VIRT" "${PKG}@1.1.0" "$VMSG")"
begin_test "FIX #6365: npm deprecate ${PKG}@1.1.0 through the Virtual, whose packument also lists the second member's 0.9.0"
h="$(deprecated_of "$HOSTED" "$PKG" 1.1.0)"; o="$(deprecated_of "$OTHER" "$PKG" 0.9.0)"
if grep -q '^rc=0' <<<"$out" && [ "$h" = "$VMSG" ] && [ "$o" = "<none>" ]; then pass; else
  fail "through the Virtual: npm $(grep -o '^rc=[0-9]*' <<<"$out"), hosted 1.1.0='${h}' (want '${VMSG}'), second member 0.9.0='${o}' (want <none>)" "$(tail -3 <<<"$out")"
fi

# =============================================================================
# what stays refused
# =============================================================================
begin_test "CONTROL: an attachment-less PUT naming an unpublished version answers 400 and changes nothing"
body="$(jq -nc --arg n "$PKG" '{name:$n, versions:{"1.0.0":{deprecated:"x"}, "9.9.9":{deprecated:"x"}}}')"
st="$(code -u "$AUTH" -X PUT -H 'Content-Type: application/json' -d "$body" "${BASE_URL}/npm/${HOSTED}/${PKG}")"
got="$(deprecated_of "$HOSTED" "$PKG" 1.0.0)"
if [ "$st" = "400" ] && [ "$got" = "<none>" ]; then pass; else
  fail "PUT -> ${st} (want 400), 1.0.0 deprecated='${got}' (want <none>)" "$(head -c 300 "$WORK/last" 2>/dev/null || true)"
fi

end_suite
