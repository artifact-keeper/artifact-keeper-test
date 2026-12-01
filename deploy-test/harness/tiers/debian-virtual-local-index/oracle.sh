#!/usr/bin/env bash
# =============================================================================
# tiers/debian-virtual-local-index/oracle.sh (artifact-keeper#6548)
# =============================================================================
# See the manifest for the bug and the gates.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${DTF_SLOT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
set +e

CAPT="ak-dtf${DTF_SLOT}-client-apt"
INT="http://backend:8080"
SUF="$(echo "${RUN_ID##*-}" | tr 'A-Z_' 'a-z-' | tr -cd 'a-z0-9' | tail -c 8)$$"
A="dvia-${SUF}"; B="dvib-${SUF}"; H="dvih-${SUF}"; V="dviv-${SUF}"; E="dvie-${SUF}"
DIST="stable"
PK="main/binary-all/Packages"
VER="1.0-${SUF}"

WORK="$(mktemp -d -t dtf-dvi-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

AUTHZ=()
call() { # METHOD PATH BODY -> http code, body in $WORK/call.out
  local c
  c="$(curl -s --max-time 60 -o "$WORK/call.out" -w '%{http_code}' -X "$1" "${AUTHZ[@]}" \
        -H 'Content-Type: application/json' -d "$3" "${BASE_URL}$2" 2>/dev/null)"
  echo "${c:-000}"
}
mkrepo() { # KEY TYPE PUBLIC -> http code
  call POST /api/v1/repositories \
    "{\"key\":\"$1\",\"name\":\"$1\",\"format\":\"debian\",\"repo_type\":\"$2\",\"is_public\":$3}"
}
build_deb() { # NAME TAG -> file in $WORK/<TAG>/, echoes the file name
  local deb="$1_${VER}_all.deb"
  docker exec "$CAPT" bash -c "set -e; umask 0022
rm -rf /tmp/b-$2 && mkdir -p /tmp/b-$2/DEBIAN /tmp/b-$2/usr/share/$1
echo 'DTF-$2-${SUF}' > /tmp/b-$2/usr/share/$1/marker.txt
printf 'Package: $1\nVersion: ${VER}\nArchitecture: all\nMaintainer: DTF <dtf@example.invalid>\nDescription: DTF virtual local index marker\n' > /tmp/b-$2/DEBIAN/control
dpkg-deb --root-owner-group --build /tmp/b-$2 /tmp/$2.deb >/dev/null" >/dev/null 2>&1 \
    && mkdir -p "$WORK/$2" && docker cp "${CAPT}:/tmp/$2.deb" "$WORK/$2/${deb}" >/dev/null 2>&1
  [ -s "$WORK/$2/${deb}" ] && echo "$deb"
}
put_deb() { # REPO NAME TAG FILE -> http code
  curl -s --max-time 60 -o /dev/null -w '%{http_code}' -X PUT "${AUTHZ[@]}" --upload-file "$WORK/$3/$4" \
    "${BASE_URL}/debian/$1/pool/main/d/$2/$4" 2>/dev/null || echo 000
}
get() { # PATH OUT [curl args...] -> http code (anonymous unless args add auth)
  local p="$1" o="$2"; shift 2
  curl -s --max-time 60 -o "$o" -w '%{http_code}' "$@" "${BASE_URL}${p}" 2>/dev/null || echo 000
}
has_pkg() { grep -qx "Package: $1" "$2" 2>/dev/null; }
# stanza_sha <Packages file> <package> -> that stanza's SHA256
stanza_sha() { awk -v p="Package: $2" '$0 == p {s=1} s && /^SHA256: / {print $2; exit} /^$/ {s=0}' "$1"; }

begin_suite "debian-virtual-local-index (#6548)"
auth_admin >/dev/null 2>&1
AUTHZ=(-H "Authorization: Bearer ${ADMIN_TOKEN}")

begin_test "SETUP: Locals A and B (public), H (private), a public signed Virtual over A, B, H, an empty Virtual"
ERR=""
for spec in "$A:local:true" "$B:local:true" "$H:local:false" "$V:virtual:true" "$E:virtual:true"; do
  IFS=: read -r k t p <<<"$spec"
  c="$(mkrepo "$k" "$t" "$p")"; case "$c" in 200|201) ;; *) ERR+=" create ${k} -> ${c};" ;; esac
done
prio=1
for m in "$A" "$B" "$H"; do
  c="$(call POST "/api/v1/repositories/${V}/members" "{\"member_key\":\"${m}\",\"priority\":${prio}}")"
  case "$c" in 200|201|204) ;; *) ERR+=" member ${m} -> ${c};" ;; esac
  prio=$((prio + 1))
done
DA="$(build_deb dtf-dvia a)"; DB="$(build_deb dtf-dvib b)"; DH="$(build_deb dtf-dvihidden h)"
DSA="$(build_deb dtf-dvishared sa)"; DSB="$(build_deb dtf-dvishared sb)"
for f in "$DA" "$DB" "$DH" "$DSA" "$DSB"; do [ -n "$f" ] || ERR+=" dpkg-deb build failed;"; done
SHA_SA="$(sha256sum "$WORK/sa/${DSA}" 2>/dev/null | cut -d' ' -f1)"
SHA_SB="$(sha256sum "$WORK/sb/${DSB}" 2>/dev/null | cut -d' ' -f1)"
[ -n "$SHA_SA" ] && [ "$SHA_SA" != "$SHA_SB" ] || ERR+=" the two shared builds are not distinct;"
for up in "$A:dtf-dvia:a:$DA" "$A:dtf-dvishared:sa:$DSA" "$B:dtf-dvib:b:$DB" "$B:dtf-dvishared:sb:$DSB" "$H:dtf-dvihidden:h:$DH"; do
  IFS=: read -r repo pkg tag file <<<"$up"
  c="$(put_deb "$repo" "$pkg" "$tag" "$file")"; case "$c" in 200|201) ;; *) ERR+=" upload ${file} to ${repo} -> ${c};" ;; esac
done
VID="$(curl -s --max-time 30 "${AUTHZ[@]}" "${BASE_URL}/api/v1/repositories/${V}" | jq -r '.id // empty')"
KID="$(curl -s --max-time 30 -X POST "${AUTHZ[@]}" -H 'Content-Type: application/json' \
  -d "{\"name\":\"dvi-${SUF}\",\"key_type\":\"gpg\",\"algorithm\":\"rsa4096\"}" "${BASE_URL}/api/v1/signing/keys" | jq -r '.id // empty')"
[ -n "$VID" ] && [ -n "$KID" ] || ERR+=" signing key (repo ${VID:-?}, key ${KID:-?});"
c="$(call POST "/api/v1/signing/repositories/${VID}/config" "{\"signing_key_id\":\"${KID}\",\"sign_metadata\":true}")"
[ "$c" = "200" ] || ERR+=" attach key -> ${c};"
if [ -z "$ERR" ]; then pass; else infra_fail "setup could not complete:${ERR}" "$(head -c 300 "$WORK/call.out")"; end_suite; exit $?; fi

begin_test "CONTROL: each Local lists its own packages; H's index is not served anonymously"
ca="$(get "/debian/${A}/dists/${DIST}/${PK}" "$WORK/a.pk")"
cb="$(get "/debian/${B}/dists/${DIST}/${PK}" "$WORK/b.pk")"
ch="$(get "/debian/${H}/dists/${DIST}/${PK}" "$WORK/h.pk")"
if [ "$ca" = "200" ] && has_pkg dtf-dvia "$WORK/a.pk" && has_pkg dtf-dvishared "$WORK/a.pk" \
   && [ "$cb" = "200" ] && has_pkg dtf-dvib "$WORK/b.pk" && has_pkg dtf-dvishared "$WORK/b.pk" \
   && [ "$ch" != "200" ]; then pass
else fail "A ${ca} ($(grep -c '^Package:' "$WORK/a.pk" 2>/dev/null) pkgs), B ${cb} ($(grep -c '^Package:' "$WORK/b.pk" 2>/dev/null) pkgs), H anonymous ${ch}"; fi

cv="$(get "/debian/${V}/dists/${DIST}/${PK}" "$WORK/v.pk")"
ci="$(get "/debian/${V}/dists/${DIST}/InRelease" "$WORK/v.inrel")"

begin_test "CONTROL: the Virtual's InRelease is clearsigned"
if [ "$ci" = "200" ] && grep -q 'BEGIN PGP SIGNED MESSAGE' "$WORK/v.inrel"; then pass
else fail "InRelease ${ci}: $(head -c 200 "$WORK/v.inrel")"; fi

begin_test "FIX #6548: the Virtual's Packages lists both readable members' packages"
if [ "$cv" = "200" ] && has_pkg dtf-dvia "$WORK/v.pk" && has_pkg dtf-dvib "$WORK/v.pk"; then pass
else fail "#6548: Virtual Packages ${cv}, $(grep -c '^Package:' "$WORK/v.pk" 2>/dev/null) packages: $(grep '^Package:' "$WORK/v.pk" 2>/dev/null | tr '\n' ' ')"; fi

begin_test "FIX #6548: a pool path both members hold is listed once, with the first member's copy, and served as that copy"
n="$(grep -cx 'Package: dtf-dvishared' "$WORK/v.pk" 2>/dev/null)"
listed="$(stanza_sha "$WORK/v.pk" dtf-dvishared)"
cd_="$(get "/debian/${V}/pool/main/d/dtf-dvishared/${DSA}" "$WORK/v.shared.deb")"
served="$(sha256sum "$WORK/v.shared.deb" 2>/dev/null | cut -d' ' -f1)"
if [ "$n" = "1" ] && [ "$listed" = "$SHA_SA" ] && [ "$cd_" = "200" ] && [ "$served" = "$listed" ]; then pass
else fail "#6548: dtf-dvishared listed ${n:-0}x, SHA256 ${listed:-none} (A ${SHA_SA}, B ${SHA_SB}); served ${cd_} ${served:-none}"; fi

begin_test "FIX #6548: the member the caller cannot read is left out, and is in the admin's read of the same index"
cva="$(get "/debian/${V}/dists/${DIST}/${PK}" "$WORK/v.admin.pk" "${AUTHZ[@]}")"
if [ "$cv" = "200" ] && ! grep -q 'dtf-dvihidden' "$WORK/v.pk" \
   && [ "$cva" = "200" ] && has_pkg dtf-dvihidden "$WORK/v.admin.pk" && has_pkg dtf-dvia "$WORK/v.admin.pk"; then pass
else fail "#6548: anonymous ${cv} lists hidden: $(grep -c dtf-dvihidden "$WORK/v.pk" 2>/dev/null); admin ${cva} packages: $(grep '^Package:' "$WORK/v.admin.pk" 2>/dev/null | tr '\n' ' ')"; fi

begin_test "FIX #6548: InRelease names the SHA256 and size of the Packages bytes served"
line=" $(sha256sum "$WORK/v.pk" | cut -d' ' -f1) $(wc -c < "$WORK/v.pk" | tr -d ' ') ${PK}"
# The SHA256 block of the signed text: the lines after `SHA256:` up to the next field.
sha_block="$(awk '/^SHA256:/ {s=1; next} s && /^[^ ]/ {s=0} s' "$WORK/v.inrel")"
if [ "$ci" = "200" ] && [ "$cv" = "200" ] && has_pkg dtf-dvia "$WORK/v.pk" && printf '%s\n' "$sha_block" | grep -qxF -- "$line"; then pass
else fail "#6548: want '${line}' in InRelease SHA256 (Packages ${cv}, $(grep -c '^Package:' "$WORK/v.pk" 2>/dev/null) pkgs)" "$(printf '%s\n' "$sha_block" | grep binary-all)"; fi

begin_test "FIX #6548: a verifying apt-get install through the Virtual installs both members' packages and cannot locate the hidden one"
gk="$(get "/debian/${V}/dists/${DIST}/gpg-key.asc" "$WORK/v.key")"
docker exec "$CAPT" mkdir -p /etc/apt/keyrings >/dev/null 2>&1
docker cp "$WORK/v.key" "${CAPT}:/etc/apt/keyrings/dtf-dvi.asc" >/dev/null 2>&1
out="$(docker exec "$CAPT" bash -c "export DEBIAN_FRONTEND=noninteractive
rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
echo 'deb [signed-by=/etc/apt/keyrings/dtf-dvi.asc] ${INT}/debian/${V} ${DIST} main' > /etc/apt/sources.list.d/dtf-dvi.list
timeout 120 apt-get -o Acquire::Check-Valid-Until=false update 2>&1 | tail -4 || exit 3
timeout 120 apt-get -y install dtf-dvia dtf-dvib 2>&1 | tail -3 || exit 4
cat /usr/share/dtf-dvia/marker.txt /usr/share/dtf-dvib/marker.txt
if timeout 60 apt-get -y install dtf-dvihidden >/tmp/hidden.log 2>&1; then echo HIDDEN-INSTALLED; else grep -m1 'Unable to locate' /tmp/hidden.log; fi" 2>&1)"
if [ "$gk" = "200" ] && echo "$out" | grep -q "DTF-a-${SUF}" && echo "$out" | grep -q "DTF-b-${SUF}" \
   && ! echo "$out" | grep -q HIDDEN-INSTALLED && echo "$out" | grep -q 'Unable to locate'; then pass
else fail "#6548: apt through the Virtual (gpg-key.asc ${gk})" "$(echo "$out" | tail -12)"; fi

begin_test "FIX #6548: a Virtual with no members answers 404 instead of an empty index"
# As admin, as artifact-keeper-test#961 asks it: an anonymous caller facing no
# readable member may get a challenge instead.
ce="$(get "/debian/${E}/dists/${DIST}/${PK}" "$WORK/e.pk" "${AUTHZ[@]}")"
if [ "$ce" = "404" ]; then pass; else fail "#6548: empty Virtual Packages answered ${ce}: $(head -c 200 "$WORK/e.pk")"; fi

end_suite
