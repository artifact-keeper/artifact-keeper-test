#!/usr/bin/env bash
# =============================================================================
# tiers/presigned-download-filename/oracle.sh (artifact-keeper#6495)
# =============================================================================
# run.sh has stood up storage.s3 + storage.s3-presigned and exported BASE_URL,
# DB_CONTAINER, ADMIN_USER, ADMIN_PASS, RUN_ID, DTF_SLOT, S3_PORT,
# RELEASE_GATE=1, JUNIT_OUTPUT_DIR, COMMON_SH. See the manifest for the gates.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${S3_PORT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
# common.sh turns on errexit; every probe here is judged by its assertion.
set +e

SUF="$(echo "${RUN_ID##*-}" | tr -cd '0-9' | tail -c 8)$$"
SLOT="${DTF_SLOT:-x}"
GREPO="pdfn-${SLOT}-${SUF}"
PUBLIC_HOSTPORT="127.0.0.1:${S3_PORT}"
NAME_A="report-${SUF}.tar.gz"
PATH_A="releases/v1/${NAME_A}"
NAME_B="notes-${SUF}.txt"
PATH_B="docs/${NAME_B}"

WORK="$(mktemp -d -t dtf-pdfn-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

code_to_file() { # URL OUTFILE [curl args...]
  local url="$1" out="$2"; shift 2
  local c; c="$(curl -s -o "$out" -w '%{http_code}' "${CURL_TIMEOUT_ARGS[@]}" "$@" "$url" 2>/dev/null)"
  echo "${c:-000}"
}
is_2xx() { case "$1" in 2??) return 0 ;; *) return 1 ;; esac; }
sha_of() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1 || true; }
hdr() { grep -i "^${2}:" "$1" 2>/dev/null | head -1 | cut -d' ' -f2- | tr -d '\r' || true; }
loc_hostport() { printf '%s' "$1" | sed -E 's#^[a-z]+://([^/]+)/.*#\1#'; }
qparam() { # URL NAME -> decoded query value
  python3 -c 'import sys,urllib.parse as u; q=u.parse_qs(u.urlsplit(sys.argv[1]).query); print(q.get(sys.argv[2],[""])[0])' "$1" "$2" 2>/dev/null
}
with_param() { # URL NAME VALUE -> URL with NAME replaced by VALUE
  python3 -c 'import sys,urllib.parse as u
s=u.urlsplit(sys.argv[1]); q=[(k,(sys.argv[3] if k==sys.argv[2] else v)) for k,v in u.parse_qsl(s.query,keep_blank_values=True)]
print(u.urlunsplit(s._replace(query=u.urlencode(q,quote_via=u.quote))))' "$1" "$2" "$3" 2>/dev/null
}

begin_suite "presigned-download-filename"
auth_admin
AUTHZ=(-H "Authorization: Bearer ${ADMIN_TOKEN}")

# =============================================================================
begin_test "SETUP: a generic repository on S3 with two artifacts under nested paths"
SF=""
c="$(code_to_file "${BASE_URL}/api/v1/repositories" "${WORK}/mk.json" -X POST "${AUTHZ[@]}" -H 'Content-Type: application/json' \
      -d "{\"key\":\"${GREPO}\",\"name\":\"${GREPO}\",\"format\":\"generic\",\"repo_type\":\"local\",\"is_public\":false}")"
is_2xx "$c" || SF="${SF} create=${c}"
head -c 40000 /dev/urandom > "${WORK}/a.bin"
printf 'dtf presigned-download-filename %s\n' "$SUF" > "${WORK}/b.bin"
for spec in "a.bin:${PATH_A}" "b.bin:${PATH_B}"; do
  c="$(code_to_file "${BASE_URL}/api/v1/repositories/${GREPO}/artifacts/${spec#*:}" /dev/null -X PUT "${AUTHZ[@]}" \
        -H 'Content-Type: application/octet-stream' --data-binary "@${WORK}/${spec%%:*}")"
  is_2xx "$c" || SF="${SF} upload ${spec#*:}=${c}"
done
if [ -n "$SF" ]; then infra_fail "setup failed:${SF}" "$(head -c 300 "${WORK}/mk.json" 2>/dev/null)"; end_suite; exit $?; fi
pass

# redirect PATH TAG -> code; Location in $WORK/TAG.loc
redirect() {
  local c
  c="$(code_to_file "${BASE_URL}/api/v1/repositories/${GREPO}/download/${1}" /dev/null -D "${WORK}/${2}.h" "${AUTHZ[@]}")"
  hdr "${WORK}/${2}.h" location > "${WORK}/${2}.loc"
  echo "$c"
}
follow() { # URL TAG -> code; headers $WORK/TAG.fh, body $WORK/TAG.out (no backend credentials)
  local c; c="$(curl -s -o "${WORK}/${2}.out" -D "${WORK}/${2}.fh" -w '%{http_code}' --max-time 30 "$1" 2>/dev/null)"
  echo "${c:-000}"
}

CA="$(redirect "$PATH_A" a)"; LA="$(cat "${WORK}/a.loc")"
FA="$(follow "$LA" a)"
CB="$(redirect "$PATH_B" b)"; LB="$(cat "${WORK}/b.loc")"
FB="$(follow "$LB" b)"

# =============================================================================
begin_test "CONTROL: the download answers 302 to a SigV4 URL on the public endpoint, and the URL serves the exact bytes"
if [ "$CA" = "302" ] && printf '%s' "$LA" | grep -q 'X-Amz-Signature=' && [ "$(loc_hostport "$LA")" = "$PUBLIC_HOSTPORT" ] \
   && [ "$FA" = "200" ] && [ "$(sha_of "${WORK}/a.out")" = "$(sha_of "${WORK}/a.bin")" ] \
   && [ "$CB" = "302" ] && [ "$FB" = "200" ] && cmp -s "${WORK}/b.out" "${WORK}/b.bin"; then pass; else
  fail "a: download=${CA} follow=${FA} host=$(loc_hostport "$LA") (want 302, 200, ${PUBLIC_HOSTPORT}, exact bytes); b: download=${CB} follow=${FB}" \
    "Location a: ${LA:0:300}"
fi

# =============================================================================
begin_test "FIX #6495: the object store answers Content-Disposition: attachment; filename=\"<name>\" for the redirected download"
DA="$(hdr "${WORK}/a.fh" content-disposition)"; DB="$(hdr "${WORK}/b.fh" content-disposition)"
case "$DA" in "attachment; filename=\"${NAME_A}\""*) OKA=1 ;; *) OKA=0 ;; esac
case "$DB" in "attachment; filename=\"${NAME_B}\""*) OKB=1 ;; *) OKB=0 ;; esac
if [ "$FA" = "200" ] && [ "$FB" = "200" ] && [ "$OKA" = 1 ] && [ "$OKB" = 1 ]; then pass; else
  fail "Content-Disposition a='${DA}' (want attachment; filename=\"${NAME_A}\"), b='${DB}' (want attachment; filename=\"${NAME_B}\"); follow a=${FA} b=${FB}. Pre-#6495 the store answered without it and a browser saved the digest key" \
    "Location a: ${LA:0:400}"
fi

# =============================================================================
begin_test "FIX #6495: the file name is part of the signature: the same URL naming another file is refused 403"
SIGNED="$(qparam "$LA" response-content-disposition)"
TAMPERED="$(with_param "$LA" response-content-disposition 'attachment; filename="evil.exe"')"
FT="000"
[ -n "$SIGNED" ] && FT="$(follow "$TAMPERED" t)"
if [ "$SIGNED" = "attachment; filename=\"${NAME_A}\"" ] && [ "$FT" = "403" ]; then pass; else
  fail "signed response-content-disposition='${SIGNED}' (want attachment; filename=\"${NAME_A}\"); tampered URL -> ${FT} (want 403)" \
    "tampered: ${TAMPERED:0:300} body: $(head -c 200 "${WORK}/t.out" 2>/dev/null)"
fi

end_suite
