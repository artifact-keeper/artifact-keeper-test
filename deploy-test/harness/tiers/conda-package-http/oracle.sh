#!/usr/bin/env bash
# =============================================================================
# tiers/conda-package-http/oracle.sh: keep-alive, HTTP/2 and resumable
# downloads on the conda package route, direct and behind the stock Caddy
# (artifact-keeper#4183)
# =============================================================================
# run.sh has stood up storage.filesystem + proxy.stock-caddy and exported
# BASE_URL, DB_CONTAINER, COMMON_SH, DTF_DIR, DTF_SLOT, RUN_ID. See the
# manifest for the design.
#
# Clients run in containers on the slot network (curlimages/curl), so the
# backend is http://backend:8080 and Caddy is http://caddy; TLS goes to Caddy
# as https://localhost from inside Caddy's own network namespace (the stock
# Caddyfile's SITE_ADDRESS). A probe container sharing the backend's network
# namespace reads its TCP PassiveOpens: the connections the backend accepted.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${DB_CONTAINER:?}"; : "${COMMON_SH:?}"; : "${DTF_DIR:?}"; : "${DTF_SLOT:?}"
# shellcheck source=/dev/null
source "$COMMON_SH"
# common.sh turns on errexit; this oracle checks every status itself.
set +e

require_cmd jq
require_cmd sha256sum

GEN="${DTF_DIR}/fixtures/conda/gen-channel.sh"
UPLOAD="${DTF_DIR}/fixtures/conda/upload-channel.sh"
NET="ak-dtf${DTF_SLOT}-net"
BACKEND_CTR="ak-dtf${DTF_SLOT}-backend"
CADDY_CTR="ak-dtf${DTF_SLOT}-stock-caddy"
PROBE_CTR="ak-dtf${DTF_SLOT}-http-probe"
CURL_IMAGE="${HTTP_CURL_IMAGE:-curlimages/curl:8.11.1}"
PY_IMAGE="python:3.12-slim"
export CONDA_FIXTURE_CACHE="${CONDA_FIXTURE_CACHE:-$(dtf_work_parent)/conda-fixtures}"

SUF="$(printf '%s' "${RUN_ID}" | tr -cd '[:alnum:]' | tail -c 8)"
H="ch-h-${SUF}"
dtf_mktemp_dir W dtf-conda-http
CH="$W/channel"

areq() { # <label> <method> <path> [curl args...] -> $W/<label>.{body,code}
  local l="$1" m="$2" p="$3"; shift 3
  curl -s --max-time 120 -X "$m" -H "$(auth_header)" -o "$W/$l.body" -w '%{http_code}' "$@" "${BASE_URL}$p" \
    > "$W/$l.code" 2>/dev/null || echo 000 > "$W/$l.code"
}
code_of() { cat "$W/$1.code" 2>/dev/null || echo 000; }
body_of() { head -c 300 "$W/$1.body" 2>/dev/null | tr -d '\0'; }
# ccurl <args...>: curl on the slot network; /w is the work dir.
ccurl() { docker run --rm --network "$NET" --user "$(id -u):$(id -g)" -v "$W:/w" "$CURL_IMAGE" "$@" 2>/dev/null; }
# tcurl <args...>: curl inside Caddy's network namespace (https://localhost).
tcurl() { docker run --rm --network "container:${CADDY_CTR}" --user "$(id -u):$(id -g)" -v "$W:/w" "$CURL_IMAGE" "$@" 2>/dev/null; }
accepted() { docker exec "$PROBE_CTR" awk '/^Tcp:/ { n++; if (n == 2) print $7 }' /proc/net/snmp 2>/dev/null; }
hdr() { grep -i "^$2:" "$1" 2>/dev/null | tail -1 | cut -d: -f2- | tr -d ' \r'; }

begin_suite "conda-package-http (#4183)"

# =============================================================================
# SETUP
# =============================================================================
begin_test "setup: a hosted channel with the 1k lock's 1,000 packages, a probe in the backend's network namespace"
SETUP_ERR=""
auth_admin
bash "$GEN" --names 3000 --versions 5 --builds 2 --subdirs linux-64,noarch \
  --deps-per-package 3 --seed 4187 --locks 1000,2000,3000 --out "$CH" >/dev/null 2>"$W/gen.err" \
  || SETUP_ERR+=" generator: $(tail -c 200 "$W/gen.err");"
areq create POST /api/v1/repositories -H 'Content-Type: application/json' \
  -d "{\"key\":\"${H}\",\"name\":\"${H}\",\"format\":\"conda\",\"repo_type\":\"local\",\"is_public\":true}"
case "$(code_of create)" in 200|201) ;; *) SETUP_ERR+=" create: HTTP $(code_of create) $(body_of create);" ;; esac
cut -f1 "$CH/locks/env-1k/urls.tsv" 2>/dev/null | awk -F/ '{print $(NF-1)"/"$NF}' > "$W/subset"
export AUTH_HEADER; AUTH_HEADER="$(auth_header)"
UP="$(UPLOAD_JOBS=16 UPLOAD_ONLY="$W/subset" bash "$UPLOAD" "$CH" "$H" 2>"$W/up.err" | tail -1)"
[ "$UP" = "uploaded=1000 present=0 failed=0" ] || SETUP_ERR+=" upload: '${UP}' $(tail -c 200 "$W/up.err");"
# The range target: the largest package of the 1k lock.
read -r BIG_FILE BIG_SHA BIG_SIZE < <(sort -t$'\t' -k3,3n "$CH/locks/env-1k/urls.tsv" 2>/dev/null | tail -1 \
  | awk -F'\t' '{n = split($1, p, "/"); print p[n-1] "/" p[n], $2, $3}')
BIG="$CH/${BIG_FILE}"
[ -f "$BIG" ] && [ "$(stat -c %s "$BIG")" = "$BIG_SIZE" ] || SETUP_ERR+=" range target ${BIG_FILE} not found;"
docker rm -f "$PROBE_CTR" >/dev/null 2>&1
add_exit_handler "docker rm -f $PROBE_CTR >/dev/null 2>&1 || true"
docker run -d --name "$PROBE_CTR" --network "container:${BACKEND_CTR}" --entrypoint sleep "$PY_IMAGE" infinity \
  >/dev/null 2>"$W/probe.err" || SETUP_ERR+=" probe: $(head -c 200 "$W/probe.err");"
[ -n "$(accepted)" ] || SETUP_ERR+=" probe cannot read the backend's TCP counters;"
# curl -K configs: every 1k package URL, direct and through Caddy.
for base in direct caddy; do
  host="http://backend:8080"; [ "$base" = caddy ] && host="http://caddy"
  sed "s#^#url = ${host}/conda/${H}/#; s#\$#\noutput = /dev/null#" "$W/subset" > "$W/${base}.cfg"
done
sed "s#^#url = https://localhost/conda/${H}/#; s#\$#\noutput = /dev/null#" <(head -200 "$W/subset") > "$W/tls.cfg"
P1="$(sed -n 1p "$W/subset")"
if [ -z "$SETUP_ERR" ]; then
  pass "upload ${UP}; ${BIG_FILE} ${BIG_SIZE} bytes; backend has accepted $(accepted) connections so far"
else
  infra_fail "setup failed:${SETUP_ERR}"
  end_suite
fi

# =============================================================================
# Keep-alive
# =============================================================================
# The probe counts every connection the backend accepts, also those of the
# image's own HEALTHCHECK (one every 30 s). The client's count is the strict
# one; the backend's has room for a few that are not the client's.
begin_test "keep-alive direct: 1,000 package GETs at 50 in parallel open at most 50 connections to the backend"
a0="$(accepted)"
res="$(ccurl -s -Z --parallel-max 50 -K /w/direct.cfg -w '%{http_code} %{num_connects}\n')"
a1="$(accepted)"
ok=$(printf '%s\n' "$res" | grep -c '^200 '); con=$(printf '%s\n' "$res" | awk '{s += $2} END {print s + 0}')
echo "  measured: direct ${ok}/1000 200, client connects ${con}, backend accepted $(( a1 - a0 ))"
if [ "$ok" = 1000 ] && [ "$con" -le 50 ] && [ $(( a1 - a0 )) -le 55 ]; then
  pass "1000 x 200 over ${con} connections; backend accepted $(( a1 - a0 ))"
else
  fail "${ok}/1000 200, ${con} client connects (want <= 50), backend accepted $(( a1 - a0 )) (want <= 55)"
fi

# Caddy's upstream pool keeps a bounded number of idle connections, so a burst
# of 50 churns some of them (measured 19 to 149 for 1,000 GETs, varying with
# host load); without keep-alive it would be 1,000. The bound is a quarter.
begin_test "keep-alive through Caddy: the client opens at most 50 connections and Caddy at most 250 to the backend for 1,000 GETs"
a0="$(accepted)"
res="$(ccurl -s -Z --parallel-max 50 -K /w/caddy.cfg -w '%{http_code} %{num_connects}\n')"
a1="$(accepted)"
ok=$(printf '%s\n' "$res" | grep -c '^200 '); con=$(printf '%s\n' "$res" | awk '{s += $2} END {print s + 0}')
echo "  measured: via Caddy ${ok}/1000 200, client connects ${con}, Caddy -> backend connections $(( a1 - a0 ))"
if [ "$ok" = 1000 ] && [ "$con" -le 50 ] && [ $(( a1 - a0 )) -le 250 ]; then
  pass "1000 x 200; client connects ${con}; Caddy opened $(( a1 - a0 )) upstream connections"
else
  fail "${ok}/1000 200, ${con} client connects (want <= 50), Caddy -> backend $(( a1 - a0 )) (want <= 250)"
fi

begin_test "keep-alive through Caddy across the backend's 10 s idle timer: the next request on the same connection is a 200"
docker run --rm --network "$NET" "$PY_IMAGE" python3 -I -c '
import http.client, sys, time
c = http.client.HTTPConnection("caddy", 80, timeout=30)
out = []
for i in range(2):
    c.request("GET", sys.argv[1]); r = c.getresponse(); r.read(); out.append(str(r.status))
    if i == 0: time.sleep(12)
print(" ".join(out), "same-connection" if c.sock is not None else "reconnected")
' "/conda/${H}/${P1}" > "$W/idle.out" 2>&1
if grep -qx '200 200 same-connection' "$W/idle.out"; then
  pass "$(cat "$W/idle.out") (the client's connection to Caddy survived; Caddy replaced its upstream one)"
else
  fail "after 12 s idle: $(tail -c 300 "$W/idle.out")"
fi

# =============================================================================
# HTTP/2
# =============================================================================
begin_test "HTTP/2: TLS through Caddy negotiates h2 and carries 200 package GETs on one connection"
res="$(tcurl -sk -Z --parallel-max 50 -K /w/tls.cfg -w '%{http_version} %{http_code} %{num_connects}\n')"
v2=$(printf '%s\n' "$res" | grep -c '^2 200 '); con=$(printf '%s\n' "$res" | awk '{s += $3} END {print s + 0}')
echo "  measured: TLS via Caddy ${v2}/200 HTTP/2 200, connects ${con}"
if [ "$v2" = 200 ] && [ "$con" -le 2 ]; then
  pass "200 x HTTP/2 200 over ${con} connection(s)"
else
  fail "${v2}/200 HTTP/2 200 (want 200), connects ${con} (want <= 2)" "$(printf '%s\n' "$res" | sort | uniq -c | head -5)"
fi

begin_test "HTTP/2: the backend answers h2c with prior knowledge"
v="$(ccurl -s -o /dev/null --http2-prior-knowledge -w '%{http_version} %{http_code}' "http://backend:8080/conda/${H}/${P1}")"
if [ "$v" = "2 200" ]; then pass "h2c: ${v}"; else fail "h2c prior knowledge: '${v}' (want '2 200')"; fi

# =============================================================================
# Content-Length and ranges
# =============================================================================
URL_D="http://backend:8080/conda/${H}/${BIG_FILE}"
URL_C="http://caddy/conda/${H}/${BIG_FILE}"

begin_test "Content-Length on GET and HEAD, direct and through Caddy"
ccurl -s -o /dev/null -D /w/get-d.h "$URL_D"; ccurl -s -I -o /w/head-d.h "$URL_D"
ccurl -s -o /dev/null -D /w/get-c.h "$URL_C"; ccurl -s -I -o /w/head-c.h "$URL_C"
cl="$(hdr "$W/get-d.h" content-length) $(hdr "$W/head-d.h" content-length) $(hdr "$W/get-c.h" content-length) $(hdr "$W/head-c.h" content-length)"
if [ "$cl" = "${BIG_SIZE} ${BIG_SIZE} ${BIG_SIZE} ${BIG_SIZE}" ]; then
  pass "Content-Length ${BIG_SIZE} on all four"
else
  fail "Content-Length GET/HEAD direct, GET/HEAD via Caddy: ${cl} (want ${BIG_SIZE} each)"
fi

begin_test "FIX #4183: GET and HEAD advertise Accept-Ranges: bytes, direct and through Caddy"
ar="$(hdr "$W/get-d.h" accept-ranges) $(hdr "$W/head-d.h" accept-ranges) $(hdr "$W/get-c.h" accept-ranges) $(hdr "$W/head-c.h" accept-ranges)"
if [ "$ar" = "bytes bytes bytes bytes" ]; then
  pass "Accept-Ranges: bytes on all four"
else
  fail "Accept-Ranges GET/HEAD direct, GET/HEAD via Caddy: '${ar}' (want bytes each)"
fi

begin_test "FIX #4183: a byte range is a 206 with Content-Range and exactly those bytes, direct and through Caddy"
r_ok=0
for u in "$URL_D" "$URL_C"; do
  code="$(ccurl -s -o /w/part.bin -D /w/part.h -w '%{http_code}' -H 'Range: bytes=100-199' "$u")"
  want="$(tail -c +101 "$BIG" | head -c 100 | sha256sum | cut -d' ' -f1)"
  got="$(sha256sum "$W/part.bin" | cut -d' ' -f1)"
  cr="$(hdr "$W/part.h" content-range)"
  echo "  ${u%%/conda*}: ${code} ${cr} $( [ "$got" = "$want" ] && echo bytes-match || echo bytes-differ)"
  [ "$code" = 206 ] && [ "$cr" = "bytes100-199/${BIG_SIZE}" ] && [ "$got" = "$want" ] && r_ok=$(( r_ok + 1 ))
done
if [ "$r_ok" = 2 ]; then pass "206 bytes 100-199/${BIG_SIZE}, bytes match, direct and via Caddy"; else fail "range served correctly on ${r_ok}/2 paths (pre-fix: 200 with the whole body)"; fi

begin_test "FIX #4183: a range past the end is 416 with Content-Range: bytes */size"
code="$(ccurl -s -o /dev/null -D /w/416.h -w '%{http_code}' -H "Range: bytes=${BIG_SIZE}-" "$URL_D")"
cr="$(hdr "$W/416.h" content-range)"
if [ "$code" = 416 ] && [ "$cr" = "bytes*/${BIG_SIZE}" ]; then pass "416 ${cr}"; else fail "HTTP ${code} Content-Range '${cr}' (want 416 bytes */${BIG_SIZE})"; fi

begin_test "FIX #4183: an interrupted download resumes with curl -C - through Caddy and ends byte-exact"
head -c 300 "$BIG" > "$W/resume.bin"
ccurl -s -C - -o /w/resume.bin "$URL_C" >/dev/null
got="$(sha256sum "$W/resume.bin" | cut -d' ' -f1)"
if [ "$got" = "$BIG_SHA" ]; then
  pass "resumed from byte 300 of ${BIG_SIZE}; sha256 matches the package"
else
  fail "after resume: $(stat -c %s "$W/resume.bin") bytes, sha256 ${got:0:16} (want ${BIG_SIZE} bytes ${BIG_SHA:0:16})"
fi

begin_test "FIX #4183: If-Range with the package's ETag keeps the range; a stale one gets the whole file"
etag="$(hdr "$W/get-d.h" etag)"
c1="$(ccurl -s -o /dev/null -w '%{http_code}' -H 'Range: bytes=0-9' -H "If-Range: ${etag}" "$URL_D")"
c2="$(ccurl -s -o /dev/null -w '%{http_code}' -H 'Range: bytes=0-9' -H 'If-Range: "0000"' "$URL_D")"
if [ -n "$etag" ] && [ "$c1" = 206 ] && [ "$c2" = 200 ]; then pass "If-Range ${etag:0:20}...: 206; stale: 200"; else fail "If-Range current ${c1} (want 206), stale ${c2} (want 200); ETag '${etag}'"; fi

end_suite
