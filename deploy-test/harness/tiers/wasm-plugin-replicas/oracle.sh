#!/usr/bin/env bash
# =============================================================================
# tiers/wasm-plugin-replicas/oracle.sh: a WASM plugin installed through one
#   replica works on every replica (artifact-keeper#6639)
# =============================================================================
# run.sh has stood up filesystem + plugins.example-signed +
# topology.three-replica-cold + plugins.replica-local-dir and exported
# BASE_URL, DB_CONTAINER, ADMIN_USER, ADMIN_PASS, RUN_ID, DTF_SLOT,
# RELEASE_GATE=1, JUNIT_OUTPUT_DIR, COMMON_SH. See the manifest for the bug
# and every case.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${DB_CONTAINER:?}"; : "${COMMON_SH:?}"; : "${DTF_SLOT:?}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# shellcheck source=/dev/null
source "$COMMON_SH"
# common.sh turns on errexit; every probe captures its status and asserts on
# it explicitly.
set +e

ZIP="${HERE}/../wasm-plugin-execution/fixtures/unity-format-plugin.zip"
PREFIX="${DB_CONTAINER%-db}"
A="${PREFIX}-backend"
B="${PREFIX}-backend-b"
C="${PREFIX}-backend-c"
W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT

db1() { docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tAc "$1" 2>/dev/null | tr -d '[:space:]'; }

# The format-test payload: a small gzip .unitypackage, base64. The guest
# parses version 4.5.6 out of the filename; nothing else produces it.
head -c 1024 /dev/urandom | gzip -1 -c > "$W/pkg.gz"
PAYLOAD="$(jq -cn --arg c "$(base64 < "$W/pkg.gz" | tr -d '\n')" \
  '{path: "Demo-4.5.6.unitypackage", content: $c, base64: true}')"

# api CTR METHOD PATH [JSON]: an admin request sent inside replica CTR to
# 127.0.0.1, so it is answered by that replica and no other. Sets CODE, BODY.
CODE=""; BODY=""
api() {
  local out
  out="$(docker exec "$1" curl -s -m 60 -w '\n%{http_code}' -X "$2" \
    -H "Authorization: Bearer ${ADMIN_TOKEN}" -H 'Content-Type: application/json' \
    ${4:+-d "$4"} "http://127.0.0.1:8080$3" 2>/dev/null)" || out=$'\n000'
  CODE="${out##*$'\n'}"
  BODY="${out%$'\n'*}"
}
# serves CTR: the replica runs the plugin's parse-metadata (version 4.5.6).
serves() {
  api "$1" POST /api/v1/formats/unity/test "$PAYLOAD"
  [ "$CODE" = "200" ] && [ "$(echo "$BODY" | jq -r '.metadata.version // empty' 2>/dev/null)" = "4.5.6" ]
}
# eventually WANT CTR: wait up to 60 s for `serves CTR` to be WANT (0 or 1).
eventually() {
  local want="$1" ctr="$2" got
  for _ in $(seq 1 60); do
    serves "$ctr"; got=$?
    if [ "$want" = "1" ] && [ "$got" = "0" ]; then return 0; fi
    if [ "$want" = "0" ] && [ "$got" != "0" ]; then return 0; fi
    sleep 1
  done
  return 1
}
# restart CTR: restart the replica and wait for /readyz.
restart() {
  docker restart -t 10 "$1" >/dev/null 2>&1 || return 1
  for _ in $(seq 1 120); do
    [ "$(docker exec "$1" curl -s -m 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/readyz 2>/dev/null)" = "200" ] && return 0
    sleep 1
  done
  return 1
}
# evidence: what each replica answers, and the shared status.
evidence() {
  local e
  e="status=$(db1 "SELECT status FROM plugins WHERE id = '${PLUGIN_ID}'")"
  for c in "$A" "$B" "$C"; do
    api "$c" POST /api/v1/formats/unity/test "$PAYLOAD"
    e+="; ${c##*-dtf}: HTTP ${CODE} $(echo "$BODY" | jq -c '{v: .metadata.version, e: .parse_error}' 2>/dev/null)"
  done
  echo "$e"
}

begin_suite "wasm-plugin-replicas-6639"
auth_admin
if [ -z "${ADMIN_TOKEN:-}" ]; then infra_fail "no admin token"; end_suite; fi

begin_test "CONTROL: the same plugin without its signature is refused under PLUGINS_REQUIRE_SIGNED=true"
python3 -I - "$ZIP" "$W/unsigned.zip" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as src, zipfile.ZipFile(sys.argv[2], "w") as dst:
    for item in src.infolist():
        if item.filename != "plugin.wasm.sig":
            dst.writestr(item, src.read(item.filename))
PY
CODE="$(curl -s -o "$W/body" -w '%{http_code}' --max-time 120 -X POST \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" -F "file=@${W}/unsigned.zip;type=application/zip" \
  "${BASE_URL}/api/v1/plugins/install/zip" 2>/dev/null)" || CODE="000"
BODY="$(cat "$W/body" 2>/dev/null)"
if [ "${CODE:0:1}" = "4" ] && echo "$BODY" | grep -qi "signature" \
   && [ "$(db1 "SELECT count(*) FROM plugins WHERE name = 'unity-format'")" = "0" ]; then
  pass
else
  fail "an unsigned module was not refused (HTTP ${CODE})" "body=${BODY:0:400}"
fi

begin_test "CONTROL: the signed Unity plugin installs through backend, which serves it, and its status is active"
CODE="$(curl -s -o "$W/body" -w '%{http_code}' --max-time 120 -X POST \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" -F "file=@${ZIP};type=application/zip" \
  "${BASE_URL}/api/v1/plugins/install/zip" 2>/dev/null)" || CODE="000"
BODY="$(cat "$W/body" 2>/dev/null)"
PLUGIN_ID="$(echo "$BODY" | jq -r '.plugin_id // empty' 2>/dev/null)"
if [ "$CODE" = "200" ] && [ -n "$PLUGIN_ID" ] && serves "$A" \
   && [ "$(db1 "SELECT status FROM plugins WHERE id = '${PLUGIN_ID}'")" = "active" ]; then
  pass
else
  fail_fatal "install through backend failed (HTTP ${CODE}); every later case uses the plugin" "body=${BODY:0:400}"
fi

begin_test "FIX #6639: backend-b and backend-c serve the plugin installed through backend, without a restart"
if eventually 1 "$B" && eventually 1 "$C"; then
  pass
else
  fail "a replica that did not install the plugin does not serve it" "$(evidence)"
fi

begin_test "FIX #6639: a disable through backend stops backend-b and backend-c serving it; an enable brings it back"
api "$A" POST "/api/v1/plugins/${PLUGIN_ID}/disable"; DIS="$CODE"
off_b=1; eventually 0 "$B" || off_b=0
off_c=1; eventually 0 "$C" || off_c=0
api "$A" POST "/api/v1/plugins/${PLUGIN_ID}/enable"; EN="$CODE"
if [ "$DIS" = "200" ] && [ "$EN" = "200" ] && [ "$off_b" = "1" ] && [ "$off_c" = "1" ] \
   && eventually 1 "$B" && eventually 1 "$C"; then
  pass
else
  fail "disable/enable through backend did not reach the other replicas (disable HTTP ${DIS}, enable HTTP ${EN}, b off=${off_b}, c off=${off_c})" "$(evidence)"
fi

begin_test "FIX #6639: backend-b restarted with an empty PLUGINS_DIR serves it, and the status stays active"
if restart "$B" && eventually 1 "$B" \
   && [ "$(db1 "SELECT status FROM plugins WHERE id = '${PLUGIN_ID}'")" = "active" ]; then
  pass
else
  fail "a replica without the file could not load the plugin, or changed its status for all" "$(evidence)"
fi

begin_test "FIX #6639: after all three replicas restart, all three serve it and the status stays active"
restart "$A"; restart "$B"; restart "$C"
if eventually 1 "$A" && eventually 1 "$B" && eventually 1 "$C" \
   && [ "$(db1 "SELECT status FROM plugins WHERE id = '${PLUGIN_ID}'")" = "active" ]; then
  pass
else
  fail "not every replica serves the plugin after a restart" "$(evidence)"
fi

begin_test "FIX #6639: a stored module whose bytes do not match its sha256 is refused on a replica that loads it, and the status stays active"
# Replace the stored bytes with a different valid component and keep the
# recorded sha256: backend-b, restarted with an empty PLUGINS_DIR, has only
# the stored copy to load from.
TAMPERED="$(docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -qtAc \
  "UPDATE plugin_modules SET wasm = decode('0061736d0d000100', 'hex') WHERE plugin_id = '${PLUGIN_ID}' RETURNING plugin_id" 2>/dev/null | tr -d '[:space:]')"
T0="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
restart "$B"
sleep 3
serves "$B"; B_SERVES=$?
MISMATCH="$(docker logs --since "$T0" "$B" 2>&1 | grep -c 'does not match its sha256')"
if [ "$TAMPERED" = "$PLUGIN_ID" ] && [ "$B_SERVES" != "0" ] && [ "$MISMATCH" -ge 1 ] \
   && [ "$(db1 "SELECT status FROM plugins WHERE id = '${PLUGIN_ID}'")" = "active" ]; then
  pass
else
  fail "a tampered stored module was not refused (tampered='${TAMPERED}', b serves=$([ "$B_SERVES" = 0 ] && echo yes || echo no), mismatch log lines=${MISMATCH})" "$(evidence)"
fi

api "$A" DELETE "/api/v1/plugins/${PLUGIN_ID}?force=true"

end_suite
