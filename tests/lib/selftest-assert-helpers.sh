#!/usr/bin/env bash
#
# Self-test for the assert_* helpers in tests/lib/common.sh
# (artifact-keeper-test#1091).
#
# Every helper has the same contract: on success it returns 0, prints nothing
# and records no verdict (the caller calls pass); on mismatch it returns 1 and
# records exactly one FAIL. Each helper gets at least one case of each kind.
# The HTTP helpers talk to a python stub on a free local port.
#
# Runs offline. Run from anywhere: bash tests/lib/selftest-assert-helpers.sh
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TMP_OUT=$(mktemp -d)
STUB_PID=""
# shellcheck disable=SC2329  # invoked by the EXIT trap
cleanup() {
  [ -n "$STUB_PID" ] && kill "$STUB_PID" 2>/dev/null
  rm -rf "$TMP_OUT"
}
trap cleanup EXIT

cat > "${TMP_OUT}/stub.py" <<'PY'
from http.server import BaseHTTPRequestHandler, HTTPServer

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        authed = self.headers.get("Authorization") == "Bearer selftest"
        code = 401 if not authed else 200 if self.path == "/ok" else 404
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.end_headers()

srv = HTTPServer(("127.0.0.1", 0), H)
print(srv.server_address[1], flush=True)
srv.serve_forever()
PY

python3 "${TMP_OUT}/stub.py" > "${TMP_OUT}/port" 2>/dev/null &
STUB_PID=$!
for _ in $(seq 1 50); do
  [ -s "${TMP_OUT}/port" ] && break
  sleep 0.1
done
PORT=$(head -1 "${TMP_OUT}/port")
if [ -z "$PORT" ]; then
  echo "FAIL: stub did not start"
  exit 1
fi

# run HELPER ARGS...
# Calls the helper in its own bash so common.sh's `set -e` and globals stay
# put. Prints the helper's output, then "rc=<status> fail=<recorded FAILs>".
run() {
  # shellcheck disable=SC2016  # expanded by the inner bash
  BASE_URL="http://127.0.0.1:${PORT}" \
    JUNIT_OUTPUT_DIR="${TMP_OUT}/junit" STRESS_LOG_DIR="${TMP_OUT}/stress" \
    bash -c '
      source "$1/tests/lib/common.sh"
      set +e
      ADMIN_TOKEN=selftest  # sourcing clears it
      shift
      begin_suite s >/dev/null
      begin_test t >/dev/null
      "$@"
      echo "rc=$? fail=$_FAIL_COUNT"
    ' _ "$REPO_ROOT" "$@" 2>&1
}

fails=0
report() {
  local label="$1" ok="$2" got="$3"
  if [ "$ok" = "1" ]; then
    echo "  PASS: ${label}"
  else
    echo "  FAIL: ${label}: got '${got}'"
    fails=$((fails+1))
  fi
}

# succeeds LABEL HELPER ARGS...: returns 0, silent, no FAIL recorded.
succeeds() {
  local label="$1" got ok=0
  shift
  got=$(run "$@")
  [ "$got" = "rc=0 fail=0" ] && ok=1
  report "$label" "$ok" "$got"
}

# rejects LABEL TEXTS HELPER ARGS...: returns 1, records one FAIL, and the
# output contains every line of TEXTS.
rejects() {
  local label="$1" texts="$2" got ok=1 text
  shift 2
  got=$(run "$@")
  [ "$(tail -1 <<< "$got")" = "rc=1 fail=1" ] || ok=0
  while IFS= read -r text; do
    [[ "$got" == *"$text"* ]] || ok=0
  done <<< "$texts"
  report "$label" "$ok" "$got"
}

succeeds "assert_eq: equal values" assert_eq a a
rejects  "assert_eq: different values" "expected 'b' but got 'a'" assert_eq a b

succeeds "assert_contains: needle present" assert_contains "one two" two
rejects  "assert_contains: needle absent" "to contain 'three'" assert_contains "one two" three

succeeds "assert_not_contains: needle absent" assert_not_contains "one two" three
rejects  "assert_not_contains: needle present" "not to contain 'two'" assert_not_contains "one two" two

succeeds "assert_http_ok: 200" assert_http_ok /ok
rejects  "assert_http_ok: 404" "expected 2xx from /missing, got 404" assert_http_ok /missing

succeeds "assert_http_status: the expected status" assert_http_status /missing 404
rejects  "assert_http_status: another status" "expected HTTP 404 from /ok, got 200" assert_http_status /ok 404

succeeds "assert_count: array" assert_count '[1,2]' 2
succeeds "assert_count: .items" assert_count '{"items":[1,2,3]}' 3
succeeds "assert_count: .total" assert_count '{"total":4}' 4
succeeds "assert_count: empty array is a count of 0" assert_count '[]' 0
succeeds "assert_count: empty .items is a count of 0" assert_count '{"items":[]}' 0
rejects  "assert_count: wrong count" "expected count 3, got 2" assert_count '[1,2]' 3
rejects  "assert_count: error object is not a count of 0" "repository not found" \
  assert_count '{"error":"repository not found"}' 0
rejects  "assert_count: a body that is not JSON is not a count of 0" "Bad Gateway" \
  assert_count '<h1>Bad Gateway</h1>' 0

printf 'fixture bytes\n' > "${TMP_OUT}/expected"
cp "${TMP_OUT}/expected" "${TMP_OUT}/equal"
printf 'fixture bytez\n' > "${TMP_OUT}/one-byte"
printf 'fixture' > "${TMP_OUT}/truncated"
sha() { python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"; }
EXPECTED_SHA=$(sha "${TMP_OUT}/expected")

succeeds "assert_same_bytes: equal files" \
  assert_same_bytes "${TMP_OUT}/expected" "${TMP_OUT}/equal"
rejects  "assert_same_bytes: one byte different reports label, digests and sizes" \
  "my download
${EXPECTED_SHA} (14 bytes)
$(sha "${TMP_OUT}/one-byte") (14 bytes)" \
  assert_same_bytes "${TMP_OUT}/expected" "${TMP_OUT}/one-byte" "my download"
rejects  "assert_same_bytes: truncated file" \
  "${EXPECTED_SHA} (14 bytes)
$(sha "${TMP_OUT}/truncated") (7 bytes)" \
  assert_same_bytes "${TMP_OUT}/expected" "${TMP_OUT}/truncated"
rejects  "assert_same_bytes: missing actual file is named" "${TMP_OUT}/absent" \
  assert_same_bytes "${TMP_OUT}/expected" "${TMP_OUT}/absent"
rejects  "assert_same_bytes: missing expected file is named" "${TMP_OUT}/absent" \
  assert_same_bytes "${TMP_OUT}/absent" "${TMP_OUT}/equal"

# No digest tool: two empty digests must not compare equal.
# shellcheck disable=SC2329  # exported into run's inner bash
sha256sum() { return 127; }
# shellcheck disable=SC2329  # exported into run's inner bash
shasum() { return 127; }
export -f sha256sum shasum
rejects  "assert_same_bytes: a digest that cannot be computed is not a match" "could not compute" \
  assert_same_bytes "${TMP_OUT}/expected" "${TMP_OUT}/equal"
unset -f sha256sum shasum

echo ""
if [ "$fails" -eq 0 ]; then
  echo "All assert helper cases passed."
  exit 0
fi
echo "${fails} case(s) failed."
exit 1
