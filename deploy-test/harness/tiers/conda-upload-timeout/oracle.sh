#!/usr/bin/env bash
# Conda uploads can outlast the global deadline while their bodies make progress.
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${DTF_DIR:?}"; : "${RUN_ID:?}"
# shellcheck source=/dev/null
source "$COMMON_SH"
set +e

repo="conda-timeout-${RUN_ID##*-}-$$"
work="$(mktemp -d -t dtf-conda-upload-timeout-XXXXXX)" || exit 11
trap 'rm -rf "$work"' EXIT
builder="${DTF_DIR}/fixtures/conda/build.sh"

upload() {
  python3 - "$1" "$2" "$work/$3" "$repo" <<'PY'
import http.client
import os
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

method, mode, filename, repo = sys.argv[1:]
package = Path(filename)
data = package.read_bytes()
base = urlsplit(os.environ["BASE_URL"])
connection_type = {"http": http.client.HTTPConnection, "https": http.client.HTTPSConnection}
conn = connection_type[base.scheme](base.hostname, base.port, timeout=12)
channel = f"{base.path.rstrip('/')}/conda/{repo}"
path = f"{channel}/upload" if method == "POST" else f"{channel}/noarch/{package.name}"

try:
    conn.putrequest(method, path)
    conn.putheader("Authorization", "Bearer " + os.environ["ADMIN_TOKEN"])
    conn.putheader("Content-Type", "application/octet-stream")
    conn.putheader("Content-Length", str(len(data)))
    if method == "POST":
        conn.putheader("X-Package-Filename", package.name)
        conn.putheader("X-Conda-Subdir", "noarch")
    conn.endheaders()

    third = len(data) // 3
    if mode == "fast":
        conn.send(data)
    else:
        conn.send(data[:third])
        if mode == "paced":
            # The body spans 4.5 seconds, with gaps below the 8-second window.
            try:
                time.sleep(2.25)
                conn.send(data[third:2 * third])
                time.sleep(2.25)
                conn.send(data[2 * third:])
            except BrokenPipeError:
                # An early HTTP response can close the write side first.
                pass

    # For an interrupted upload, wait for the server's response after the
    # first fragment. The socket deadline bounds this single request.
    response = conn.getresponse()
    print(response.status)
    print(response.read(300).decode(errors="replace"), file=sys.stderr)
finally:
    conn.close()
PY
}

check_upload() {
  local method="$1" mode="$2" file="$3" expected="$4" actual
  if ! actual="$(upload "$method" "$mode" "$file" 2>"$work/response")"; then
    fail "${method} did not return an HTTP response" "$(tail -n 1 "$work/response")"
  elif [ "$actual" != "$expected" ]; then
    fail "${method} returned HTTP ${actual}, expected ${expected}" "$(cat "$work/response")"
  else
    pass
  fi
}

begin_suite "conda-upload-timeout (#6568)"
begin_test "SETUP: create a hosted Conda channel and build four v2 packages"
auth_admin
if ! create_repo "$repo" conda local; then
  infra_fail "could not create the hosted Conda channel"
  end_suite
  exit $?
fi
for version in 1.0 1.1 1.2 1.3; do
  if ! bash "$builder" "$work" timeout-fixture "$version" 0 noarch marker conda >"$work/build.log" 2>&1; then
    infra_fail "could not build the .conda fixture" "$(tail -n 4 "$work/build.log")"
    end_suite
    exit $?
  fi
done
pass

begin_test "CONTROL: an ordinary .conda PUT returns 201"
check_upload PUT fast timeout-fixture-1.0-0.conda 201

begin_test "FIX #6568: a paced .conda PUT lasting past the global deadline returns 201"
check_upload PUT paced timeout-fixture-1.1-0.conda 201

begin_test "FIX #6568: a paced .conda POST lasting past the global deadline returns 201"
check_upload POST paced timeout-fixture-1.2-0.conda 201

begin_test "FIX #6568: an interrupted .conda PUT reaches the progress deadline and returns 408"
check_upload PUT interrupted timeout-fixture-1.3-0.conda 408

end_suite
