#!/usr/bin/env bash
# Native Maven PUTs use the upload progress deadline (artifact-keeper#7438).
set -uo pipefail
: "${COMMON_SH:?}" "${BASE_URL:?}" "${RUN_ID:?}"
# shellcheck source=/dev/null
source "$COMMON_SH"
set +e

repo="maven-timeout-${RUN_ID##*-}-$$"

# A real JAR on a fresh coordinate for each case. Keep the connection open
# after the first chunk in the stalled case so the server decides the timeout.
probe() {
  python3 - "$repo" "$1" "$2" <<'PY'
import base64
import http.client
import io
import os
import sys
import time
import zipfile
from urllib.parse import urlsplit

repo, mode, expected = sys.argv[1:]
base = urlsplit(os.environ["BASE_URL"])
path = f"{base.path.rstrip('/')}/maven/{repo}/org/example/{mode}/1.0/{mode}-1.0.jar"
auth = os.environ["ADMIN_USER"] + ":" + os.environ["ADMIN_PASS"]
headers = {"Authorization": "Basic " + base64.b64encode(auth.encode()).decode()}
buf = io.BytesIO()
with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as jar:
    jar.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\\r\\n\\r\\n")
    jar.writestr("payload", bytes(2 * 1024 * 1024 if mode == "oversize" else 96 * 1024))
data = buf.getvalue()
client = {"http": http.client.HTTPConnection, "https": http.client.HTTPSConnection}[base.scheme]

conn = client(base.hostname, base.port, timeout=15)
try:
    conn.putrequest("PUT", path)
    conn.putheader("Authorization", headers["Authorization"])
    conn.putheader("Content-Type", "application/java-archive")
    conn.putheader("Content-Length", str(len(data)))
    conn.endheaders()
    try:
        if mode in ("paced", "stalled"):
            conn.send(data[:32768])
            if mode == "paced":
                # Both gaps fit the 8 s window. The body spans the 3 s timeout.
                time.sleep(2.25)
                conn.send(data[32768:65536])
                time.sleep(2.25)
                conn.send(data[65536:])
        else:
            conn.send(data)
    except BrokenPipeError:
        # A server rejecting the upload early may already have replied.
        pass
    response = conn.getresponse()
    if response.status != int(expected):
        sys.exit(f"PUT returned {response.status}, expected {expected}")
finally:
    conn.close()

if expected == "201":
    conn = client(base.hostname, base.port, timeout=15)
    try:
        conn.request("GET", path, headers=headers)
        response = conn.getresponse()
        if response.status != 200 or response.read() != data:
            sys.exit(f"JAR readback failed (GET {response.status})")
    finally:
        conn.close()
PY
}

check_upload() {
  local detail
  if detail="$(probe "$1" "$2" 2>&1)"; then
    pass
  else
    fail "Maven $1 upload failed" "$detail"
  fi
}

begin_suite "maven-upload-timeout (#7438)"
begin_test "SETUP: create a hosted Maven repository"
auth_admin
if ! create_repo "$repo" maven local; then
  infra_fail "could not create the hosted Maven repository"
  end_suite
  exit $?
fi
pass

begin_test "CONTROL: an ordinary JAR PUT returns 201 and reads back unchanged"
check_upload fast 201
begin_test "FIX #7438: a paced PUT outlasts the global timeout and stores all bytes"
check_upload paced 201
begin_test "FIX #7438: an incomplete PUT hits the progress deadline"
check_upload stalled 408
begin_test "CONTROL: a JAR above the configured 1 MiB cap is rejected"
check_upload oversize 413
end_suite
