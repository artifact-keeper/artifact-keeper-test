#!/usr/bin/env bash
# Count a warm Maven JAR read once regardless of the optional checksum.
set -euo pipefail
: "${COMMON_SH:?}" "${BASE_URL:?}" "${DTF_SLOT:?}" "${RUN_ID:?}" "${TRIVY_PORT:?}"
# shellcheck source=/dev/null
source "$COMMON_SH"
begin_suite "maven-checksum-cache-metrics"

begin_test "SETUP: admin login and mock origin readiness"
auth_admin
if ! curl -fsS --max-time 5 "http://localhost:$TRIVY_PORT/__readyz" >/dev/null; then
    infra_fail "mock-files is unavailable"
    end_suite
fi
pass

probe="$(dirname "$0")/probe.py"
for code in 403 404 200; do
    begin_test "FIX #7051: one hit per warm JAR GET with a checksum endpoint returning $code"
    rc=0
    python3 -u "$probe" "$code" || rc=$?
    case "$rc" in
        0) pass ;;
        10) fail "the checksum read changed the cache lookup count" ;;
        *) fail "Maven response, header, origin or metric control failed" ;;
    esac
done
end_suite
