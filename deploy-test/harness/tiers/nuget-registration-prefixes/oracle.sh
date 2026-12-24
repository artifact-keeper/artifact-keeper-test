#!/usr/bin/env bash
# Keep NuGet registration pages and package links distinct when feed bases overlap.
set -euo pipefail
: "${COMMON_SH:?}" "${BASE_URL:?}" "${DTF_SLOT:?}" "${RUN_ID:?}" "${TRIVY_PORT:?}"
# shellcheck source=/dev/null
source "$COMMON_SH"
begin_suite "nuget-registration-prefixes"

begin_test "SETUP: admin login and mock origin readiness"
auth_admin
if ! curl -fsS --max-time 5 "http://localhost:$TRIVY_PORT/__readyz" >/dev/null; then
    infra_fail "mock-files is unavailable"
    end_suite
fi
pass

probe="$(dirname "$0")/probe.py"
for layout in disjoint reverse; do
    begin_test "CONTROL: registration page and package for the $layout feed"
    if python3 -u "$probe" "$layout"; then
        pass
    else
        fail "NuGet registration or download control failed"
    fi
done

begin_test "FIX #7041: nested registration base keeps its own proxy route"
rc=0
python3 -u "$probe" nested || rc=$?
case "$rc" in
    0) pass ;;
    10) fail "registration page was rewritten under flatcontainer and returned 404" ;;
    *) fail "registration or package route failed" ;;
esac
end_suite
