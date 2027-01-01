#!/usr/bin/env bash
set -uo pipefail
# shellcheck source=/dev/null
source "$COMMON_SH"
# shellcheck source=/dev/null
source "$(dirname "$0")/../dos/registry.sh"
begin_suite "registry-exempt"
setup_workdir
registry_checks exempt
end_suite
