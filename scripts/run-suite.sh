#!/usr/bin/env bash
# run-suite.sh - Discover and run test scripts for a given suite
#
# Usage:
#   ./run-suite.sh --suite <name> [--filter <pattern>] [--exclude <pat[,pat]>] [--run-id <id>]
#
# Discovers test scripts by globbing tests/<suite>/**/test-*.sh, applies an
# optional include filter and/or an exclude list, then runs each script with a
# timeout. Prints a summary and exits non-zero if any test failed. Scenario
# suites are addressed by alias (scenarios-company-sim -> tests/scenarios/
# company-sim); see "Suite aliases" below.
#
# --filter  <pattern>      keep only scripts whose path contains <pattern>.
# --exclude <pat[,pat...]> drop scripts whose path contains ANY comma-separated
#                          substring. The release gate's format-tests-audit job
#                          uses it to leave out the format scripts that a
#                          blocking batch already runs and the ones listed in
#                          tests/formats/audit-excluded.txt.
#
# Environment variables:
#   TEST_TIMEOUT  - Per-test timeout in seconds (default: 120; scenario
#                   suites set their own, e.g. 3600 for scenarios-company-sim)
#   BASE_URL      - Backend URL passed through to test scripts
#   RUN_ID        - Run identifier passed through to test scripts

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# ---------------------------------------------------------------------------
# Parse arguments
# ---------------------------------------------------------------------------

SUITE=""
FILTER=""
EXCLUDE=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --suite)   SUITE="$2"; shift 2 ;;
    --filter)  FILTER="$2"; shift 2 ;;
    --exclude) EXCLUDE="$2"; shift 2 ;;
    --run-id)  export RUN_ID="$2"; shift 2 ;;
    *)
      echo "Unknown argument: $1"
      echo "Usage: run-suite.sh --suite <name> [--filter <pattern>] [--exclude <pat[,pat]>] [--run-id <id>]"
      exit 1
      ;;
  esac
done

if [ -z "$SUITE" ]; then
  echo "ERROR: --suite is required"
  exit 1
fi

# ---------------------------------------------------------------------------
# Suite aliases
# ---------------------------------------------------------------------------
# A suite name normally IS its directory under tests/. Scenario suites live
# one level deeper (tests/scenarios/<name>) and are addressed as
# scenarios-<name>; they also run longer than a single-feature script, so
# they get a larger default per-script timeout (TEST_TIMEOUT still wins).
SUITE_PATH="${SUITE}"
SUITE_TIMEOUT_DEFAULT=120
case "$SUITE" in
  scenarios)
    # tests/scenarios holds whole scenarios, each with its own runtime: run
    # one by its alias so it gets its timeout, never all of them at 120 s.
    echo "ERROR: run a scenario by its alias, e.g. --suite scenarios-company-sim"
    exit 1
    ;;
  scenarios-company-sim)
    # Halcyon Robotics: found the company, then every role in parallel.
    SUITE_PATH="scenarios/company-sim"
    SUITE_TIMEOUT_DEFAULT=3600   # founder + roles (role timeout 1800 by default)
    ;;
esac

TIMEOUT="${TEST_TIMEOUT:-${SUITE_TIMEOUT_DEFAULT}}"
# Hand the cap to the scripts. RUN_SUITE_TIMEOUT is the value `timeout`
# enforces below: tests/lib/common.sh require_wait_budget checks a script's own
# waits against it and fails loudly when they cannot fit (#832). TEST_TIMEOUT
# is exported with the same value so a script that sizes a wait from it sees
# the real cap, not common.sh's 120 s fallback.
export RUN_SUITE_TIMEOUT="$TIMEOUT"
export TEST_TIMEOUT="$TIMEOUT"

# ---------------------------------------------------------------------------
# Discover test scripts
# ---------------------------------------------------------------------------

SUITE_DIR="${REPO_ROOT}/tests/${SUITE_PATH}"

if [ ! -d "$SUITE_DIR" ]; then
  echo "ERROR: suite directory not found: ${SUITE_DIR}"
  exit 1
fi

# Glob for test-*.sh in the suite directory and all subdirectories.
#
# The recursion is deliberate and load-bearing: tests/resilience is organised
# into crash/ data/ network/ restart/ storage/ subdirectories. It is also a
# trap, because a script discovered this way is judged on its EXIT STATUS
# alone -- nothing here requires it to source tests/lib/common.sh, so a script
# that brings its own framework silently opts out of JUnit output and of the
# RELEASE_GATE skip semantics, and reports PASS if its own fail() never sets
# an exit code. tests/security/redteam held 15 such scripts inside the
# blocking security-tests job for five months. See
# tests/security/README-redteam-port.md, and the "discovery contract" case in
# tests/lib/selftest-release-gate-contract.sh that now pins it.
mapfile -t ALL_SCRIPTS < <(find "$SUITE_DIR" -name 'test-*.sh' -type f | sort)

if [ ${#ALL_SCRIPTS[@]} -eq 0 ]; then
  echo "ERROR: no test scripts found in ${SUITE_DIR}"
  exit 1
fi

# Parse the exclude list (comma-separated substrings) once.
EXCLUDE_PATS=()
if [ -n "$EXCLUDE" ]; then
  IFS=',' read -r -a EXCLUDE_PATS <<< "$EXCLUDE"
fi

# Apply include filter, then exclude list.
SCRIPTS=()
EXCLUDED=()
for script in "${ALL_SCRIPTS[@]}"; do
  # Include filter (substring): if set, script path must contain it.
  if [ -n "$FILTER" ] && [[ "$script" != *"$FILTER"* ]]; then
    continue
  fi
  # Exclude list (substring): drop if it matches ANY exclude pattern.
  skip_this=false
  for pat in "${EXCLUDE_PATS[@]}"; do
    [ -z "$pat" ] && continue
    if [[ "$script" == *"$pat"* ]]; then
      skip_this=true
      break
    fi
  done
  if [ "$skip_this" = true ]; then
    EXCLUDED+=("$script")
    continue
  fi
  SCRIPTS+=("$script")
done

if [ ${#EXCLUDED[@]} -gt 0 ]; then
  echo "Excluded ${#EXCLUDED[@]} script(s) via --exclude '${EXCLUDE}':"
  for script in "${EXCLUDED[@]}"; do
    echo "  - $(basename "$script")"
  done
  echo ""
fi

if [ ${#SCRIPTS[@]} -eq 0 ]; then
  echo "ERROR: no test scripts matched filter '${FILTER}' after exclude '${EXCLUDE}'"
  exit 1
fi

# ---------------------------------------------------------------------------
# Run tests
# ---------------------------------------------------------------------------

echo "========================================"
echo "  Suite: ${SUITE}"
echo "  Scripts: ${#SCRIPTS[@]}"
echo "  Timeout: ${TIMEOUT}s per test"
echo "========================================"
echo ""

PASS_COUNT=0
FAIL_COUNT=0

for script in "${SCRIPTS[@]}"; do
  name="$(basename "$script")"
  echo "--- Running: ${name} ---"

  if timeout "$TIMEOUT" bash "$script"; then
    echo "  RESULT: PASS"
    PASS_COUNT=$(( PASS_COUNT + 1 ))
  else
    echo "  RESULT: FAIL (exit code: $?)"
    FAIL_COUNT=$(( FAIL_COUNT + 1 ))
  fi

  echo ""
done

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

TOTAL=$(( PASS_COUNT + FAIL_COUNT ))

echo "========================================"
echo "  Suite: ${SUITE}"
echo "  Results: ${PASS_COUNT} passed, ${FAIL_COUNT} failed (${TOTAL} total)"
echo "========================================"

if [ "$FAIL_COUNT" -gt 0 ]; then
  exit 1
fi
