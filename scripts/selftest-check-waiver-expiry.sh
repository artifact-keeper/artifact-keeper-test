#!/usr/bin/env bash
# selftest-check-waiver-expiry.sh - pins what scripts/check-waiver-expiry.sh
# reports and how it exits.
#
# A checker that matches nothing exits 0, which looks the same as a tree with
# no expired waivers. This runs it against fixtures and compares the exact
# output and exit code. No network, no cluster; well under a second.
#
# Usage: scripts/selftest-check-waiver-expiry.sh
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
C="$ROOT/scripts/check-waiver-expiry.sh"
T="$(mktemp -d)" || exit 1
trap 'rm -rf "$T"' EXIT
fails=0

# expect <want rc> <want output> <label> <command...> -- runs from the fixture dir.
expect() {
  local want_rc="$1" want_out="$2" label="$3"; shift 3
  local out rc
  out="$(cd "$T" && "$@" 2>&1)"; rc=$?
  if [ "$rc" = "$want_rc" ] && [ "$out" = "$want_out" ]; then
    echo "  PASS  $label"
  else
    echo "  FAIL  $label: exit $rc, want $want_rc"
    echo "        got:"
    printf '%s\n' "$out" | sed 's/^/          /'
    echo "        want:"
    printf '%s\n' "$want_out" | sed 's/^/          /'
    fails=$((fails + 1))
  fi
}

# fixture <name> <line...>
fixture() {
  local name="$1"; shift
  printf '%s\n' "$@" > "$T/$name"
}

today=(bash "$C" --today 2026-12-21)

fixture past.yml      'jobs:' '  # expires: 2026-12-20'
fixture future.yml    '  # expires: 2026-12-22'
fixture today.yml     '  # expires: 2026-12-21'
fixture nodate.yml    'jobs:' '  # this token expires after one hour' '  # WAIVER (expires 2000-01-01)'
fixture malformed.yml '  # expires: 2026-13-01' '  # expires: 01/10/2026' '  # expires: soon' '  # expires:' '  # expires: 2026-10-011'
fixture trailing.yml  '  #   expires: 2026-12-01. Exit criterion: two clean runs.' '  #     expires:2026-10-01, then promote'
fixture twice.yml     '# expires: 2027-01-01 (was expires: 2026-01-01)'
printf '%s' '# expires: 2026-01-01' > "$T/no-newline.yml"

echo "check-waiver-expiry.sh: dates"
expect 1 'past.yml:2: waiver expired on 2026-12-20' "yesterday is expired" "${today[@]}" past.yml
expect 0 '' "a future date passes"        "${today[@]}" future.yml
expect 0 '' "today is not expired"        "${today[@]}" today.yml
expect 0 '' "no expires: date passes"     "${today[@]}" nodate.yml
expect 1 "malformed.yml:1: malformed expiry date '2026-13-01'
malformed.yml:2: malformed expiry date '01/10/2026'
malformed.yml:3: malformed expiry date 'soon'
malformed.yml:4: malformed expiry date ''
malformed.yml:5: malformed expiry date '2026-10-011'" "malformed dates fail" "${today[@]}" malformed.yml
expect 1 'trailing.yml:1: waiver expired on 2026-12-01
trailing.yml:2: waiver expired on 2026-10-01' "punctuation around a date" "${today[@]}" trailing.yml
expect 1 'twice.yml:1: waiver expired on 2026-01-01' "a second date on one line" "${today[@]}" twice.yml
expect 1 'no-newline.yml:1: waiver expired on 2026-01-01' "last line without a newline" "${today[@]}" no-newline.yml
expect 1 'past.yml:2: waiver expired on 2026-12-20
twice.yml:1: waiver expired on 2026-01-01' "every file is read" "${today[@]}" past.yml future.yml twice.yml

echo "check-waiver-expiry.sh: the default date is the current one"
fixture long-past.yml   '# expires: 2000-01-01'
fixture far-future.yml  '# expires: 9999-12-31'
expect 1 'long-past.yml:1: waiver expired on 2000-01-01' "without --today" bash "$C" long-past.yml far-future.yml

echo "check-waiver-expiry.sh: the default files"
mkdir -p "$T/repo/scripts" "$T/repo/.github/workflows" "$T/repo/tests/lib"
cp "$C" "$T/repo/scripts/"
fixture repo/.github/workflows/gate.yml '# expires: 2026-01-01'
fixture repo/tests/lib/common.sh '# expires: 2026-02-01'
expect 1 '.github/workflows/gate.yml:1: waiver expired on 2026-01-01
tests/lib/common.sh:1: waiver expired on 2026-02-01' "workflows and common.sh, from another directory" \
  bash repo/scripts/check-waiver-expiry.sh --today 2026-12-21

echo "check-waiver-expiry.sh: it cannot pass without reading its input"
expect 2 'check-waiver-expiry.sh: cannot read missing.yml' "a missing file" "${today[@]}" missing.yml
expect 2 "check-waiver-expiry.sh: --today wants YYYY-MM-DD, got 'tomorrow'" "a bad --today" bash "$C" --today tomorrow past.yml
expect 2 "check-waiver-expiry.sh: --today wants YYYY-MM-DD, got ''" "--today without a value" bash "$C" --today
expect 2 'check-waiver-expiry.sh: unknown option --tody' "an unknown option" bash "$C" --tody 2026-12-21 past.yml

if [ "$fails" -ne 0 ]; then
  echo "check-waiver-expiry.sh: $fails case(s) FAILED"
  exit 1
fi
echo "check-waiver-expiry.sh: all cases passed"
