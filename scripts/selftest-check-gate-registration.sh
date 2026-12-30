#!/usr/bin/env bash
# selftest-check-gate-registration.sh - pins what scripts/check-gate-registration.sh
# counts as wired, and that an unwired item or a stale allowlist entry is red.
#
# Builds a small tree with a stub release-gate.yml written the way the real one
# is, and runs the checker on it. No network, no cluster, a few seconds.
#
# Usage: scripts/selftest-check-gate-registration.sh
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHECK="$ROOT/scripts/check-gate-registration.sh"
fails=0
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

add_tier()   { mkdir -p "$TREE/deploy-test/harness/tiers/$1"; : > "$TREE/deploy-test/harness/tiers/$1/manifest"; }
add_script() { mkdir -p "$TREE/$(dirname "$1")"; : > "$TREE/$1"; }
allow()      { printf '%s\n' "$1" >> "$TREE/scripts/ci/gate-unwired-allowlist.txt"; }

# new_tree <name>: a tree in which everything is wired.
new_tree() {
  TREE="$WORK/$1"
  mkdir -p "$TREE/.github/workflows" "$TREE/scripts/ci"
  cat > "$TREE/.github/workflows/release-gate.yml" <<'YML'
name: Stub gate
on:
  workflow_dispatch:
jobs:
  # A comment naming tests/api/test-commented.sh runs nothing.
  smoke:
    runs-on: ubuntu-latest
    steps:
      - name: Run tests/api/test-named-only.sh
        run: |
          chmod +x tests/release-gate/test-smoke.sh tests/api/test-chmod-only.sh
          RUN_ID="${RUN_ID}-x" \
            ./tests/release-gate/test-smoke.sh
      - name: CLI
        run: |
          script=tests/release-gate/test-cli.sh
          "./$script"
  format-tests:
    strategy:
      matrix:
        batch:
          - name: one
            scripts: "test-npm.sh test-pypi.sh"
    steps:
      - name: Run
        run: |
          for script in ${{ matrix.batch.scripts }}; do
            bash "tests/formats/${script}"
          done
  format-tests-audit:
    continue-on-error: true
    steps:
      - name: Audit
        run: |
          ./scripts/run-suite.sh --suite formats --exclude "$EXCLUDE_ARG" --run-id "${RUN_ID}"
  security-tests:
    steps:
      - name: Run
        run: |
          chmod +x scripts/run-suite.sh
          ./scripts/run-suite.sh --suite security \
            --exclude test-flaky.sh,test-dropped.sh \
            --run-id "${RUN_ID}"
  security-soft:
    continue-on-error: true
    steps:
      - run: ./scripts/run-suite.sh --suite security --filter test-flaky.sh
  disabled-tests:
    if: false
    steps:
      - run: ./scripts/run-suite.sh --suite disabled
  resilience-tests:
    strategy:
      matrix:
        category: [crash, storage]
    steps:
      - name: Run
        continue-on-error: ${{ matrix.category == 'storage' }}
        run: |
          for script in tests/resilience/${{ matrix.category }}/test-*.sh; do
            bash "$script"
          done
  dtf-gate:
    strategy:
      matrix:
        include:
          - group: core
            tiers: wired-tier both-tier
          # tiers: commented-tier
  dtf-advisory:
    continue-on-error: true
    strategy:
      matrix:
        include:
          - group: soft
            tiers: advisory-tier both-tier
YML
  # A second workflow nothing calls: it must not count as running anything.
  cat > "$TREE/.github/workflows/mesh-tests.yml" <<'YML'
on:
  workflow_call:
jobs:
  mesh:
    steps:
      - run: ./scripts/run-suite.sh --suite mesh
YML
  local t s
  for t in wired-tier advisory-tier both-tier; do add_tier "$t"; done
  for s in release-gate/test-smoke release-gate/test-cli formats/test-npm formats/test-audited \
           security/deep/test-authz security/test-flaky \
           resilience/crash/test-kill resilience/storage/test-full; do
    add_script "tests/$s.sh"
  done
  # Helpers are not test scripts and are never reported.
  add_script tests/lib/test-helper.sh
  add_script tests/stress/collect.sh
}

# expect <want rc> <label> [line ...]: run the checker on $TREE; every given
# line must be in its output verbatim.
expect() {
  local want="$1" label="$2"; shift 2
  local out rc line ok=1
  out="$(bash "$CHECK" --root "$TREE" 2>&1)"; rc=$?
  [ "$rc" = "$want" ] || { ok=0; echo "        exit $rc, want $want"; }
  for line in "$@"; do
    grep -qxF -- "$line" <<<"$out" || { ok=0; echo "        missing line: $line"; }
  done
  if [ "$ok" = 1 ]; then
    echo "  PASS  $label"
  else
    echo "  FAIL  $label"
    printf '%s\n' "$out" | sed 's/^/        | /'
    fails=$((fails + 1))
  fi
}

item() { printf '%s\t%s\t%s\t%s' "$1" "$2" "$3" "$4"; }

echo "check-gate-registration.sh: how an item is classified"
new_tree wired
expect 0 "a tier in the dtf-gate matrix is blocking"     "$(item tier wired-tier blocking dtf-gate/core)"
expect 0 "a tier in the dtf-advisory matrix is advisory" "$(item tier advisory-tier advisory dtf-advisory/soft)"
expect 0 "a tier in both matrices is blocking"           "$(item tier both-tier blocking dtf-gate/core)"
expect 0 "a script in a suite a job runs is blocking"    "$(item script tests/security/deep/test-authz.sh blocking security-tests)"
expect 0 "a script only a soft job runs is advisory"     "$(item script tests/security/test-flaky.sh advisory security-soft)"
expect 0 "a script a job names is blocking"              "$(item script tests/release-gate/test-smoke.sh blocking smoke)"
expect 0 "a script a job runs through a variable"        "$(item script tests/release-gate/test-cli.sh blocking smoke)"
expect 0 "a format script in a batch is blocking"        "$(item script tests/formats/test-npm.sh blocking format-tests/one)"
expect 0 "a format script in no batch is advisory"       "$(item script tests/formats/test-audited.sh advisory format-tests-audit)"
expect 0 "a script in a matrix folder is blocking"       "$(item script tests/resilience/crash/test-kill.sh blocking resilience-tests)"
expect 0 "a script in the soft matrix leg is advisory"   "$(item script tests/resilience/storage/test-full.sh advisory resilience-tests)"
if out="$(bash "$CHECK" --root "$TREE" 2>&1)" && ! grep -qE 'tests/lib/|collect\.sh' <<<"$out"; then
  echo "  PASS  helpers are not items"
else
  echo "  FAIL  helpers are not items"; fails=$((fails + 1))
fi

# unwired_cases <kind> <unwired name> <wired name> <missing name>
unwired_cases() {
  local kind="$1" name="$2" wired="$3" gone="$4"
  echo "check-gate-registration.sh: an unwired $kind"
  new_tree "$kind-unwired"
  if [ "$kind" = tier ]; then add_tier "$name"; else add_script "$name"; fi
  expect 1 "an unwired $kind is red and named" \
    "$(item "$kind" "$name" unwired -)" \
    "FAIL: $kind $name is run by no release-gate job and is not in scripts/ci/gate-unwired-allowlist.txt"
  allow "# a comment"
  allow ""
  allow "$kind|$name|a reason|#1"
  expect 0 "an unwired $kind in the allowlist is accepted" "$(item "$kind" "$name" unwired -)"

  new_tree "$kind-allowed-but-wired"
  allow "$kind|$wired|a reason|#1"
  expect 1 "an allowlist entry for a wired $kind is red" \
    "FAIL: allowlist entry $kind $wired is wired (blocking): remove the entry"

  new_tree "$kind-allowed-but-gone"
  allow "$kind|$gone|a reason|#1"
  expect 1 "an allowlist entry for a $kind that does not exist is red" \
    "FAIL: allowlist entry $kind $gone does not exist: remove the entry"
}
unwired_cases tier new-tier wired-tier gone-tier
unwired_cases script tests/api/test-new.sh tests/release-gate/test-smoke.sh tests/api/test-gone.sh

echo "check-gate-registration.sh: things that look like wiring and are not"
new_tree lookalikes
for s in api/test-commented api/test-named-only api/test-chmod-only security/test-dropped \
         disabled/test-off mesh/test-mesh resilience/test-loose; do
  add_script "tests/$s.sh"
done
add_tier commented-tier
expect 1 "comments, step names, chmod, --exclude, if: false, uncalled workflows, loose files" \
  "$(item script tests/api/test-commented.sh unwired -)" \
  "$(item script tests/api/test-named-only.sh unwired -)" \
  "$(item script tests/api/test-chmod-only.sh unwired -)" \
  "$(item script tests/security/test-dropped.sh unwired -)" \
  "$(item script tests/disabled/test-off.sh unwired -)" \
  "$(item script tests/mesh/test-mesh.sh unwired -)" \
  "$(item script tests/resilience/test-loose.sh unwired -)" \
  "$(item tier commented-tier unwired -)"

new_tree audit-excluded
printf '# why\ntest-audited.sh\n' > "$TREE/tests/formats/audit-excluded.txt"
expect 1 "a format script in audit-excluded.txt is unwired" \
  "$(item script tests/formats/test-audited.sh unwired -)"

echo "check-gate-registration.sh: input it cannot read is an error"
new_tree malformed
allow "tier|wired-tier"
expect 1 "a malformed allowlist line is red" \
  "FAIL: allowlist line 1 is malformed: want kind|name|reason|#issue"
new_tree no-workflow
rm "$TREE/.github/workflows/release-gate.yml"
expect 2 "a missing release-gate.yml is an error, not a pass"
new_tree opaque-exclude
sed "s/--exclude test-flaky.sh,test-dropped.sh/--exclude \"\$SOME_LIST\"/" \
  "$TREE/.github/workflows/release-gate.yml" > "$TREE/wf" && mv "$TREE/wf" "$TREE/.github/workflows/release-gate.yml"
expect 2 "a suite filter held in a variable is an error, not a guess"

if [ "$fails" -ne 0 ]; then
  echo "check-gate-registration.sh: $fails case(s) FAILED"
  exit 1
fi
echo "check-gate-registration.sh: all cases passed"
