#!/usr/bin/env bash
# selftest-validate-gate-inputs.sh - pins what scripts/validate-gate-inputs.sh
# accepts and refuses.
#
# The validator is the only thing between the release gate's free-text inputs
# and `helm --set` / `git clone --branch`. It fails safe in one direction only:
# loosen a pattern and nothing turns red. This runs it against the values the
# callers really pass (all must be accepted) and against the shapes it exists
# to refuse (all must exit 1). No network, no cluster; well under a second.
#
# Usage: scripts/selftest-validate-gate-inputs.sh
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
V="$ROOT/scripts/validate-gate-inputs.sh"
fails=0
DIGEST="sha256:$(printf '0123456789abcdef%.0s' 1 2 3 4)"

# expect <want rc> <label> [VAR=value ...] -- runs the validator in a clean env.
expect() {
  local want="$1" label="$2"; shift 2
  local out rc
  out="$(env -i PATH="$PATH" "$@" bash "$V" 2>&1)"; rc=$?
  if [ "$rc" = "$want" ]; then
    echo "  PASS  $label"
  else
    echo "  FAIL  $label: exit $rc, want $want"
    printf '%s\n' "$out" | sed 's/^/        /'
    fails=$((fails + 1))
  fi
}

echo "validate-gate-inputs.sh: values the callers pass are accepted"
expect 0 "release.yml: a stable version and its digest" BACKEND_TAG=1.12.0 BACKEND_DIGEST="$DIGEST" WEB_TAG=latest TEST_SUITE=all
expect 0 "a maintenance version"                       BACKEND_TAG=1.11.13
expect 0 "release-candidate.yml: sha-<short>, iac main" BACKEND_TAG=sha-a94c2fd BACKEND_DIGEST="$DIGEST" IAC_REF=main WEB_TAG=latest TEST_SUITE=all
expect 0 "web docker-publish.yml: compatibility suite"  BACKEND_TAG=latest WEB_TAG=1.11.2 TEST_SUITE=compatibility
expect 0 "mesh-e2e style dev tag"                       BACKEND_TAG=dev
expect 0 "a CLI release tag"                            BACKEND_TAG=1.12.0 CLI_TAG=v1.11.0
expect 0 "a release-line iac ref"                       BACKEND_TAG=1.12.0 IAC_REF=release/1.12.x
expect 0 "another release-line iac ref"                 BACKEND_TAG=sha-abc1234 IAC_REF=release/1.11.x TEST_SUITE=dtf
expect 0 "a prerelease tag"                             BACKEND_TAG=v1.12.0-rc.1
expect 0 "optional inputs empty"                        BACKEND_TAG=1.12.0 WEB_TAG= IAC_REF= CLI_TAG= TEST_SUITE= BACKEND_DIGEST=
expect 0 "an adapter sha tag"                           BACKEND_TAG=1.12.0 SCANNER_ADAPTER_TAG=sha-a94c2fd
expect 0 "an adapter version tag"                       BACKEND_TAG=1.12.0 SCANNER_ADAPTER_TAG=1.3.2
expect 0 "scanner_adapter_tag empty"                    BACKEND_TAG=sha-a94c2fd SCANNER_ADAPTER_TAG=
expect 0 "release-candidate.yml: the certified adapter" BACKEND_TAG=sha-a94c2fd SCANNER_ADAPTER_TAG=sha-a94c2fd SCANNER_ADAPTER_DIGEST="$DIGEST"
expect 0 "a published adapter version and its digest"   BACKEND_TAG=sha-a94c2fd SCANNER_ADAPTER_TAG=1.5.2 SCANNER_ADAPTER_DIGEST="$DIGEST"
expect 0 "scanner_adapter_digest empty"                 BACKEND_TAG=sha-a94c2fd SCANNER_ADAPTER_TAG=1.5.2 SCANNER_ADAPTER_DIGEST=
expect 0 "only_jobs: one job"                           BACKEND_TAG=sha-a94c2fd GATE_ONLY_JOBS=webhook-tests
expect 0 "only_jobs: jobs and DTF legs"                 BACKEND_TAG=sha-a94c2fd GATE_ONLY_JOBS='collect-results dtf-gate/storage-1.11.0 dtf-gate/conda-1.11.0-b pullthrough-tests'
expect 0 "tests_sha: a full commit"                     BACKEND_TAG=sha-a94c2fd GATE_TESTS_SHA=0495cf0389b14ecb63bc62b510d58e9c33425d6c
expect 0 "only_jobs and tests_sha empty"                BACKEND_TAG=sha-a94c2fd GATE_ONLY_JOBS= GATE_TESTS_SHA=
expect 0 "release-candidate.yml: the -scanner digest"   BACKEND_TAG=sha-a94c2fd BACKEND_DIGEST="$DIGEST" GATE_BACKEND_SCANNER_DIGEST="$DIGEST"
expect 0 "a 128-character name"                         BACKEND_TAG="$(printf 'a%.0s' $(seq 128))"

# The suites are the names release-gate.yml's if: expressions compare
# inputs.test_suite with, read from there so that a suite added to the gate and
# not to the validator (or the reverse) is red here.
echo "validate-gate-inputs.sh: test_suite is a suite the gate knows"
SUITES="$(grep -v '^ *#' "$ROOT/.github/workflows/release-gate.yml" \
  | grep -oE "inputs\.test_suite [!=]= '[^']+'" | cut -d"'" -f2 | sort -u)"
for s in $SUITES; do
  expect 0 "test_suite: $s"                             BACKEND_TAG=1.12.0 TEST_SUITE="$s"
done
known="$(sed -n 's/^SUITES="\(.*\)"$/\1/p' "$V" | tr ' ' '\n' | sort -u)"
if [ -n "$SUITES" ] && [ "$known" = "$SUITES" ]; then
  echo "  PASS  the validator's suites are exactly the ones the gate tests for"
else
  echo "  FAIL  the validator's suites differ from the ones the gate tests for:"
  diff <(printf '%s\n' "$known") <(printf '%s\n' "$SUITES") | sed 's/^/        /'
  fails=$((fails + 1))
fi

echo "validate-gate-inputs.sh: everything else is refused"
expect 1 "backend_tag missing"
expect 1 "backend_tag empty"                            BACKEND_TAG=
expect 1 "a comma (helm --set list)"                    BACKEND_TAG='1.12.0,backend.x=y'
expect 1 "an = sign"                                    BACKEND_TAG='a=b'
expect 1 "a space"                                      BACKEND_TAG=1.12.0 WEB_TAG='a b'
expect 1 "a leading -- (git option)"                    BACKEND_TAG=1.12.0 IAC_REF='--upload-pack=x'
expect 1 "a leading -"                                  BACKEND_TAG=1.12.0 IAC_REF='-x'
# shellcheck disable=SC2016 # the literal text is the point
expect 1 "command substitution"                         BACKEND_TAG=1.12.0 CLI_TAG='$(id)'
expect 1 "129 characters"                               BACKEND_TAG="$(printf 'a%.0s' $(seq 129))"
expect 1 "an embedded newline"                          BACKEND_TAG=$'1.12.0\nx'
expect 1 "a bad test_suite"                             BACKEND_TAG=1.12.0 TEST_SUITE='all;x'
expect 1 "test_suite: format (a typo of formats)"       BACKEND_TAG=1.12.0 TEST_SUITE=format
expect 1 "test_suite: upper case"                       BACKEND_TAG=1.12.0 TEST_SUITE=All
expect 1 "test_suite: two suites"                       BACKEND_TAG=1.12.0 TEST_SUITE='formats repos'
expect 1 "digest: upper-case hex"                       BACKEND_TAG=1.12.0 BACKEND_DIGEST="sha256:$(printf 'A%.0s' $(seq 64))"
expect 1 "digest: too short"                            BACKEND_TAG=1.12.0 BACKEND_DIGEST=sha256:abc
expect 1 "digest: 65 hex digits"                        BACKEND_TAG=1.12.0 BACKEND_DIGEST="${DIGEST}0"
expect 1 "adapter tag: a slash"                         BACKEND_TAG=1.12.0 SCANNER_ADAPTER_TAG=a/b
expect 1 "adapter tag: an @ (a digest suffix)"          BACKEND_TAG=1.12.0 SCANNER_ADAPTER_TAG=1@sha256
expect 1 "adapter tag: a leading -"                     BACKEND_TAG=1.12.0 SCANNER_ADAPTER_TAG=-x
expect 1 "adapter digest without an adapter tag"        BACKEND_TAG=1.12.0 SCANNER_ADAPTER_DIGEST="$DIGEST"
expect 1 "adapter digest: too short"                    BACKEND_TAG=1.12.0 SCANNER_ADAPTER_TAG=1.5.2 SCANNER_ADAPTER_DIGEST=sha256:abc
expect 1 "adapter digest: a tag in it"                  BACKEND_TAG=1.12.0 SCANNER_ADAPTER_TAG=1.5.2 SCANNER_ADAPTER_DIGEST="1.5.2@${DIGEST}"
expect 1 "tests_sha: short"                             BACKEND_TAG=1.12.0 GATE_TESTS_SHA=0495cf0
expect 1 "tests_sha: a branch name"                     BACKEND_TAG=1.12.0 GATE_TESTS_SHA=main
expect 1 "tests_sha: upper-case hex"                    BACKEND_TAG=1.12.0 GATE_TESTS_SHA=0495CF0389B14ECB63BC62B510D58E9C33425D6C
expect 1 "backend_scanner_digest: a tag"               BACKEND_TAG=1.13.0 GATE_BACKEND_SCANNER_DIGEST=1.13.0-scanner
expect 1 "only_jobs: a comma"                           BACKEND_TAG=1.12.0 GATE_ONLY_JOBS='repo-tests,auth-tests'
expect 1 "only_jobs: two spaces"                        BACKEND_TAG=1.12.0 GATE_ONLY_JOBS='repo-tests  auth-tests'
expect 1 "only_jobs: a leading space"                   BACKEND_TAG=1.12.0 GATE_ONLY_JOBS=' repo-tests'
expect 1 "only_jobs: upper case"                        BACKEND_TAG=1.12.0 GATE_ONLY_JOBS=Repo-Tests
expect 1 "only_jobs: a quote"                           BACKEND_TAG=1.12.0 GATE_ONLY_JOBS="repo-tests'"
expect 1 "only_jobs: two slashes"                       BACKEND_TAG=1.12.0 GATE_ONLY_JOBS=dtf-gate/a/b
expect 1 "only_jobs: a newline"                         BACKEND_TAG=1.12.0 GATE_ONLY_JOBS=$'repo-tests\nauth-tests'
expect 1 "digest: wrong algorithm"                      BACKEND_TAG=1.12.0 BACKEND_DIGEST="sha512:${DIGEST#sha256:}"

if [ "$fails" -ne 0 ]; then
  echo "validate-gate-inputs.sh: $fails case(s) FAILED"
  exit 1
fi
echo "validate-gate-inputs.sh: all cases passed"
