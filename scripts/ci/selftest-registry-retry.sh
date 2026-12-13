#!/usr/bin/env bash
# selftest-registry-retry.sh - pins the ghcr.io retry in the DTF gate's two
# one-shot registry calls: the workflow-token `docker login` in
# deploy-test/harness/ghcr-docker-auth.sh and the candidate `docker pull` in
# deploy-test/harness/run-tiers.sh (deploy-test/harness/lib/registry_retry.sh).
#
# Runs both against a stub `docker` on PATH that fails the first N calls with
# the EOF ghcr.io returned in artifact-keeper run 46937192727, then succeeds.
# Asserts the exit code, the number of calls, that every login attempt got the
# token on stdin and that the token never reaches the output. No daemon, no
# network, no sleeps.
#
# Usage: scripts/ci/selftest-registry-retry.sh
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
AUTH="$ROOT/deploy-test/harness/ghcr-docker-auth.sh"
TIERS="$ROOT/deploy-test/harness/run-tiers.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
BIN="$WORK/bin"
mkdir -p "$BIN"
fails=0
TOKEN="ghs_selftestTOKENvalue123"

# Stub docker. `login` and `pull` fail while their call number is <= STUB_FAILS
# and log one line per call to $STUB_STATE/calls; a login's stdin goes to
# $STUB_STATE/stdin.N. `image inspect` exits STUB_LOCAL (0 = present locally).
cat > "$BIN/docker" <<'STUB'
#!/usr/bin/env bash
S="$STUB_STATE"
case "$1" in
  login|pull)
    echo "$1" >> "$S/calls"
    n=$(grep -c . "$S/calls")
    [ "$1" = login ] && cat > "$S/stdin.$n"
    if [ "$n" -le "${STUB_FAILS:-0}" ]; then
      echo 'Error response from daemon: Get "https://ghcr.io/v2/": EOF' >&2
      exit 1
    fi
    [ "$1" = login ] && echo "Login Succeeded"
    exit 0 ;;
  image) exit "${STUB_LOCAL:-1}" ;;
esac
exit 0
STUB
chmod +x "$BIN/docker"

pass() { echo "  PASS  $1"; }
fail() { echo "  FAIL  $1: $2"; printf '%s\n' "$OUT" | sed 's/^/        /'; fails=$((fails + 1)); }

# run <stub fails> <stub local> <script> [args...]; sets OUT RC CALLS STATE
run() {
  local f="$1" l="$2"; shift 2
  STATE="$(mktemp -d "$WORK/case.XXXXXX")"; : > "$STATE/calls"
  OUT="$(env -i PATH="$BIN:$PATH" HOME="$STATE" STUB_STATE="$STATE" STUB_FAILS="$f" STUB_LOCAL="$l" \
    GH_TOKEN="${CASE_TOKEN-$TOKEN}" GH_ACTOR=selftest GHCR_DOCKER_CONFIG="${CASE_CONFIG:-}" \
    REGISTRY_RETRY_DELAYS="${CASE_DELAYS-0 0}" bash "$@" 2>&1)"; RC=$?
  CALLS=$(grep -c . "$STATE/calls")
}

stdin_ok() {
  local i
  for i in $(seq 1 "$CALLS"); do
    [ "$(cat "$STATE/stdin.$i" 2>/dev/null)" = "$TOKEN" ] || return 1
  done
}

echo "ghcr-docker-auth.sh: workflow-token login"
run 0 1 "$AUTH"
if [ "$RC" = 0 ] && [ "$CALLS" = 1 ] && stdin_ok; then pass "success on the first attempt"
else fail "success on the first attempt" "rc=$RC calls=$CALLS"; fi

run 2 1 "$AUTH"
if [ "$RC" = 0 ] && [ "$CALLS" = 3 ] && stdin_ok && grep -q 'attempt 2/3 failed' <<<"$OUT"; then
  pass "EOF twice then success: 3 logins, token on stdin each time, exit 0"
else fail "EOF twice then success" "rc=$RC calls=$CALLS"; fi

run 9 1 "$AUTH"
if [ "$RC" = 1 ] && [ "$CALLS" = 3 ] && grep -q '::error title=ghcr.io login failed::' <<<"$OUT" \
   && grep -q 'INFRA failure' <<<"$OUT"; then
  pass "EOF every time: 3 logins, exit 1, INFRA annotation"
else fail "EOF every time" "rc=$RC calls=$CALLS"; fi
if grep -qF "$TOKEN" <<<"$OUT"; then fail "token never printed" "token found in output"
else pass "token never printed"; fi

CASE_DELAYS="0" run 9 1 "$AUTH"
if [ "$RC" = 1 ] && [ "$CALLS" = 2 ]; then pass "REGISTRY_RETRY_DELAYS with one delay: 2 attempts"
else fail "REGISTRY_RETRY_DELAYS with one delay" "rc=$RC calls=$CALLS"; fi

CASE_DELAYS="5s" run 0 1 "$AUTH"
if [ "$RC" != 0 ] && [ "$CALLS" = 0 ]; then pass "bad REGISTRY_RETRY_DELAYS is refused before any login"
else fail "bad REGISTRY_RETRY_DELAYS" "rc=$RC calls=$CALLS"; fi

CASE_CONFIG="$(printf '{"auths":{"ghcr.io":{}}}' | base64)" run 0 1 "$AUTH"
if [ "$RC" = 0 ] && [ "$CALLS" = 0 ]; then pass "GHCR_DOCKER_CONFIG path makes no registry call"
else fail "GHCR_DOCKER_CONFIG path" "rc=$RC calls=$CALLS"; fi

# A tier name that does not exist: run-tiers.sh gets past the pull, run.sh
# refuses the tier, so any exit but 10 proves the pull phase passed.
echo "run-tiers.sh: candidate pull"
run 2 1 "$TIERS" --backend-image ghcr.io/x/backend:cand no-such-tier-selftest
if [ "$RC" != 10 ] && [ "$CALLS" = 3 ] && ! grep -q 'local/dev mode' <<<"$OUT"; then
  pass "EOF twice then success: 3 pulls, past the pull phase"
else fail "pull EOF twice then success" "rc=$RC calls=$CALLS"; fi

run 9 1 "$TIERS" --backend-image ghcr.io/x/backend:cand no-such-tier-selftest
if [ "$RC" = 10 ] && [ "$CALLS" = 3 ] && grep -q 'INFRA failure' <<<"$OUT"; then
  pass "EOF every time, not local: 3 pulls, exit 10"
else fail "pull EOF every time" "rc=$RC calls=$CALLS"; fi

run 9 0 "$TIERS" --backend-image ak-backend:fix-local no-such-tier-selftest
if [ "$RC" != 10 ] && [ "$CALLS" = 1 ] && grep -q 'local/dev mode' <<<"$OUT"; then
  pass "unpullable local image: 1 pull, no retry, local/dev mode"
else fail "unpullable local image" "rc=$RC calls=$CALLS"; fi

if [ "$fails" -ne 0 ]; then
  echo "registry retry: $fails case(s) FAILED"
  exit 1
fi
echo "registry retry: all cases passed"
