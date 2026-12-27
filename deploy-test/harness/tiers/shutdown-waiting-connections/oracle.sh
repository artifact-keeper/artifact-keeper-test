#!/usr/bin/env bash
# =============================================================================
# tiers/shutdown-waiting-connections/oracle.sh: a stop closes connections that
# have not sent a complete request instead of waiting out the header-read
# timeout, and still lets a request in flight finish (artifact-keeper#7510)
# =============================================================================
# run.sh has stood up `filesystem` + `http.header-read-timeout-30` with
# RATE_LIMIT_ENABLED=false, and exported BASE_URL, DB_CONTAINER, ADMIN_USER,
# ADMIN_PASS, RUN_ID, RELEASE_GATE=1, JUNIT_OUTPUT_DIR, COMMON_SH. See the
# manifest for the gates.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${DB_CONTAINER:?}"; : "${COMMON_SH:?}"; : "${ADMIN_USER:?}"; : "${ADMIN_PASS:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"

SUF="${RUN_ID##*-}-$$"
PORT="${BASE_URL##*:}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOLD="${HERE}/fixtures/hold.py"
BACKEND_CONTAINER="${DB_CONTAINER%-db}-backend"
LOCK_APP="ak-dtf-wait-lock-${SUF}"
SILENT=10; HALF=10; USED=5
CLOSE_MS=4000   # bound for the closes, below HOLD_MS
HOLD_MS=6000    # the held request is released this long after SIGTERM
EXIT_MS=10000   # main exits at the 30 s header-read timeout
READY_TIMEOUT=120

WORK="$(mktemp -d -t dtf-wait-XXXXXX)"
LOCK_PID=""; HOLD_PID=""
psql_db() { docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -Atc "$1" 2>&1; }
end_lock() {
  psql_db "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = '${LOCK_APP}'" >/dev/null || true
  if [ -n "$LOCK_PID" ]; then wait "$LOCK_PID" 2>/dev/null || true; LOCK_PID=""; fi
}
backend_running() { [ "$(docker inspect -f '{{.State.Running}}' "$BACKEND_CONTAINER" 2>/dev/null)" = "true" ]; }
cleanup() {
  end_lock
  [ -n "$HOLD_PID" ] && kill "$HOLD_PID" 2>/dev/null
  jobs -p | xargs -r kill 2>/dev/null || true
  # Never leave the slot without its backend: run.sh teardown and --keep both
  # expect a whole stack.
  backend_running || docker start "$BACKEND_CONTAINER" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

code() { # URL [CURL ARGS...] -> status; body in $WORK/body
  local url="$1"; shift
  : > "${WORK}/body"
  curl -s --max-time 5 --connect-timeout 2 -o "${WORK}/body" -w '%{http_code}' "$@" "$url" 2>/dev/null; true
}
body() { head -c 300 "${WORK}/body" 2>/dev/null; }
now_ms() { python3 -c 'import time; print(int(time.time() * 1000))'; }
wait_ready() {
  local deadline=$(( $(date +%s) + READY_TIMEOUT ))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    [ "$(code "${BASE_URL}/readyz")" = "200" ] && return 0
    sleep 1
  done
  return 1
}
# closes KIND -> "<closed within CLOSE_MS> <closed later> <still open>"
closes() {
  local kind="$1" fast=0 slow=0 open=0 t
  while read -r verb k t; do
    [ "$k" = "$kind" ] || continue
    case "$verb" in
      closed) if [ $(( t - T0 )) -le "$CLOSE_MS" ]; then fast=$(( fast + 1 )); else slow=$(( slow + 1 )); fi ;;
      open) open=$(( open + 1 )) ;;
    esac
  done < "${WORK}/hold.out"
  echo "$fast $slow $open"
}
latest_close_ms() { # KIND -> ms after SIGTERM of its last close, or "none"
  awk -v k="$1" -v t0="$T0" '$1 == "closed" && $2 == k { d = $3 - t0; if (d > m) m = d; n++ } END { print n ? m : "none" }' "${WORK}/hold.out"
}

begin_suite "shutdown-waiting-connections"

begin_test "setup: python3 and an admin login"
if ! command -v python3 >/dev/null 2>&1; then infra_fail "python3 is required for the raw-socket connections"; end_suite; fi
auth_admin
BEARER="Authorization: Bearer ${ADMIN_TOKEN}"
pass

begin_test "CONTROL before: /readyz 200 and all $(( SILENT + HALF + USED )) connections open"
C="$(code "${BASE_URL}/readyz")"
python3 -I "$HOLD" "$PORT" "$SILENT" "$HALF" "$USED" 45 > "${WORK}/hold.out" 2>&1 &
HOLD_PID=$!
for _ in $(seq 1 100); do grep -q '^holding' "${WORK}/hold.out" && break; sleep 0.1; done
if [ "$C" = "200" ] && grep -q '^holding' "${WORK}/hold.out" && ! grep -q '^closed' "${WORK}/hold.out"; then pass
else infra_fail "/readyz ${C}, hold.py: $(head -c 300 "${WORK}/hold.out")"; end_suite; fi

begin_test "setup: one request held in flight by a lock on users"
docker exec -e PGAPPNAME="$LOCK_APP" "$DB_CONTAINER" psql -U registry -d artifact_registry \
  -c "BEGIN" -c "LOCK TABLE users IN ACCESS EXCLUSIVE MODE" -c "SELECT pg_sleep(120)" \
  >"${WORK}/lock.log" 2>&1 &
LOCK_PID=$!
for _ in $(seq 1 50); do
  [ "$(psql_db "SELECT count(*) FROM pg_stat_activity WHERE application_name = '${LOCK_APP}' AND query LIKE '%pg_sleep%'")" = "1" ] && break
  sleep 0.2
done
( curl -s --max-time 60 -o "${WORK}/inflight.body" -w '%{http_code}' -H "$BEARER" "${BASE_URL}/api/v1/users" 2>/dev/null; true ) > "${WORK}/inflight.code" &
INFLIGHT_PID=$!
blocked=0
for _ in $(seq 1 50); do
  blocked="$(psql_db "SELECT count(*) FROM pg_stat_activity WHERE datname = 'artifact_registry'
                      AND wait_event_type = 'Lock' AND application_name NOT IN ('${LOCK_APP}', 'psql')")"
  [ "${blocked:-0}" -ge 1 ] 2>/dev/null && break
  sleep 0.2
done
if [ "${blocked:-0}" -ge 1 ] 2>/dev/null; then pass
else infra_fail "the in-flight request never blocked on the lock" "$(cat "${WORK}/lock.log")"; end_suite; fi

# --- SIGTERM ----------------------------------------------------------------
T0="$(now_ms)"
docker kill -s TERM "$BACKEND_CONTAINER" >/dev/null 2>&1
( sleep "$(( HOLD_MS / 1000 ))"
  psql_db "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = '${LOCK_APP}'" >/dev/null ) &

deadline=$(( $(date +%s) + 45 ))
while backend_running && [ "$(date +%s)" -lt "$deadline" ]; do sleep 0.2; done
T_EXIT="$(now_ms)"
wait "$HOLD_PID" 2>/dev/null; HOLD_PID=""
wait "$INFLIGHT_PID" 2>/dev/null || true
LOCK_PID=""

begin_test "FIX #7510: every silent and half-sent connection is closed within ${CLOSE_MS} ms of SIGTERM"
read -r SF SS SO <<<"$(closes silent)"
read -r HF HS HO <<<"$(closes half)"
if [ "$SF" = "$SILENT" ] && [ "$HF" = "$HALF" ]; then
  echo "  last silent close $(latest_close_ms silent) ms, last half-sent close $(latest_close_ms half) ms after SIGTERM"
  pass
else
  fail "silent: ${SF} within ${CLOSE_MS} ms, ${SS} later, ${SO} still open; half-sent: ${HF} within, ${HS} later, ${HO} open (want all ${SILENT} and ${HALF} within; main holds them to the 30 s header-read timeout)" \
    "last silent close $(latest_close_ms silent) ms, last half-sent close $(latest_close_ms half) ms after SIGTERM"
fi

begin_test "CONTROL: every idle keep-alive connection is closed within ${CLOSE_MS} ms of SIGTERM"
read -r UF US UO <<<"$(closes used)"
if [ "$UF" = "$USED" ]; then pass
else fail "used: ${UF} within ${CLOSE_MS} ms, ${US} later, ${UO} still open (want all ${USED})"; fi

begin_test "CONTROL: the request held in flight across SIGTERM completes 200"
C="$(cat "${WORK}/inflight.code" 2>/dev/null)"
if [ "$C" = "200" ]; then pass
else fail "the held request answered ${C} (want 200)" "$(head -c 300 "${WORK}/inflight.body" 2>/dev/null)"; fi

ELAPSED=$(( T_EXIT - T0 ))
STATE="$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' "$BACKEND_CONTAINER" 2>/dev/null)"
begin_test "FIX #7510: the process exits 0 within $(( EXIT_MS / 1000 )) s of SIGTERM"
if [ "$STATE" = "exited 0" ] && [ "$ELAPSED" -le "$EXIT_MS" ]; then echo "  exited 0, ${ELAPSED} ms after SIGTERM"; pass
else fail "backend '${STATE}' ${ELAPSED} ms after SIGTERM (want 'exited 0' within ${EXIT_MS} ms; main waits for the 30 s header-read timeout)"; fi

begin_test "CONTROL: it exits after the held request, and logs the end of the HTTP server and of the shutdown"
LOG="$(docker logs --since 5m "$BACKEND_CONTAINER" 2>&1 | tail -200)"
missing=""
for phrase in "HTTP server shut down" "shutdown complete"; do
  grep -qF "$phrase" <<<"$LOG" || missing="${missing} '${phrase}'"
done
if [ -z "$missing" ] && [ "$ELAPSED" -ge "$HOLD_MS" ]; then pass
else fail "exit ${ELAPSED} ms after SIGTERM (want >= ${HOLD_MS}), missing in the log:${missing:- none}" "$(grep -iE 'shutdown|SIGTERM|shut down' <<<"$LOG" | tail -10)"; fi

begin_test "CONTROL after: docker start brings the backend back to ready"
docker start "$BACKEND_CONTAINER" >/dev/null 2>&1
if wait_ready; then pass; else fail "/readyz not 200 within ${READY_TIMEOUT}s of docker start" "$(body)"; fi

end_suite
