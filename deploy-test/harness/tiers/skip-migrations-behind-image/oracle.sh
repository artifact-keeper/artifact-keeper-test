#!/usr/bin/env bash
# =============================================================================
# tiers/skip-migrations-behind-image/oracle.sh: with SKIP_MIGRATIONS=true a
#                                               backend refuses a database
#                                               behind its image and starts on
#                                               one ahead of it
#                                               (artifact-keeper#6591)
# =============================================================================
# run.sh has stood up `storage.filesystem` and exported BASE_URL,
# DB_CONTAINER, RUN_ID, RELEASE_GATE=1, JUNIT_OUTPUT_DIR, COMMON_SH. Only this
# slot's Postgres is edited, and an EXIT trap puts the ledger back and removes
# the second container.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${DB_CONTAINER:?}"; : "${COMMON_SH:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"

SLOT="${DTF_SLOT:-x}"
BACKEND_CTR="ak-dtf${SLOT}-backend"
POD="ak-dtf${SLOT}-skip6591"
WORK="$(mktemp -d -t dtf-skip6591-XXXXXX)"
psql_db() { docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -v ON_ERROR_STOP=1 -Atc "$1" 2>&1; }

LATEST=""; NEWER=""
restore_ledger() {
  if [ -n "$LATEST" ]; then
    psql_db "INSERT INTO _sqlx_migrations SELECT * FROM dtf_skip6591_saved ON CONFLICT (version) DO UPDATE SET success = EXCLUDED.success" >/dev/null
  fi
  [ -z "$NEWER" ] || psql_db "DELETE FROM _sqlx_migrations WHERE version = ${NEWER}" >/dev/null
  psql_db "DROP TABLE IF EXISTS dtf_skip6591_saved" >/dev/null
}
cleanup() {
  docker rm -f "$POD" >/dev/null 2>&1 || true
  restore_ledger
  rm -rf "$WORK"
}
trap cleanup EXIT

# second_pod <seconds>: run the slot backend's image, network, volume and
# environment plus SKIP_MIGRATIONS=true. Prints "up" when it logged the skip
# and is still running after <seconds>, "exited <code>" when it stopped.
second_pod() {
  local deadline=$(( $(date +%s) + $1 )) state
  docker rm -f "$POD" >/dev/null 2>&1 || true
  docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$BACKEND_CTR" | grep -v '^SKIP_MIGRATIONS=' | grep . > "${WORK}/env"
  docker run -d --name "$POD" \
    --network "$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{end}}' "$BACKEND_CTR")" \
    --volumes-from "$BACKEND_CTR" --env-file "${WORK}/env" -e SKIP_MIGRATIONS=true \
    "$(docker inspect -f '{{.Config.Image}}' "$BACKEND_CTR")" >/dev/null 2>&1 || { echo "not-started"; return; }
  while [ "$(date +%s)" -lt "$deadline" ]; do
    state="$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' "$POD" 2>/dev/null)"
    case "$state" in exited*|dead*) echo "exited ${state#* }"; return ;; esac
    sleep 2
  done
  docker logs "$POD" > "${WORK}/pod.log" 2>&1
  if grep -q "skipping automatic database migrations" "${WORK}/pod.log"; then echo up; else echo "not-ready"; fi
}
pod_log() { docker logs "$POD" 2>&1 | { grep -E "SKIP_MIGRATIONS|refusing to start" || true; } | head -3 | cut -c1-400; }

begin_suite "skip-migrations-behind-image"

begin_test "setup: read the image's newest migration from the ledger the slot backend wrote"
LATEST_V="$(psql_db "SELECT max(version) FROM _sqlx_migrations WHERE success")"
if [[ "$LATEST_V" =~ ^[0-9]+$ ]]; then echo "  newest applied: ${LATEST_V}"; pass
else infra_fail "could not read the migration ledger: ${LATEST_V}"; end_suite; fi

begin_test "CONTROL: on the up to date ledger a second pod with SKIP_MIGRATIONS=true starts"
ST="$(second_pod 30)"
if [ "$ST" = "up" ]; then pass; else fail "second pod ${ST}, want up" "$(pod_log)"; fi

begin_test "setup: unrecord the newest migration (the migration Job never ran)"
OUT="$(psql_db "BEGIN;
  CREATE TABLE dtf_skip6591_saved AS SELECT * FROM _sqlx_migrations WHERE version = ${LATEST_V};
  DELETE FROM _sqlx_migrations WHERE version = ${LATEST_V};
  COMMIT;")"
if [ "$(psql_db "SELECT count(*) FROM dtf_skip6591_saved")" = "1" ]; then LATEST="$LATEST_V"; pass
else infra_fail "could not move the ledger row aside" "$OUT"; end_suite; fi

begin_test "FIX #6591: the second pod refuses a database behind its image, naming ${LATEST_V}"
ST="$(second_pod 60)"; LOG="$(pod_log)"
if [ "${ST%% *}" = "exited" ] && [ "$ST" != "exited 0" ] \
  && printf '%s' "$LOG" | grep -q "refusing to start with SKIP_MIGRATIONS=true" \
  && printf '%s' "$LOG" | grep -q "\[${LATEST_V}\]"; then echo "  ${ST}"; pass
else fail "second pod ${ST}: a pod whose migrations never ran must not serve on the older schema" "$LOG"; fi

begin_test "setup: record the newest migration as failed (success = false)"
OUT="$(psql_db "INSERT INTO _sqlx_migrations SELECT * FROM dtf_skip6591_saved; UPDATE _sqlx_migrations SET success = false WHERE version = ${LATEST_V}")"
if [ "$(psql_db "SELECT success FROM _sqlx_migrations WHERE version = ${LATEST_V}")" = "f" ]; then pass
else infra_fail "could not mark the migration failed" "$OUT"; end_suite; fi

begin_test "FIX #6591: the second pod refuses a migration recorded as failed"
ST="$(second_pod 60)"; LOG="$(pod_log)"
if [ "${ST%% *}" = "exited" ] && [ "$ST" != "exited 0" ] \
  && printf '%s' "$LOG" | grep -q "\[${LATEST_V}\] are recorded as failed"; then echo "  ${ST}"; pass
else fail "second pod ${ST}: a failed migration is not an applied one" "$LOG"; fi

begin_test "setup: restore the row and record a newer migration (a rollback leaves the ledger ahead)"
psql_db "UPDATE _sqlx_migrations SET success = true WHERE version = ${LATEST_V}" >/dev/null
NEWER_V=$(( LATEST_V + 500 ))
OUT="$(psql_db "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time)
    VALUES (${NEWER_V}, 'dtf skip6591 newer release', true, '\\x00'::bytea, 1)")"
if [ "$(psql_db "SELECT count(*) FROM _sqlx_migrations WHERE version = ${NEWER_V}")" = "1" ]; then NEWER="$NEWER_V"; pass
else infra_fail "could not record the newer migration" "$OUT"; end_suite; fi

begin_test "CONTROL: on a ledger ahead of the image a second pod with SKIP_MIGRATIONS=true starts"
ST="$(second_pod 30)"
if [ "$ST" = "up" ]; then pass; else fail "second pod ${ST}, want up (the rollback case)" "$(pod_log)"; fi

begin_test "CONTROL: the slot's own backend still serves"
C="$(curl -s --max-time 10 -o /dev/null -w '%{http_code}' "${BASE_URL}/readyz" 2>/dev/null || echo 000)"
if [ "$C" = "200" ]; then pass; else fail "/readyz ${C}"; fi

end_suite
