#!/usr/bin/env bash
# =============================================================================
# tiers/migration-source-timestamps/oracle.sh: opt-in import of a Nexus
#          source's dates on migration (artifact-keeper#6519)
# =============================================================================
# run.sh has stood up `storage.filesystem upstreams.mock-nexus-dates` with
# RATE_LIMIT_ENABLED=false and exported BASE_URL, DB_CONTAINER, DTF_SLOT,
# DTF_DIR, ADMIN_USER, ADMIN_PASS, RUN_ID, JUNIT_OUTPUT_DIR, COMMON_SH.
#
# SOURCE (fixtures/mock_nexus_dates.py, dates from _dates.json)
#   nxd-on    raw    dates/old.bin      blobCreated [null, 2021-03-04T05:06:07.123]
#                                       (Nexus 3.68's duplicated key), lastModified
#                                       2022, lastDownloaded 2024-05-06T07:08:09.456
#                    dates/touched.bin  blobCreated 2023, lastModified 2022-11-11
#                                       (older, NEXUS-31391), never downloaded
#                    dates/future.bin   every date in 2099 (a skewed source clock)
#                    dates/epoch.bin    1970 and 0001 dates (a zero value, below
#                                       the floor)
#   nxd-off   raw    dates/old.bin      the same dates as nxd-on's
#   nxd-conda conda  noarch/<pkg>       a real conda v1 package, 2021 dates and a
#                                       lastDownloaded
#
# RUNS
#   A  nxd-on + nxd-conda with import_source_timestamps=true
#   B  nxd-off without the flag
#   C  A again, nothing changed in the source: must write nothing
#   D  A again after the source moved old.bin's lastDownloaded later and its
#      blobCreated earlier, and touched.bin got a lastDownloaded
#
# Every time comparison runs in Postgres (exact timestamptz equality against
# the source's ISO string, or against now() captured before a run), so the
# shell never parses a date. bash 3.2 safe.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${DB_CONTAINER:?}"; : "${COMMON_SH:?}"; : "${DTF_SLOT:?}"; : "${DTF_DIR:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"

SUF="${RUN_ID##*-}-$$"
read -r -a CURLF <<< "--path-as-is ${CURL_TIMEOUT}"
MOCK="ak-dtf${DTF_SLOT}-mock-nexus"
MARKER="artifact-keeper-migration/nexus (lastDownloaded)"

ON="nxd-on"; OFF="nxd-off"; CONDA="nxd-conda"
OLD="dates/old.bin"; TOUCHED="dates/touched.bin"; FUTURE="dates/future.bin"; EPOCH="dates/epoch.bin"
CONDA_PKG="dtfdates-1.0-0.tar.bz2"

OLD_BLOB="2021-03-04T05:06:07.123+00:00"
OLD_MOD="2022-02-02T00:00:00.000+00:00"
OLD_DL="2024-05-06T07:08:09.456+00:00"
TOUCHED_BLOB="2023-07-01T00:00:00.000+00:00"
TOUCHED_MOD="2022-11-11T11:11:11.000+00:00"
FUTURE_AT="2099-01-01T00:00:00.000+00:00"
EPOCH_AT="1970-01-01T00:00:00.000+00:00"
ZERO_AT="0001-01-01T00:00:00.000+00:00"
# Run D
OLD_BLOB2="2020-12-12T12:12:12.000+00:00"
OLD_DL2="2025-09-09T09:09:09.000+00:00"
TOUCHED_DL2="2025-01-01T00:00:00.000+00:00"

WORK="$(mktemp -d -t dtf-migdates-XXXXXX)"
add_exit_handler "rm -rf '${WORK}'"

aj() { # METHOD PATH [BODY] -> response body
  if [ -n "${3:-}" ]; then
    curl -s "${CURLF[@]}" -X "$1" "${BASE_URL}${2}" -H "Authorization: Bearer ${ADMIN_TOKEN}" \
      -H 'Content-Type: application/json' -d "$3" 2>/dev/null || true
  else
    curl -s "${CURLF[@]}" -X "$1" "${BASE_URL}${2}" -H "Authorization: Bearer ${ADMIN_TOKEN}" 2>/dev/null || true
  fi
}
jqf() { echo "$1" | jq -r "$2" 2>/dev/null || echo "$3"; }
psql_ak() {
  docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tAc "$1" 2>/dev/null \
    | tr -d '[:space:]' || echo "?"
}
psql_rows() { docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tAc "$1" 2>/dev/null || true; }

# The live migrated row of REPO whose path ends in FILE, as a SQL subquery
art() { echo "(SELECT a.id FROM artifacts a JOIN repositories r ON r.id = a.repository_id \
WHERE r.key = '$1' AND a.path LIKE '%$2' AND NOT a.is_deleted LIMIT 1)"; }
markers() { psql_ak "SELECT count(*) FROM download_statistics WHERE artifact_id = $(art "$1" "$2") AND user_agent = '${MARKER}';"; }
downloads() { psql_ak "SELECT count(*) FROM download_statistics WHERE artifact_id = $(art "$1" "$2");"; }
# REPO FILE -> created_at, updated_at, row version and marker rows, for a diff
state() {
  psql_rows "SELECT a.created_at, a.updated_at, a.xmin::text,
      coalesce((SELECT string_agg(d.downloaded_at::text || '/' || d.xmin::text, ',' ORDER BY d.downloaded_at)
                FROM download_statistics d WHERE d.artifact_id = a.id), '-')
    FROM artifacts a WHERE a.id = $(art "$1" "$2");" | tr -d '\n'
}
now_db() { psql_rows "SELECT now()::text;" | tr -d '\n'; }

run_job() { # CONFIG_JSON REPOS... -> echoes "<job id> <status>"
  local cfg="$1" repos job st i
  shift
  repos="$(printf '%s\n' "$@" | jq -R . | jq -sc .)"
  job="$(jqf "$(aj POST /api/v1/migrations "$(jq -nc --arg cid "$CONN_ID" --argjson r "$repos" --argjson c "$cfg" '{
    source_connection_id: $cid, job_type: "full",
    config: ({ include_repos: $r, include_users: false, include_groups: false,
               include_permissions: false, concurrent_transfers: 1, throttle_delay_ms: 0 } + $c)
  }')")" '.id // empty' '')"
  if [ -z "$job" ]; then echo "none create"; return 0; fi
  aj POST "/api/v1/migrations/${job}/start" >/dev/null
  st=""
  for ((i = 0; i < 180; i++)); do
    st="$(jqf "$(aj GET "/api/v1/migrations/${job}")" '.status // empty' '')"
    case "$st" in completed|completed_with_errors|failed|cancelled) break ;; esac
    sleep 1
  done
  echo "${job} ${st:-unknown}"
}
job_counts() { jqf "$(aj GET "/api/v1/migrations/${1}")" '"\(.status) total=\(.total_items) completed=\(.completed_items) skipped=\(.skipped_items) failed=\(.failed_items) \(.error_message // "")"' '?'; }

write_dates() { # OLD_BLOB OLD_DL TOUCHED_DL -> _dates.json into the mock
  jq -n --arg ob "$1" --arg om "$OLD_MOD" --arg od "$2" \
        --arg tb "$TOUCHED_BLOB" --arg tm "$TOUCHED_MOD" --arg td "$3" --arg f "$FUTURE_AT" --arg e "$EPOCH_AT" --arg z "$ZERO_AT" \
        --arg on "$ON" --arg off "$OFF" --arg c "$CONDA" --arg cp "noarch/${CONDA_PKG}" \
        --arg old "$OLD" --arg touched "$TOUCHED" --arg future "$FUTURE" --arg epoch "$EPOCH" '
    def nz: if . == "" then null else . end;
    {
      ($on + "/" + $old):     { blobCreated: [null, $ob], lastModified: $om, lastDownloaded: $od },
      ($on + "/" + $touched): { blobCreated: [$tb], lastModified: $tm, lastDownloaded: ($td | nz) },
      ($on + "/" + $future):  { blobCreated: [$f, null], lastModified: $f, lastDownloaded: $f },
      ($on + "/" + $epoch):   { blobCreated: [$e], lastModified: $z, lastDownloaded: $e },
      ($off + "/" + $old):    { blobCreated: [null, $ob], lastModified: $om, lastDownloaded: $od },
      ($c + "/" + $cp):       { blobCreated: [$ob], lastModified: $om, lastDownloaded: $od }
    }' > "${WORK}/_dates.json" && docker cp "${WORK}/_dates.json" "${MOCK}:/srv/catalog/_dates.json" >/dev/null 2>&1
}

begin_suite "migration-source-timestamps"
auth_admin

# ===========================================================================
# SETUP
# ===========================================================================
SRC="${WORK}/src"
setup_err=""
mkdir -p "${SRC}/${ON}/dates" "${SRC}/${OFF}/dates" "${SRC}/${CONDA}/noarch"
for f in "$OLD" "$TOUCHED" "$FUTURE" "$EPOCH"; do
  printf 'dtf #6519 %s %s %s\n' "$ON" "$f" "$SUF" > "${SRC}/${ON}/${f}"
done
printf 'dtf #6519 %s %s %s\n' "$OFF" "$OLD" "$SUF" > "${SRC}/${OFF}/${OLD}"
bash "${DTF_DIR}/fixtures/conda/build.sh" "${SRC}/${CONDA}/noarch" dtfdates 1.0 0 noarch >/dev/null 2>&1 \
  || setup_err="${setup_err}conda build; "
[ -f "${SRC}/${CONDA}/noarch/${CONDA_PKG}" ] || setup_err="${setup_err}no ${CONDA_PKG}; "
docker cp "${SRC}/." "${MOCK}:/srv/catalog/" >/dev/null 2>&1 || setup_err="${setup_err}docker cp; "
write_dates "$OLD_BLOB" "$OLD_DL" "" || setup_err="${setup_err}dates; "
# The mock emits the duplicated blobCreated key (proves the fixture, not the backend)
DUP="$(docker exec "$MOCK" python3 -c "import urllib.request; \
print(urllib.request.urlopen('http://127.0.0.1/service/rest/v1/assets?repository=${ON}').read().decode())" 2>&1)"
case "$DUP" in *'"blobCreated":null,"blobCreated":"'"$OLD_BLOB"'"'*) ;; *) setup_err="${setup_err}mock dates; " ;; esac

CONN_ID="$(jqf "$(aj POST /api/v1/migrations/connections "$(jq -nc --arg n "dtf-migdates-${SUF}" '{
  name: $n, url: "http://mock-nexus", auth_type: "basic_auth",
  source_type: "nexus", credentials: {username: "dtf", password: "dtf"}
}')")" '.id // empty' '')"
[ -n "$CONN_ID" ] || setup_err="${setup_err}connection; "
if [ -n "$setup_err" ]; then
  begin_test "setup: load the mock Nexus source and connect to it"
  infra_fail "$setup_err" "$(echo "$DUP" | head -c 800)"
  end_suite
fi

T_A="$(now_db)"
RUN_A="$(run_job '{"import_source_timestamps": true}' "$ON" "$CONDA")"
T_B="$(now_db)"
RUN_B="$(run_job '{}' "$OFF")"
echo "  [observe] run A ${RUN_A}: $(job_counts "${RUN_A%% *}")"
echo "  [observe] run B ${RUN_B}: $(job_counts "${RUN_B%% *}")"

begin_test "CONTROL: both runs complete and every source file is a live migrated row"
LIVE="$(psql_ak "SELECT count(*) FROM artifacts a JOIN repositories r ON r.id = a.repository_id
  WHERE r.key IN ('${ON}', '${OFF}', '${CONDA}') AND NOT a.is_deleted AND a.origin->>'kind' = 'migration';")"
CONDA_FMT="$(psql_ak "SELECT format::text FROM repositories WHERE key = '${CONDA}';")"
if [ "${RUN_A#* }" = "completed" ] && [ "${RUN_B#* }" = "completed" ] && [ "$LIVE" = "6" ] \
   && [ "$CONDA_FMT" = "conda_native" ]; then
  pass
else
  fail "run A ${RUN_A}, run B ${RUN_B}, ${LIVE} live migrated rows (want 6), ${CONDA} format ${CONDA_FMT}" \
    "A: $(job_counts "${RUN_A%% *}")
B: $(job_counts "${RUN_B%% *}")
$(psql_rows "SELECT r.key, a.path, a.origin FROM artifacts a JOIN repositories r ON r.id = a.repository_id
  WHERE r.key LIKE 'nxd-%' ORDER BY 1, 2;")"
  end_suite
fi

# ===========================================================================
# Run A: flag on
# ===========================================================================
begin_test "FIX #6519: with the flag created_at is the earliest non-null of the duplicated blobCreated keys"
GOT="$(psql_rows "SELECT created_at FROM artifacts WHERE id = $(art "$ON" "$OLD");" | tr -d '\n')"
if [ "$(psql_ak "SELECT created_at = '${OLD_BLOB}'::timestamptz FROM artifacts WHERE id = $(art "$ON" "$OLD");")" = "t" ]; then
  pass
else
  fail "${ON}/${OLD} created_at ${GOT}, want the source blobCreated ${OLD_BLOB} (run A started ${T_A})"
fi

begin_test "FIX #6519: with the flag created_at is lastModified when it is older than blobCreated (NEXUS-31391)"
GOT="$(psql_rows "SELECT created_at FROM artifacts WHERE id = $(art "$ON" "$TOUCHED");" | tr -d '\n')"
if [ "$(psql_ak "SELECT created_at = '${TOUCHED_MOD}'::timestamptz FROM artifacts WHERE id = $(art "$ON" "$TOUCHED");")" = "t" ]; then
  pass
else
  fail "${ON}/${TOUCHED} created_at ${GOT}, want lastModified ${TOUCHED_MOD} (blobCreated is ${TOUCHED_BLOB})"
fi

begin_test "FIX #6519: the source lastDownloaded is exactly one marker row with the migration user agent"
ROWS="$(psql_rows "SELECT downloaded_at, user_agent, coalesce(user_id::text, '-'), coalesce(ip_address::text, '-')
  FROM download_statistics WHERE artifact_id = $(art "$ON" "$OLD");")"
if [ "$(downloads "$ON" "$OLD")" = "1" ] && [ "$(markers "$ON" "$OLD")" = "1" ] \
   && [ "$(psql_ak "SELECT downloaded_at = '${OLD_DL}'::timestamptz AND user_id IS NULL AND ip_address IS NULL
        FROM download_statistics WHERE artifact_id = $(art "$ON" "$OLD");")" = "t" ]; then
  pass
else
  fail "want one row at ${OLD_DL}, user agent '${MARKER}', no user and no IP" "${ROWS:-<no download_statistics rows>}"
fi

begin_test "GUARD #6519: an asset the source never served gets no download row"
N="$(downloads "$ON" "$TOUCHED")"
if [ "$N" = "0" ]; then pass; else fail "${ON}/${TOUCHED} has ${N} download_statistics rows, want 0"; fi

begin_test "FIX #6519: source dates in the future are clamped to now, the marker row too"
if [ "$(psql_ak "SELECT a.created_at <= now() AND a.created_at >= '${T_A}'::timestamptz
       FROM artifacts a WHERE a.id = $(art "$ON" "$FUTURE");")" = "t" ] \
   && [ "$(markers "$ON" "$FUTURE")" = "1" ] \
   && [ "$(psql_ak "SELECT bool_and(downloaded_at <= now() AND downloaded_at >= '${T_A}'::timestamptz)
       FROM download_statistics WHERE artifact_id = $(art "$ON" "$FUTURE") AND user_agent = '${MARKER}';")" = "t" ]; then
  pass
else
  fail "${ON}/${FUTURE} (source dates ${FUTURE_AT}): want created_at and one marker row between run A's start ${T_A} and now" \
    "$(state "$ON" "$FUTURE")"
fi

begin_test "GUARD #6519: source dates before 2000 are dropped, the row keeps the import time and gets no marker"
N="$(downloads "$ON" "$EPOCH")"
if [ "$(psql_ak "SELECT created_at >= '${T_A}'::timestamptz FROM artifacts WHERE id = $(art "$ON" "$EPOCH");")" = "t" ] \
   && [ "$N" = "0" ]; then
  pass
else
  fail "${ON}/${EPOCH} (source dates ${EPOCH_AT}, ${ZERO_AT}): $(state "$ON" "$EPOCH"), ${N} download rows; \
want created_at at or after ${T_A} and none, so max_age cleanup does not take it at once"
fi

begin_test "GUARD #6519: updated_at stays the import time with the flag"
if [ "$(psql_ak "SELECT bool_and(a.updated_at >= '${T_A}'::timestamptz) FROM artifacts a
       JOIN repositories r ON r.id = a.repository_id WHERE r.key = '${ON}' AND NOT a.is_deleted;")" = "t" ]; then
  pass
else
  fail "an ${ON} row has updated_at before run A started (${T_A}): incremental backups and peer sync read it as a change cursor" \
    "$(state "$ON" "$OLD")"
fi

begin_test "GUARD #6519: a conda target keeps the import time and gets no marker row, flag or not"
N="$(downloads "$CONDA" "$CONDA_PKG")"
if [ "$(psql_ak "SELECT created_at >= '${T_A}'::timestamptz FROM artifacts WHERE id = $(art "$CONDA" "$CONDA_PKG");")" = "t" ] \
   && [ "$N" = "0" ]; then
  pass
else
  fail "${CONDA}/noarch/${CONDA_PKG}: created_at/updated_at/xmin/downloads $(state "$CONDA" "$CONDA_PKG"), ${N} download rows; \
want created_at at or after ${T_A} and none (CEP 47 indexed_timestamp falls back to created_at)"
fi

# ===========================================================================
# Run B: flag off
# ===========================================================================
begin_test "GUARD #6519: without the flag the same source dates are ignored"
N="$(downloads "$OFF" "$OLD")"
if [ "$(psql_ak "SELECT created_at >= '${T_B}'::timestamptz FROM artifacts WHERE id = $(art "$OFF" "$OLD");")" = "t" ] \
   && [ "$N" = "0" ]; then
  pass
else
  fail "${OFF}/${OLD}: $(state "$OFF" "$OLD"), ${N} download rows; want created_at at or after run B's start ${T_B} and none"
fi

# ===========================================================================
# Run C: the same job again, nothing changed in the source
# ===========================================================================
# future.bin is left out: its clamped dates are "now", which a later run's now
# always passes, so it is observed only.
BEFORE=""
for f in "$OLD" "$TOUCHED"; do BEFORE="${BEFORE}${f}: $(state "$ON" "$f")
"; done
FUT_BEFORE="$(state "$ON" "$FUTURE")"
RUN_C="$(run_job '{"import_source_timestamps": true}' "$ON")"
AFTER=""
for f in "$OLD" "$TOUCHED"; do AFTER="${AFTER}${f}: $(state "$ON" "$f")
"; done
echo "  [observe] run C ${RUN_C}: $(job_counts "${RUN_C%% *}")"
echo "  [observe] ${FUTURE} before run C: ${FUT_BEFORE}"
echo "  [observe] ${FUTURE} after run C:  $(state "$ON" "$FUTURE")"

begin_test "GUARD #6519: a delta re-run over an unchanged source writes nothing (same rows, same row versions)"
if [ "${RUN_C#* }" = "completed" ] && [ "$BEFORE" = "$AFTER" ]; then
  pass
else
  fail "run C ${RUN_C}: created_at, updated_at, xmin or the download rows changed" "before:
${BEFORE}after:
${AFTER}"
fi

# ===========================================================================
# Run D: the source moved on
# ===========================================================================
write_dates "$OLD_BLOB2" "$OLD_DL2" "$TOUCHED_DL2"
RUN_D="$(run_job '{"import_source_timestamps": true}' "$ON")"
echo "  [observe] run D ${RUN_D}: $(job_counts "${RUN_D%% *}")"

begin_test "FIX #6519: a delta run moves the marker row to a newer lastDownloaded instead of adding one"
ROWS="$(psql_rows "SELECT downloaded_at, user_agent FROM download_statistics WHERE artifact_id = $(art "$ON" "$OLD");")"
if [ "${RUN_D#* }" = "completed" ] && [ "$(downloads "$ON" "$OLD")" = "1" ] \
   && [ "$(psql_ak "SELECT downloaded_at = '${OLD_DL2}'::timestamptz FROM download_statistics
        WHERE artifact_id = $(art "$ON" "$OLD") AND user_agent = '${MARKER}';")" = "t" ]; then
  pass
else
  fail "run D ${RUN_D}: want one marker row for ${ON}/${OLD} at ${OLD_DL2}" "${ROWS:-<no rows>}"
fi

begin_test "FIX #6519: a delta run moves created_at to an earlier source date"
if [ "$(psql_ak "SELECT created_at = '${OLD_BLOB2}'::timestamptz FROM artifacts WHERE id = $(art "$ON" "$OLD");")" = "t" ]; then
  pass
else
  fail "${ON}/${OLD}: $(state "$ON" "$OLD"), want created_at ${OLD_BLOB2}"
fi

begin_test "FIX #6519: a delta run adds the marker row of an artifact first downloaded since the last run"
if [ "$(markers "$ON" "$TOUCHED")" = "1" ] \
   && [ "$(psql_ak "SELECT downloaded_at = '${TOUCHED_DL2}'::timestamptz FROM download_statistics
        WHERE artifact_id = $(art "$ON" "$TOUCHED") AND user_agent = '${MARKER}';")" = "t" ]; then
  pass
else
  fail "${ON}/${TOUCHED}: want one marker row at ${TOUCHED_DL2}" "$(state "$ON" "$TOUCHED")"
fi

end_suite
