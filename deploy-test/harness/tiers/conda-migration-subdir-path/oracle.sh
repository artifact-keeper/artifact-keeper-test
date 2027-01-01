#!/usr/bin/env bash
# =============================================================================
# tiers/conda-migration-subdir-path/oracle.sh: a conda package migrated from
# Artifactory keeps its `<subdir>/<file>` path, so the destination channel's
# repodata.json lists it (artifact-keeper#6532). See the manifest for the gates.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${DTF_DIR:?}"; : "${DTF_SLOT:?}"; : "${DB_CONTAINER:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
# shellcheck source=/dev/null
source "${DTF_DIR}/harness/lib/migration_reuse.sh"
# common.sh turns on errexit; a failing client command is an observation here.
set +e

SUF="${DTF_SLOT}x${RUN_ID##*-}"
MOCK="ak-dtf${DTF_SLOT}-mock-artifactory"
CLIENT="ak-dtf${DTF_SLOT}-client-conda"
SRC_REPO="dtfcat-conda"
NA_PKG="dtfsubna-1.0-0.tar.bz2"
L64_PKG="dtfsubl64-2.0-0.tar.bz2"
WORK="$(mktemp -d -t dtf-csub-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
CURLF=(--max-time 60)
CEP16="${DTF_DIR}/harness/tiers/conda-sharded-remote-virtual/fixtures/cep16.py"
DECODER_IMAGE="docker.io/library/python:3.14-slim"

aj() { local m="$1" p="$2" b="${3:-}"
  if [ -n "$b" ]; then curl -s "${CURLF[@]}" -X "$m" "${BASE_URL}${p}" -H "Authorization: Bearer ${ADMIN_TOKEN}" -H 'Content-Type: application/json' -d "$b" 2>/dev/null || true
  else curl -s "${CURLF[@]}" -X "$m" "${BASE_URL}${p}" -H "Authorization: Bearer ${ADMIN_TOKEN}" 2>/dev/null || true; fi; }
jqf() { echo "$1" | jq -r "$2" 2>/dev/null || echo "$3"; }
psql_q() { docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tAc "$1" 2>/dev/null | tr -d '[:space:]' || true; }

run_job() { # CONFLICT -> job id once terminal
  local body id
  body="$(jq -nc --arg cid "$CONN_ID" --arg repo "$SRC_REPO" --arg cr "$1" '{
    source_connection_id: $cid, job_type: "full",
    config: { include_repos: [$repo], dry_run: false, conflict_resolution: $cr,
              verify_checksums: true, include_users: false, include_groups: false,
              include_permissions: false, concurrent_transfers: 1, throttle_delay_ms: 0 } }')"
  if [ "${2:-}" = approve ]; then
    body="$(dtf_approve_migration_rerun aj "$body" "$SRC_REPO")" || return 1
  fi
  id="$(jqf "$(aj POST /api/v1/migrations "$body")" '.id // empty' '')"
  [ -n "$id" ] || return 0
  aj POST "/api/v1/migrations/${id}/start" >/dev/null
  for _ in $(seq 1 120); do
    case "$(jqf "$(aj GET "/api/v1/migrations/${id}")" '.status // ""' '')" in
      completed|completed_with_errors|failed|cancelled) break ;;
    esac
    sleep 1
  done
  echo "$id"
}
row_path() { psql_q "SELECT string_agg(a.path, ',') FROM artifacts a JOIN repositories r ON r.id = a.repository_id WHERE r.key='${DEST}' AND a.path LIKE '%$1' AND a.is_deleted = false"; }
live_rows() { psql_q "SELECT count(*) FROM artifacts a JOIN repositories r ON r.id = a.repository_id WHERE r.key='${DEST}' AND a.path LIKE '%$1' AND a.is_deleted = false"; }
# repodata_rec <subdir> <file> -> "name version subdir" of the record, or "absent"
repodata_rec() {
  curl -s "${CURLF[@]}" -H "Authorization: Bearer ${ADMIN_TOKEN}" "${BASE_URL}/conda/${DEST}/$1/repodata.json" 2>/dev/null \
    | jq -r --arg f "$2" '((.packages // {})[$f] // (.["packages.conda"] // {})[$f]) as $r
        | if $r == null then "absent" else "\($r.name) \($r.version) \($r.subdir)" end' 2>/dev/null || echo absent
}

decode() { # file -> file.json (CEP-16 msgpack.zst, as the other CEP-16 tiers decode it)
  docker run --rm -i --security-opt label=disable -v "${CEP16}:/app/cep16.py:ro" \
    "$DECODER_IMAGE" python3 -I /app/cep16.py < "$1" > "$1.json" 2>/dev/null \
    && jq -e 'has("doc")' "$1.json" >/dev/null 2>&1
}
# shard_rec <subdir> <name> <file> -> "name version" of the record in the CEP-16 shard, or why not
shard_rec() {
  local c addr
  c="$(curl -s "${CURLF[@]}" -o "$WORK/idx" -w '%{http_code}' -H "Authorization: Bearer ${ADMIN_TOKEN}" \
        "${BASE_URL}/conda/${DEST}/$1/repodata_shards.msgpack.zst" 2>/dev/null || echo 000)"
  [ "$c" = "200" ] || { echo "index-http-$c"; return; }
  decode "$WORK/idx" || { echo "index-undecodable"; return; }
  addr="$(jq -r --arg n "$2" '.doc.shards[$n] // empty | if type == "object" then .bin else . end' "$WORK/idx.json")"
  [ -n "$addr" ] || { echo "not-in-index"; return; }
  c="$(curl -s "${CURLF[@]}" -o "$WORK/shard" -w '%{http_code}' -H "Authorization: Bearer ${ADMIN_TOKEN}" \
        "${BASE_URL}/conda/${DEST}/$1/shards/${addr}.msgpack.zst" 2>/dev/null || echo 000)"
  [ "$c" = "200" ] || { echo "shard-http-$c"; return; }
  decode "$WORK/shard" || { echo "shard-undecodable"; return; }
  jq -r --arg f "$3" '((.doc.packages // {})[$f] // (.doc."packages.conda" // {})[$f]) as $r
    | if $r == null then "not-in-shard" else "\($r.name) \($r.version)" end' "$WORK/shard.json"
}

begin_suite "conda-migration-subdir-path (#6532)"

begin_test "setup: a noarch and a linux-64 conda package in the mock Artifactory, a connection, the migration"
auth_admin
setup_err=""
mkdir -p "$WORK/src/${SRC_REPO}/noarch" "$WORK/src/${SRC_REPO}/linux-64"
bash "${DTF_DIR}/fixtures/conda/build.sh" "$WORK/src/${SRC_REPO}/noarch" dtfsubna 1.0 0 noarch "DTF-CSUB-NA-${SUF}" >/dev/null 2>&1 || setup_err+="build noarch; "
bash "${DTF_DIR}/fixtures/conda/build.sh" "$WORK/src/${SRC_REPO}/linux-64" dtfsubl64 2.0 0 linux-64 >/dev/null 2>&1 || setup_err+="build linux-64; "
[ -s "$WORK/src/${SRC_REPO}/noarch/${NA_PKG}" ] && [ -s "$WORK/src/${SRC_REPO}/linux-64/${L64_PKG}" ] || setup_err+="fixtures missing; "
docker cp "$WORK/src/." "${MOCK}:/srv/catalog/" >/dev/null 2>&1 || setup_err+="docker cp; "
docker exec "$CLIENT" sh -c 'command -v micromamba' >/dev/null 2>&1 || setup_err+="micromamba client missing; "
docker image inspect "$DECODER_IMAGE" >/dev/null 2>&1 || docker pull -q "$DECODER_IMAGE" >/dev/null 2>&1 || setup_err+="decoder image; "
CONN_ID="$(jqf "$(aj POST /api/v1/migrations/connections "$(jq -nc --arg n "dtf-csub-${SUF}" '{
  name: $n, url: "http://mock-artifactory", auth_type: "basic_auth",
  source_type: "artifactory", credentials: {username: "dtf", password: "dtf"} }')")" '.id // empty' '')"
[ -n "$CONN_ID" ] || setup_err+="connection; "
if [ -n "$setup_err" ]; then infra_fail "setup did not complete" "$setup_err"; end_suite; exit $?; fi
JOB1="$(run_job overwrite)"
ROW1="$(aj GET "/api/v1/migrations/${JOB1}")"
DEST="$(psql_q "SELECT r.key FROM repositories r JOIN artifacts a ON a.repository_id = r.id WHERE a.path LIKE '%${NA_PKG}' AND a.is_deleted = false LIMIT 1")"
DEST="${DEST:-$SRC_REPO}"
pass

begin_test "CONTROL: the migration completes 2 of 2 into a conda_native repository"
st="$(jqf "$ROW1" '.status // "?"' '?')"; done1="$(jqf "$ROW1" '.completed_items // 0' 0)"
fmt="$(psql_q "SELECT format::text FROM repositories WHERE key='${DEST}'")"
if [ "$st" = "completed" ] && [ "$done1" = "2" ] && [ "$fmt" = "conda_native" ]; then pass
else fail "migration status=${st} completed=${done1} destination=${DEST} format=${fmt}" "$(echo "$ROW1" | head -c 400)"; fi

begin_test "FIX #6532: each migrated row keeps its source path <subdir>/<file>"
pna="$(row_path "$NA_PKG")"; pl="$(row_path "$L64_PKG")"
if [ "$pna" = "noarch/${NA_PKG}" ] && [ "$pl" = "linux-64/${L64_PKG}" ]; then pass
else fail "#6532: row paths noarch='${pna:-none}' linux-64='${pl:-none}' (want noarch/${NA_PKG}, linux-64/${L64_PKG})"; fi

begin_test "FIX #6532: noarch/repodata.json lists the migrated noarch package"
rec="$(repodata_rec noarch "$NA_PKG")"
if [ "$rec" = "dtfsubna 1.0 noarch" ]; then pass
else fail "#6532: noarch/repodata.json record for ${NA_PKG}: ${rec} (want 'dtfsubna 1.0 noarch')" \
  "$(curl -s "${CURLF[@]}" -H "Authorization: Bearer ${ADMIN_TOKEN}" "${BASE_URL}/conda/${DEST}/noarch/repodata.json" | head -c 600)"; fi

begin_test "FIX #6532: linux-64/repodata.json lists the migrated linux-64 package"
rec="$(repodata_rec linux-64 "$L64_PKG")"
if [ "$rec" = "dtfsubl64 2.0 linux-64" ]; then pass
else fail "#6532: linux-64/repodata.json record for ${L64_PKG}: ${rec} (want 'dtfsubl64 2.0 linux-64')"; fi

begin_test "FIX #6532: the noarch CEP-16 shard index lists the migrated package and its shard carries the record"
rec="$(shard_rec noarch dtfsubna "$NA_PKG")"
if [ "$rec" = "dtfsubna 1.0" ]; then pass
else fail "#6532: noarch shard for dtfsubna: ${rec} (want 'dtfsubna 1.0')"; fi

begin_test "FIX #6532: the noarch package downloads byte-exact from the channel path"
code="$(curl -s "${CURLF[@]}" -o "$WORK/dl.tar.bz2" -w '%{http_code}' -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  "${BASE_URL}/conda/${DEST}/noarch/${NA_PKG}" 2>/dev/null || echo 000)"
want="$(sha256sum "$WORK/src/${SRC_REPO}/noarch/${NA_PKG}" | cut -d' ' -f1)"
got="$(sha256sum "$WORK/dl.tar.bz2" 2>/dev/null | cut -d' ' -f1)"
if [ "$code" = "200" ] && [ "$got" = "$want" ]; then pass
else fail "#6532: GET /conda/${DEST}/noarch/${NA_PKG} -> ${code}, sha256 ${got:-none} (want ${want})"; fi

begin_test "FIX #7615: an unapproved rerun cannot reuse the Conda destination"
DENIED="$(run_job skip)"
if [ -n "$DENIED" ] && aj GET "/api/v1/migrations/$DENIED" \
    | jq -e '.status == "failed" and (.error_summary | contains("reuse approval"))
             and .completed_items == 0' >/dev/null \
    && [ "$(live_rows "$NA_PKG")" = 1 ] && [ "$(live_rows "$L64_PKG")" = 1 ]; then
  pass
else
  fail "unapproved destination reuse was not refused before transfer" "job=$DENIED"
fi

begin_test "CONTROL: a second run (conflict skip) leaves one live row per package"
JOB2="$(run_job skip approve)"
ROW2="$(aj GET "/api/v1/migrations/${JOB2}")"
nna="$(live_rows "$NA_PKG")"; nl="$(live_rows "$L64_PKG")"
st2="$(jqf "$ROW2" '.status // "?"' '?')"
if [ "$st2" = "completed" ] && [ "$nna" = "1" ] && [ "$nl" = "1" ]; then pass
else fail "second run status=${st2}; live rows noarch=${nna} linux-64=${nl}" "$(echo "$ROW2" | head -c 400)"; fi

begin_test "FIX #6532: micromamba installs the migrated noarch package from the destination channel"
# Run this last. Anonymous installation requires a public channel, but both
# migration reruns above must exercise the original private destination.
aj PATCH "/api/v1/repositories/${DEST}" '{"is_public":true}' >/dev/null
docker exec -u root "$CLIENT" sh -c "export MAMBA_ROOT_PREFIX=/tmp/mamba-csub HOME=/tmp CONDA_ALLOW_INSECURE=1; \
micromamba create -y -p /tmp/env-csub --no-rc --override-channels -c 'http://backend:8080/conda/${DEST}' dtfsubna \
&& cat /tmp/env-csub/share/dtfsubna/marker.txt" >"$WORK/mm.log" 2>&1
if grep -q "DTF-CSUB-NA-${SUF}" "$WORK/mm.log"; then pass
else fail "#6532: micromamba could not install dtfsubna from ${DEST}" "$(tail -c 800 "$WORK/mm.log")"; fi

end_suite
