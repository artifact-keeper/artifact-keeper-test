#!/usr/bin/env bash
# =============================================================================
# tiers/conda-remote-shards-synth-flight/oracle.sh: synthesised CEP-16 shards
#   for a shard-less conda Remote fetch the upstream once for concurrent
#   first requests, hold no transaction through the parse, and leave no
#   spill directories behind a killed process (artifact-keeper#5005)
# =============================================================================
# run.sh has stood up `storage.filesystem upstreams.mock-conda` and exported
# BASE_URL, DB_CONTAINER, RUN_ID, DTF_SLOT, DTF_DIR, RELEASE_GATE=1, COMMON_SH.
#
# Topology (keys suffixed per run):
#   RF  public Remote on http://172.16.<slot>.70/flight/<run>/ (1.5 s per GET)
#   RB  public Remote on http://172.16.<slot>.70/bulk/ (300,000 records)
#
# Gates (1.13.0; RED on main before the fix):
#   CONTROL  six concurrent first index requests on RF all answer 200 with
#            the same index, listing dtfsyn-alpha and dtfsyn-beta, from one
#            upstream GET (the proxy already shares that fetch).
#   CONTROL  six concurrent first index requests on RB all answer 200 with
#            the 3,000 bulk names.
#   FIX (a)  while they ran, at most one database session held or waited for
#            the subdir's synthesis lock (advisory class 0x4178): the others
#            waited in the process for the first one (main: each request
#            that queued fetched and held the document and a pooled
#            connection waiting for the lock).
#   FIX (b)  no database session sat idle in a transaction for 2 s or more
#            (main: the lock holder did for the length of the parse).
#   FIX (c)  after a backend restart a spill directory untouched for two
#            hours is gone; CONTROL: a fresh one (a synthesis that may be
#            running) is kept, and the backend serves RF again.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${DTF_DIR:?}"; : "${DTF_SLOT:?}"; : "${DB_CONTAINER:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
set +e

SUF="${RUN_ID##*-}-$$"
TAG="r${SUF}"
RF="synth-flight-${SUF}"
RB="synth-bulk-${SUF}"
UP_F="http://172.16.${DTF_SLOT}.70/flight/${TAG}/"
UP_B="http://172.16.${DTF_SLOT}.70/bulk/"
F_PATH="/flight/${TAG}/noarch/repodata.json.bz2"
CEP16="${DTF_DIR}/harness/tiers/conda-sharded-remote-virtual/fixtures/cep16.py"
PY_IMAGE="docker.io/library/python:3.14-slim"
BACKEND_CTR="ak-dtf${DTF_SLOT}-backend"
MOCK_CTR="ak-dtf${DTF_SLOT}-mock-conda"
BULK_RECORDS=300000
IDLE_LIMIT_MS=2000

WORK="$(mktemp -d -t dtf-synthflight-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

psql_q() { docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -Atc "$1" 2>/dev/null || true; }
mock() { # method path -> body
  docker exec "$MOCK_CTR" python3 -I -c "import sys, urllib.request as u; \
r = u.Request('http://127.0.0.1' + sys.argv[2], method=sys.argv[1]); \
print(u.urlopen(r, timeout=120).read().decode())" "$1" "$2" 2>/dev/null || echo "mock-error"
}
fetch() { # tag path -> status (body in $WORK/<tag>.body)
  curl -s --max-time 240 -o "$WORK/$1.body" -w '%{http_code}' "${BASE_URL}$2" 2>/dev/null || echo 000
}
decode() {
  docker run --rm -i --security-opt label=disable -v "${CEP16}:/app/cep16.py:ro" \
    "$PY_IMAGE" python3 -I /app/cep16.py < "$WORK/$1.body" 2>/dev/null || echo '{"error":"decoder did not run"}'
}
backend_up() { curl -s --max-time 3 -o /dev/null -w '%{http_code}' "${BASE_URL}/health" 2>/dev/null | grep -q 200; }

begin_suite "conda-remote-shards-synth-flight (#5005)"

# =============================================================================
# SETUP
# =============================================================================
begin_test "SETUP: two shard-less Remotes on the mock channel, the bulk document built"
auth_admin
setup_err=""
create_repo "$RF" conda remote "$UP_F" >/dev/null 2>&1 || setup_err+="create ${RF}; "
create_repo "$RB" conda remote "$UP_B" >/dev/null 2>&1 || setup_err+="create ${RB}; "
docker image inspect "$PY_IMAGE" >/dev/null 2>&1 || docker pull -q "$PY_IMAGE" >/dev/null 2>&1 || setup_err+="pull ${PY_IMAGE}; "
bulk_size="$(mock POST "/__bulk/build?records=${BULK_RECORDS}")"
[[ "$bulk_size" =~ ^[0-9]+$ ]] || setup_err+="bulk build: ${bulk_size}; "
echo "  bulk document: ${bulk_size} bytes of bz2"
if [ -n "$setup_err" ]; then infra_fail "setup did not complete" "$setup_err"; end_suite; exit $?; fi
pass

# =============================================================================
# concurrent first requests on a small Remote
# =============================================================================
pids=()
for i in 1 2 3 4 5 6; do
  fetch "f${i}" "/conda/${RF}/noarch/repodata_shards.msgpack.zst" > "$WORK/f${i}.code" &
  pids+=("$!")
done
wait "${pids[@]}"
codes=""; same=1
for i in 1 2 3 4 5 6; do
  codes+="$(cat "$WORK/f${i}.code") "
  cmp -s "$WORK/f1.body" "$WORK/f${i}.body" || same=0
done
decode f1 > "$WORK/f1.json"
names="$(jq -c '.doc.shards | keys' "$WORK/f1.json" 2>/dev/null || echo null)"
hits="$(mock GET "/__hits?path=${F_PATH}")"
echo "  six concurrent index requests: ${codes}; same body ${same}; names ${names}; upstream GETs ${hits}"

begin_test "CONTROL: six concurrent first index requests all answer 200 with the same synthesised index"
if [ "$codes" = "200 200 200 200 200 200 " ] && [ "$same" = 1 ] && [ "$names" = '["dtfsyn-alpha","dtfsyn-beta"]' ]; then
  pass
else
  fail "the concurrent requests were not all served the index" "codes ${codes}, same ${same}, names ${names}"
fi

begin_test "CONTROL: the six concurrent requests shared one upstream GET"
if [ "$hits" = "1" ]; then
  pass
else
  fail "the upstream document was fetched once per request" "upstream GETs ${hits} for 6 requests"
fi

# =============================================================================
# (a) single flight under load, (b) no transaction held idle through the parse
# =============================================================================
bpids=()
for i in 1 2 3 4 5 6; do
  fetch "b${i}" "/conda/${RB}/noarch/repodata_shards.msgpack.zst" > "$WORK/b${i}.code" &
  bpids+=("$!")
done
running() { local p; for p in "${bpids[@]}"; do kill -0 "$p" 2>/dev/null && return 0; done; return 1; }
max_idle=0; max_lockers=0; samples=0; read_ok=0
while running; do
  row="$(psql_q "SELECT COALESCE(round(max(EXTRACT(EPOCH FROM clock_timestamp() - a.state_change)) \
                   FILTER (WHERE a.state = 'idle in transaction') * 1000), 0)::bigint || ' ' || \
                 (SELECT count(*) FROM pg_locks l WHERE l.locktype = 'advisory' AND l.classid = 16760 AND l.objsubid = 2) \
                 FROM pg_stat_activity a WHERE a.datname = 'artifact_registry'")"
  v="${row%% *}"; n="${row##* }"
  [[ "$v" =~ ^[0-9]+$ ]] && [[ "$n" =~ ^[0-9]+$ ]] && read_ok=$((read_ok + 1))
  [[ "$v" =~ ^[0-9]+$ ]] && [ "$v" -gt "$max_idle" ] && max_idle="$v"
  [[ "$n" =~ ^[0-9]+$ ]] && [ "$n" -gt "$max_lockers" ] && max_lockers="$n"
  samples=$((samples + 1))
  sleep 0.2
done
wait "${bpids[@]}"
bcodes=""; bsame=1
for i in 1 2 3 4 5 6; do
  bcodes+="$(cat "$WORK/b${i}.code") "
  cmp -s "$WORK/b1.body" "$WORK/b${i}.body" || bsame=0
done
decode b1 > "$WORK/b1.json"
bulk_names="$(jq -r '.doc.shards | length' "$WORK/b1.json" 2>/dev/null || echo 0)"
echo "  six concurrent bulk index requests: ${bcodes}; same ${bsame}; ${bulk_names} names; ${samples} samples;" \
     "longest idle in transaction ${max_idle} ms; most sessions on the synthesis lock ${max_lockers}"

begin_test "CONTROL: six concurrent first index requests on the bulk Remote all answer its 3,000 names"
if [ "$bcodes" = "200 200 200 200 200 200 " ] && [ "$bsame" = 1 ] && [ "$bulk_names" = "$((BULK_RECORDS / 100))" ] && [ "$read_ok" -ge 5 ]; then
  pass
else
  fail "the bulk synthesis did not serve every request" "codes ${bcodes}: $(head -c 200 "$WORK/b1.body"); same ${bsame}; names ${bulk_names}; samples ${samples} (${read_ok} read)"
fi

begin_test "FIX #5005: concurrent first requests make one flight: at most one database session holds or waits for the subdir's synthesis lock"
if [ "$max_lockers" -le 1 ] && [ "$read_ok" -ge 5 ]; then
  pass
else
  fail "each queued request held a pooled connection (and the fetched document) waiting for the rebuild" \
    "up to ${max_lockers} sessions on the synthesis lock over ${samples} samples"
fi

begin_test "FIX #5005: no database session sat idle in a transaction through the parse (under ${IDLE_LIMIT_MS} ms)"
if [ "$max_idle" -lt "$IDLE_LIMIT_MS" ] && [ "$read_ok" -ge 5 ]; then
  pass
else
  fail "the synthesis held a transaction idle while it parsed the upstream document" \
    "longest idle in transaction ${max_idle} ms over ${samples} samples"
fi

# =============================================================================
# (c) leftover spill directories are swept at startup
# =============================================================================
# The image has no shell: plant through `docker cp -a` of a tar built here,
# owned by the backend's user, and probe with `docker cp` out.
TMP_IN="$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$BACKEND_CTR" 2>/dev/null \
          | sed -n 's/^TMPDIR=//p' | tail -1)"
TMP_IN="${TMP_IN:-/tmp}"
B_USER="$(docker inspect -f '{{.Config.User}}' "$BACKEND_CTR" 2>/dev/null)"
OLD="ak-conda-shard-synth-dtfold${SUF}"
NEW="ak-conda-shard-synth-dtfnew${SUF}"
python3 -I - "$WORK/spills.tar" "$OLD" "$NEW" "${B_USER%%:*}" <<'PY'
import io, sys, tarfile, time
out, old, new, user = sys.argv[1:5]
uid = int(user) if user.isdigit() else 0
now = time.time()
with tarfile.open(out, "w") as tar:
    for name, mtime in ((old, now - 7200), (new, now)):
        d = tarfile.TarInfo(name)
        d.type, d.mode, d.mtime, d.uid, d.gid = tarfile.DIRTYPE, 0o700, mtime, uid, uid
        tar.addfile(d)
        data = b"records\n"
        f = tarfile.TarInfo(name + "/00")
        f.size, f.mode, f.mtime, f.uid, f.gid = len(data), 0o600, mtime, uid, uid
        tar.addfile(f, io.BytesIO(data))
PY
exists() { docker cp "${BACKEND_CTR}:${TMP_IN}/$1" - >/dev/null 2>&1; }
planted="no"
docker cp -a - "${BACKEND_CTR}:${TMP_IN}" < "$WORK/spills.tar" >/dev/null 2>&1 && exists "$OLD" && exists "$NEW" && planted="ok"
docker restart -t 5 "$BACKEND_CTR" >/dev/null 2>&1
up=0
for _ in $(seq 1 90); do backend_up && { up=1; break; }; sleep 2; done
# The sweep runs off the startup path; give it a moment.
gone=0
for _ in $(seq 1 10); do
  exists "$OLD" || { gone=1; break; }
  sleep 1
done
kept=0; exists "$NEW" && kept=1
c_again="$(fetch again "/conda/${RF}/noarch/repodata_shards.msgpack.zst")"
echo "  planted in ${TMP_IN} as ${B_USER:-?}: ${planted}; backend up ${up}; old gone ${gone}; fresh kept ${kept}; index after restart ${c_again}"

begin_test "CONTROL: after the restart the backend serves the Remote again and a fresh spill directory is kept"
if [ "$planted" = "ok" ] && [ "$up" = 1 ] && [ "$kept" = 1 ] && [ "$c_again" = "200" ]; then
  pass
else
  infra_fail "the restart precondition does not hold" "planted ${planted}; up ${up}; fresh kept ${kept}; index ${c_again}"
fi

begin_test "FIX #5005: a spill directory left two hours ago by a killed process is removed at startup"
if [ "$planted" = "ok" ] && [ "$up" = 1 ] && [ "$gone" = 1 ]; then
  pass
else
  fail "the leftover spill directory is still in TMPDIR" "${TMP_IN}/${OLD} present after the restart"
fi

end_suite
