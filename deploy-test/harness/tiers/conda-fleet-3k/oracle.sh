#!/usr/bin/env bash
# =============================================================================
# tiers/conda-fleet-3k/oracle.sh: a fleet of parallel conda installers, each
# installing a locked 1k/2k/3k-package environment from a cold client cache,
# through the stock reverse proxy (artifact-keeper#4188 fleet tier, #4182
# connection budget, #4183 keep-alive; the #4172 release-gate table)
# =============================================================================
# run.sh has stood up storage.filesystem + proxy.stock-caddy +
# limits.reference-pod and exported BASE_URL, DB_CONTAINER, COMMON_SH,
# DTF_DIR, DTF_SLOT, RUN_ID, RESULTS_DIR. See the manifest for the design.
#
# Knobs (environment):
#   FLEET_RUNS         space-separated runs, default "F3" (the release gate):
#                        F1  1k lock,  8 installers, pixi        (smoke)
#                        F2  2k lock, 24 installers, pixi        (mid-scale)
#                        F3  3k lock, 24 installers, pixi, one upload and
#                            one withdrawal during the run       (release gate)
#                        F6  3k lock, 24 installers, classic conda
#                        F7  3k lock, 24 installers, pixi, nofile 1024
#                            (control: documents the client-side wall; its
#                            gate rows are reported, not asserted)
#   FLEET_VIA          caddy (default: http://caddy/conda/..., the stock
#                      Caddyfile) or direct (http://backend:8080/conda/...)
#   FLEET_CONCURRENCY  per-installer concurrent downloads, default 50
#   FLEET_TIMEOUT      seconds one run may take, default 1200
#
# Each run writes ${RESULTS_DIR}/conda-fleet/<run>/summary.json and the
# rendered release-gate table (scripts/conda-scale-report.sh) to
# ${RESULTS_DIR}/conda-fleet/report.md.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${DB_CONTAINER:?}"; : "${COMMON_SH:?}"; : "${DTF_DIR:?}"; : "${DTF_SLOT:?}"
: "${RESULTS_DIR:=${DTF_DIR}/results/conda-fleet-3k}"
# shellcheck source=/dev/null
source "$COMMON_SH"
# common.sh turns on errexit; this oracle checks every status itself.
set +e

require_cmd jq
require_cmd python3

HERE="${DTF_DIR}/harness/tiers/conda-fleet-3k"
GEN="${DTF_DIR}/fixtures/conda/gen-channel.sh"
UPLOAD="${DTF_DIR}/fixtures/conda/upload-channel.sh"
LOCK_SUMS="${DTF_DIR}/fixtures/conda/locks/SHA256SUMS"
INSTALL="${HERE}/fixtures/install.sh"
SUMMARY="${HERE}/fixtures/fleet_summary.py"
REPORT="${DTF_DIR}/../scripts/conda-scale-report.sh"
BACKEND_CTR="ak-dtf${DTF_SLOT}-backend"
NET="ak-dtf${DTF_SLOT}-net"
PIXI_IMAGE="${FLEET_PIXI_IMAGE:-ghcr.io/prefix-dev/pixi:0.87.0}"
CONDA_IMAGE="${FLEET_CONDA_IMAGE:-condaforge/miniforge3:25.11.0-1}"
MAMBA_IMAGE="${FLEET_MAMBA_IMAGE:-mambaorg/micromamba:2.0}"
FLEET_RUNS="${FLEET_RUNS:-F3}"
FLEET_VIA="${FLEET_VIA:-caddy}"
FLEET_CLIENT="${FLEET_CLIENT:-pixi}"
FLEET_CONCURRENCY="${FLEET_CONCURRENCY:-50}"
FLEET_TIMEOUT="${FLEET_TIMEOUT:-1200}"
case "$FLEET_VIA" in
  caddy) CH_HOST="http://caddy" ;;
  direct) CH_HOST="http://backend:8080" ;;
  *) CH_HOST="$FLEET_VIA" ;;
esac
# The release-gate rows (#4172).
GATE_P99_MS=500
GATE_RSS_MIB=256
# A client that keeps its connections opens at most its download concurrency
# (plus a few for redirects and retries); one without keep-alive opens one per
# package. 2x the concurrency is far below the 1,000+ of the latter.
GATE_OPENS=$(( FLEET_CONCURRENCY * 2 ))
export CONDA_FIXTURE_CACHE="${CONDA_FIXTURE_CACHE:-$(dtf_work_parent)/conda-fixtures}"

SUF="$(printf '%s' "${RUN_ID}" | tr -cd '[:alnum:]' | tail -c 8)"
H="cf-h-${SUF}"
dtf_mktemp_dir W dtf-conda-fleet
CH="$W/channel"
OUTROOT="${RESULTS_DIR}/conda-fleet"
mkdir -p "$OUTROOT"

areq() { # <label> <method> <path> [curl args...] -> $W/<label>.{body,code}
  local l="$1" m="$2" p="$3"; shift 3
  curl -s --max-time 120 -X "$m" -H "$(auth_header)" -o "$W/$l.body" -w '%{http_code}' "$@" "${BASE_URL}$p" \
    > "$W/$l.code" 2>/dev/null || echo 000 > "$W/$l.code"
}
code_of() { cat "$W/$1.code" 2>/dev/null || echo 000; }
body_of() { head -c 300 "$W/$1.body" 2>/dev/null | tr -d '\0'; }
metrics_to() { curl -s --max-time 30 -H "$(auth_header)" "${BASE_URL}/api/v1/admin/metrics" > "$1" 2>/dev/null || true; }
# The backend image has no shell. A probe container shares its PID and network
# namespaces and its uid, so /proc/1 is the backend process (VmRSS, fds) and
# /proc/net/snmp is the backend's TCP counters.
PROBE_CTR="ak-dtf${DTF_SLOT}-fleet-probe"
PROBE_IMAGE="${FLEET_PROBE_IMAGE:-python:3.12-slim}"
backend_sh() { docker exec "$PROBE_CTR" sh -c "$1" 2>/dev/null; }
BPID=1

begin_suite "conda-fleet-3k (#4188, #4182, #4183)"

# =============================================================================
# SETUP
# =============================================================================
begin_test "setup: generate the 3,000-name channel, upload the 3k lock's packages to a hosted repository, relock 1k/2k/3k at the proxy"
SETUP_ERR=""
auth_admin
t0=$(date +%s)
bash "$GEN" --names 3000 --versions 5 --builds 2 --subdirs linux-64,noarch \
  --deps-per-package 3 --seed 4187 --locks 1000,2000,3000 --out "$CH" >/dev/null 2>"$W/gen.err"
GEN_WALL=$(( $(date +%s) - t0 ))
[ -f "$CH/MANIFEST.sha256" ] || SETUP_ERR+=" generator failed: $(tail -c 300 "$W/gen.err");"
areq create POST /api/v1/repositories -H 'Content-Type: application/json' \
  -d "{\"key\":\"${H}\",\"name\":\"${H}\",\"format\":\"conda\",\"repo_type\":\"local\",\"is_public\":true}"
case "$(code_of create)" in 200|201) ;; *) SETUP_ERR+=" create ${H}: HTTP $(code_of create) $(body_of create);" ;; esac
bash "$GEN" locks --channel "$CH" --sizes 1000,2000,3000 --channel-url "${CH_HOST}/conda/${H}" --out "$W/locks" \
  >/dev/null 2>"$W/relock.err" || SETUP_ERR+=" relock: $(tail -c 200 "$W/relock.err");"
cut -f1 "$W/locks/env-3k/urls.tsv" 2>/dev/null | awk -F/ '{print $(NF-1)"/"$NF}' > "$W/subset"
# Two packages outside the lock for the mutation under load: OLD is uploaded
# now and withdrawn during F3, NEW is uploaded during F3.
awk 'FILENAME == ARGV[1] {skip[$1] = 1; next}
     $2 ~ /^[^\/]+\/[^\/]+\.(conda|tar\.bz2)$/ && !($2 in skip) && n < 2 {print $2; n++}' \
  "$W/subset" "$CH/MANIFEST.sha256" > "$W/extra" 2>/dev/null || true
MUT_OLD="$(sed -n 1p "$W/extra")"; MUT_NEW="$(sed -n 2p "$W/extra")"
{ cat "$W/subset"; echo "$MUT_OLD"; } > "$W/upload-set"
export AUTH_HEADER; AUTH_HEADER="$(auth_header)"
t1=$(date +%s)
UP="$(UPLOAD_JOBS=16 UPLOAD_ONLY="$W/upload-set" bash "$UPLOAD" "$CH" "$H" 2>"$W/up.err" | tail -1)" || true
UP_WALL=$(( $(date +%s) - t1 ))
[ "$UP" = "uploaded=3001 present=0 failed=0" ] || SETUP_ERR+=" upload: '${UP}' $(tail -c 300 "$W/up.err");"
for k in 1k 2k 3k; do
  printf '[workspace]\nname = "dtf-fleet-%s"\nchannels = ["%s/conda/%s"]\nplatforms = ["linux-64"]\n' \
    "$k" "$CH_HOST" "$H" > "$W/locks/env-$k/pixi.toml"
done
chmod -R a+rX "$W/locks"
PG_MAX="$(docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tAc 'SHOW max_connections' 2>/dev/null | tr -d ' ')"
metrics_to "$W/m0"
POOL_MAX="$(awk '/^ak_db_pool_connections_max[{ ]/ {print $NF; exit}' "$W/m0")"
POOL_MAX="${POOL_MAX%.*}"
docker rm -f "$PROBE_CTR" >/dev/null 2>&1
add_exit_handler "docker rm -f $PROBE_CTR >/dev/null 2>&1 || true"
BUID="$(docker inspect "$BACKEND_CTR" --format '{{.Config.User}}' 2>/dev/null)"
docker run -d --name "$PROBE_CTR" --pid "container:${BACKEND_CTR}" --network "container:${BACKEND_CTR}" \
  --user "${BUID:-0}" --entrypoint sleep "$PROBE_IMAGE" infinity >/dev/null 2>"$W/probe.err" \
  || SETUP_ERR+=" probe container: $(head -c 200 "$W/probe.err");"
backend_sh "ls /proc/${BPID}/fd >/dev/null && grep -q artifact-keeper /proc/${BPID}/cmdline" \
  || SETUP_ERR+=" the probe cannot read the backend's /proc/${BPID};"
if [ -z "$SETUP_ERR" ]; then
  pass "channel ${GEN_WALL}s, upload ${UP} in ${UP_WALL}s, Postgres max_connections ${PG_MAX}, pool max ${POOL_MAX:-?}, via ${CH_HOST}"
else
  infra_fail "setup failed:${SETUP_ERR}"
  end_suite
fi

begin_test "FIXTURE #4187: the generated 1k/2k/3k locks match the committed SHA256SUMS (seed 4187)"
got="$(cd "$CH/locks" && sha256sum env-1k/pixi.lock env-1k/explicit.txt env-2k/pixi.lock env-2k/explicit.txt \
  env-3k/pixi.lock env-3k/explicit.txt 2>/dev/null | sort -k2)"
if [ -f "$LOCK_SUMS" ] && [ "$got" = "$(grep -v '^#' "$LOCK_SUMS" | sort -k2)" ]; then
  pass "$(printf '%s\n' "$got" | wc -l | tr -d ' ') lock files match"
else
  fail "generated locks differ from ${LOCK_SUMS#"${DTF_DIR}/"}" "$(diff <(grep -v '^#' "$LOCK_SUMS" 2>/dev/null | sort -k2) <(printf '%s\n' "$got") | head -20)"
fi

# =============================================================================
# One fleet run
# =============================================================================
# sampler <dir>: one line per second until <dir>/stop exists.
sampler() {
  local d="$1" pg rf pool http
  while [ ! -e "$d/stop" ]; do
    pg="$(docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tA -F ' ' -c \
      "SELECT count(*), count(*) FILTER (WHERE state = 'active') FROM pg_stat_activity
       WHERE datname = 'artifact_registry' AND pid <> pg_backend_pid()" 2>/dev/null)"
    rf="$(backend_sh "awk '/^VmRSS/ {print \$2}' /proc/${BPID}/status; ls /proc/${BPID}/fd | wc -l" | tr '\n' ' ')"
    read -r pool http < <(curl -s --max-time 5 -H "$(auth_header)" "${BASE_URL}/api/v1/admin/metrics" 2>/dev/null \
      | awk '/^ak_db_pool_connections_active[{ ]/ {a=$NF} /^ak_http_connections_open[{ ]/ {h+=$NF}
             END {printf "%s %s\n", (a == "" ? "-" : a), (h == "" ? "-" : h)}')
    echo "$(date +%s) ${pg:-- -} ${rf:-- -} ${pool:--} ${http:--}" | awk 'NF >= 7' >> "$d/samples.tsv"
    sleep 1
  done
}

# fleet <run> <lock k> <installers> <client> <nofile> <mutate 0|1>
fleet() {
  local run="$1" k="$2" n="$3" client="$4" nofile="$5" mutate="$6"
  local rd="${OUTROOT}/${run}" image expect i spid t0 done_n _
  rm -rf "$rd"; mkdir -p "$rd/installers"; chmod 777 "$rd/installers"
  case "$client" in pixi) image="$PIXI_IMAGE" ;; micromamba) image="$MAMBA_IMAGE" ;; *) image="$CONDA_IMAGE" ;; esac
  expect="$(wc -l < "$W/locks/env-$k/urls.tsv" | tr -d ' ')"
  jq -nc --arg run "$run" --arg lock "env-$k" --argjson n "$n" --arg client "$client" --arg via "$CH_HOST" \
    --argjson conc "$FLEET_CONCURRENCY" --argjson nofile "$nofile" --arg image "$image" \
    --argjson pool "${POOL_MAX:-null}" --argjson pg "${PG_MAX:-null}" --argjson expect "$expect" \
    '{run:$run, lock:$lock, packages:$expect, installers:$n, client:$client, via:$via, concurrency:$conc,
      nofile:$nofile, image:$image, pool_max:$pool, pg_max_connections:$pg}' > "$rd/run.json"
  auth_admin >/dev/null 2>&1 || true
  backend_sh "awk '/^VmRSS/ {print \$2}' /proc/${BPID}/status" > "$rd/rss.idle"
  backend_sh "cat /proc/net/snmp" > "$rd/snmp.before"
  metrics_to "$rd/metrics.before"
  sampler "$rd" & spid=$!
  t0=$(date +%s)
  for i in $(seq -w 1 "$n"); do
    docker run -d --name "ak-dtf${DTF_SLOT}-fleet-${i}" --network "$NET" \
      --ulimit "nofile=${nofile}:${nofile}" --security-opt label=disable \
      --user "$(id -u):$(id -g)" -e HOME=/tmp \
      -e CLIENT="$client" -e ID="$i" -e EXPECT="$expect" -e FLEET_CONCURRENCY="$FLEET_CONCURRENCY" \
      -v "$W/locks/env-$k:/locks:ro" -v "$rd/installers:/results" -v "$INSTALL:/fleet/install.sh:ro" \
      --entrypoint /bin/sh "$image" /fleet/install.sh >/dev/null 2>>"$rd/docker.err" &
  done
  wait_pids_except "$spid"
  if [ "$mutate" = 1 ]; then
    # T+10 s: withdraw OLD, upload NEW, while the installers download.
    sleep 10
    local s_del s_put sd
    s_del="$(curl -s --max-time 60 -o /dev/null -w '%{http_code}' -X DELETE -H "$(auth_header)" \
      "${BASE_URL}/conda/${H}/${MUT_OLD}" 2>/dev/null || echo 000)"
    s_put="$(curl -s --max-time 60 -o /dev/null -w '%{http_code}' -X PUT -H "$(auth_header)" \
      -H 'Content-Type: application/octet-stream' --data-binary "@${CH}/${MUT_NEW}" \
      "${BASE_URL}/conda/${H}/${MUT_NEW}" 2>/dev/null || echo 000)"
    echo "{\"at_s\":$(( $(date +%s) - t0 )),\"withdraw\":\"${MUT_OLD}\",\"withdraw_status\":${s_del},\"upload\":\"${MUT_NEW}\",\"upload_status\":${s_put}}" \
      > "$rd/mutation.raw"
  fi
  for _ in $(seq 1 "$FLEET_TIMEOUT"); do
    done_n=$(find "$rd/installers" -name '*.json' | wc -l | tr -d ' ')
    [ "$done_n" -ge "$n" ] && break
    sleep 1
  done
  FLEET_WALL=$(( $(date +%s) - t0 ))
  touch "$rd/stop"; wait "$spid" 2>/dev/null
  metrics_to "$rd/metrics.after"
  backend_sh "cat /proc/net/snmp" > "$rd/snmp.after"
  for i in $(seq -w 1 "$n"); do docker rm -f "ak-dtf${DTF_SLOT}-fleet-${i}" >/dev/null 2>&1 || true; done
  if [ "$mutate" = 1 ] && [ -f "$rd/mutation.raw" ]; then
    # After the run: NEW is listed in its subdir's repodata and OLD is not.
    sd="${MUT_NEW%%/*}"
    curl -s --max-time 60 "${BASE_URL}/conda/${H}/${sd}/repodata.json" > "$W/rd-new.json" 2>/dev/null
    sd="${MUT_OLD%%/*}"
    curl -s --max-time 60 "${BASE_URL}/conda/${H}/${sd}/repodata.json" > "$W/rd-old.json" 2>/dev/null
    jq -c --arg new "${MUT_NEW#*/}" --arg old "${MUT_OLD#*/}" --slurpfile o "$W/rd-old.json" --slurpfile n "$W/rd-new.json" \
      '. + {new_listed: ((($n[0].packages // {}) + ($n[0]["packages.conda"] // {})) | has($new)),
            old_listed: ((($o[0].packages // {}) + ($o[0]["packages.conda"] // {})) | has($old))}' \
      "$rd/mutation.raw" > "$rd/mutation.json" 2>/dev/null || true
  fi
  python3 -I "$SUMMARY" "$rd" > /dev/null 2>"$rd/summary.err" || true
}

# wait_pids_except <pid>: wait for every background job but the sampler.
wait_pids_except() {
  local p
  for p in $(jobs -p); do [ "$p" = "$1" ] || wait "$p" 2>/dev/null; done
}

S() { jq -r "$2 // empty" "${OUTROOT}/$1/summary.json" 2>/dev/null; }

# assert_run <run> <asserted 0|1>: the release-gate rows for one run.
assert_run() {
  local r="$1" strict="$2" n ok
  local check=fail; [ "$strict" = 1 ] || check=note
  note() { pass "CONTROL (reported, not asserted): $1"; }
  n="$(S "$r" .installers)"; ok="$(S "$r" .succeeded)"
  local lock; lock="$(S "$r" .run.lock)"; local cl; cl="$(S "$r" .run.client)"
  echo "  measured ${r}: $(jq -c 'del(.run, .failed)' "${OUTROOT}/${r}/summary.json" 2>/dev/null)"

  begin_test "${r} (${n:-?} x ${lock:-?}, ${cl:-?}): every installer exits 0 and links every marker"
  if [ -n "$n" ] && [ "$n" = "$ok" ] && [ "$n" = "$(S "$r" .run.installers)" ]; then
    pass "${ok}/${n} installed $(S "$r" .run.packages) packages; wall p50 $(S "$r" .wall_s.p50)s max $(S "$r" .wall_s.max)s (fleet ${FLEET_WALL}s)"
  else
    $check "${ok:-0}/${n:-0} of $(S "$r" .run.installers) installers succeeded" \
      "$(jq -c '.failed' "${OUTROOT}/${r}/summary.json" 2>/dev/null) $(head -c 400 "${OUTROOT}/${r}/docker.err" 2>/dev/null)"
  fi

  begin_test "FIX #4182: ${r}: no 5xx other than a counted load-shed 503, no Too many open files"
  local x5 x503 sh
  x5="$(S "$r" .http_5xx)"; x503="$(S "$r" .http_503)"
  sh=$(( $(S "$r" .db_requests_shed) + $(S "$r" .conda_package_shed) + $(S "$r" .backstop_shed) + 0 ))
  if [ -n "$x5" ] && [ "$x5" = "$x503" ] && [ "${x503:-0}" -le "$sh" ] && [ "$(S "$r" .emfile)" = 0 ]; then
    pass "5xx ${x5} (all 503 sheds: ${x503} <= ${sh} counted), EMFILE 0"
  else
    $check "5xx ${x5:-?}, of them 503 ${x503:-?}; sheds counted ${sh} (database gate $(S "$r" .db_requests_shed), package gate $(S "$r" .conda_package_shed), backstop $(S "$r" .backstop_shed)); Too many open files $(S "$r" .emfile); backend open-file limit $(S "$r" .open_files_limit)"
  fi

  begin_test "FIX #4182: ${r}: no pool acquire timeout; Postgres and pool connections stay within their limits"
  local pa pm pgp pgm acq
  pa="$(S "$r" .pool_active_peak)"; pm="$(S "$r" .pool_max)"; pgp="$(S "$r" .pg_connections_peak)"
  pgm="$(S "$r" .pg_max_connections)"; acq="$(S "$r" .db_pool_acquire_failures)"
  if [ "$acq" = 0 ] && [ -n "$pgp" ] && awk -v a="${pa:-0}" -v m="${pm:-0}" -v p="$pgp" -v g="${pgm:-0}" \
       'BEGIN { exit !(a <= m && p < g) }'; then
    pass "pool active peak ${pa}/${pm}, Postgres connections peak ${pgp}/${pgm} (active $(S "$r" .pg_active_peak)), acquire failures 0, sheds $(S "$r" .db_requests_shed)+$(S "$r" .conda_package_shed)"
  else
    $check "pool active peak ${pa:-?}/${pm:-?}, Postgres peak ${pgp:-?}/${pgm:-?}, acquire failures ${acq:-?}"
  fi

  begin_test "${r}: p99 package GET <= ${GATE_P99_MS} ms (server histogram)"
  local gets in500 p99
  gets="$(S "$r" .package_gets)"; in500="$(S "$r" .package_gets_within_500ms)"; p99="$(S "$r" .package_get_p99_ms)"
  if [ "${gets:-0}" -gt 0 ] && awk -v g="$gets" -v w="${in500:-0}" 'BEGIN { exit !(w >= 0.99 * g) }'; then
    pass "${gets} package GETs, ${in500} within 500 ms; p50 $(S "$r" .package_get_p50_ms) ms, p95 $(S "$r" .package_get_p95_ms) ms, p99 ~${p99} ms"
  else
    $check "${gets:-0} package GETs, ${in500:-0} within 500 ms (want >= 99 %); p99 ~${p99:-?} ms"
  fi

  begin_test "${r}: backend RSS rises <= ${GATE_RSS_MIB} MiB over idle"
  local inc; inc="$(S "$r" .rss_increase_mib)"
  if [ -n "$inc" ] && awk -v i="$inc" -v g="$GATE_RSS_MIB" 'BEGIN { exit !(i <= g) }'; then
    pass "idle $(S "$r" .rss_idle_mib) MiB, peak $(S "$r" .rss_peak_mib) MiB (+${inc}), fds peak $(S "$r" .backend_fds_peak)"
  else
    $check "RSS idle $(S "$r" .rss_idle_mib) MiB, peak $(S "$r" .rss_peak_mib) MiB, increase ${inc:-?} MiB"
  fi

  # pixi 0.81 opens one connection per package against any server, a plain
  # keep-alive static server included (measured for #4183), and 0.87 still opens 2,675 to 2,947 for 3,000
  # packages here, so for pixi the row is reported; conda and micromamba keep theirs and are asserted.
  local kcheck="$check"; [ "$cl" = pixi ] && kcheck=note
  begin_test "${r} (#4183): each installer reuses its connections (<= ${GATE_OPENS} TCP connects for $(S "$r" .run.packages) packages)"
  local omax; omax="$(S "$r" .installer_active_opens.max)"
  if [ "$cl" = pixi ]; then
    note "pixi opens a connection per package (client-side): connects per installer $(S "$r" .installer_active_opens.min)..${omax}; backend accepted $(S "$r" .backend_passive_opens)"
  elif [ -n "$omax" ] && [ "$omax" -le "$GATE_OPENS" ]; then
    pass "connects per installer $(S "$r" .installer_active_opens.min)..${omax} (sum $(S "$r" .installer_active_opens.sum)); backend accepted $(S "$r" .backend_passive_opens) connections; open peak $(S "$r" .http_connections_open_peak)"
  else
    $kcheck "connects per installer up to ${omax:-?} (want <= ${GATE_OPENS}); backend accepted $(S "$r" .backend_passive_opens)"
  fi

  if [ -f "${OUTROOT}/${r}/mutation.json" ]; then
    begin_test "${r}: an upload and a withdrawal during the run are visible after it, and no installer failed"
    local mj="${OUTROOT}/${r}/mutation.json"
    if jq -e '.withdraw_status < 300 and .upload_status < 300 and .new_listed and (.old_listed | not)' "$mj" >/dev/null 2>&1 \
       && [ "$n" = "$ok" ]; then
      pass "$(jq -c . "$mj")"
    else
      $check "mutation: $(jq -c . "$mj" 2>/dev/null || echo none); installers ok ${ok}/${n}"
    fi
  fi
}

for run in $FLEET_RUNS; do
  case "$run" in
    F0) fleet F0 1k 1 "$FLEET_CLIENT" 65536 0; assert_run F0 1 ;;
    F1) fleet F1 1k 8 "$FLEET_CLIENT" 65536 0; assert_run F1 1 ;;
    F2) fleet F2 2k 24 "$FLEET_CLIENT" 65536 0; assert_run F2 1 ;;
    F3) fleet F3 3k 24 "$FLEET_CLIENT" 65536 1; assert_run F3 1 ;;
    F6) fleet F6 3k 24 conda 65536 0; assert_run F6 1 ;;
    F7) fleet F7 3k 24 "$FLEET_CLIENT" 1024 0; assert_run F7 0 ;;
    *) begin_test "unknown fleet run ${run}"; infra_fail "FLEET_RUNS names ${run}; known: F0 F1 F2 F3 F6 F7" ;;
  esac
done

bash "$REPORT" "$OUTROOT" > "${OUTROOT}/report.md" 2>/dev/null || true
cat "${OUTROOT}/report.md" 2>/dev/null || true
end_suite
