#!/usr/bin/env bash
# =============================================================================
# tiers/scan-worker-api-without-grype/oracle.sh: an API pod without grype and
#   a scan worker with it (artifact-keeper#5971)
# =============================================================================
# run.sh has stood up `storage.filesystem upstreams.mock-scan-formats` and
# exported BASE_URL, ADMIN_PASS, RUN_ID, DTF_SLOT, TRIVY_PORT (the mock's
# control port), DB_CONTAINER, COMMON_SH, DTF_DIR, BACKEND_IMAGE and the
# compose variables.
#
# The oracle recreates `backend` as the API pod (scan queue on, worker off) and
# starts `scan-worker` on the scanner image (fixtures/api-and-worker.yml).
# Scanner image: DTF_SCANNER_IMAGE, else BACKEND_IMAGE's tag with `-scanner`
# (the artifact-keeper#6061 variant), else BACKEND_IMAGE itself when it ships
# grype. An API image that ships grype gets it masked by a file that is not
# executable (fixtures/mask-grype.yml), so on every image the API pod cannot
# run grype and a completed grype row was written by the worker.
#
# Fixtures (mock_scan_upstream.py, shared with scan-on-proxy-maven-nuget):
#   commons-text 1.9 (CVE-2022-42889), uploaded to a Maven Local
#   log4j-core 2.14.1 (critical) and dtf-clean 1.0.0 (no advisory), pulled
#   through Maven Remotes with scan_on_proxy: FO fail_open, FC and FC2
#   fail_closed. Proxy verdicts are per digest, so the Remotes share them.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${DB_CONTAINER:?}"; : "${TRIVY_PORT:?}"
: "${RUN_ID:?}"; : "${DTF_SLOT:?}"; : "${DTF_DIR:?}"; : "${BACKEND_IMAGE:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
set +e

begin_suite "scan-worker-api-without-grype"
auth_admin
setup_workdir

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT="ak-dtf${DTF_SLOT}"
API="ak-dtf${DTF_SLOT}-backend"
WORKER="ak-dtf${DTF_SLOT}-scan-worker"
MOCK="http://127.0.0.1:${TRIVY_PORT}"
UP="http://172.16.${DTF_SLOT}.72"
SUF="${DTF_SLOT}x${RUN_ID##*-}"
W="$WORK_DIR"
LOC="swg-loc-${SUF}"; FO="swg-fo-${SUF}"; FC="swg-fc-${SUF}"; FC2="swg-fc2-${SUF}"

CTEXT="org/apache/commons/commons-text/1.9/commons-text-1.9.jar"
LOG4J="org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.jar"
CLEAN="com/example/dtfscan/dtf-clean/1.0.0/dtf-clean-1.0.0.jar"

cleanup() {
  local k
  for k in "$LOC" "$FO" "$FC" "$FC2"; do api_delete "/api/v1/repositories/${k}" >/dev/null 2>&1 || true; done
  # It shares backend's netns, so it has to go before the stack does.
  docker rm -f "$WORKER" >/dev/null 2>&1 || true
}
add_exit_handler "cleanup"

FAILS=0
DETAIL=""
fail_g(){ echo "   !!! GATE-FAIL: $1"; FAILS=$((FAILS+1)); DETAIL="${DETAIL}GATE-FAIL: $1
"; }
note(){ echo "   $1"; DETAIL="${DETAIL}$1
"; }
reset_case(){ FAILS=0; DETAIL=""; }
finish_case(){ if [ "$FAILS" -eq 0 ]; then pass; else fail "$1" "$DETAIL"; fi; }

psql_q() { docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tAc "$1" 2>/dev/null | tr -d '[:space:]'; }
psql_raw() { docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tAc "$1" 2>/dev/null; }
db_epoch() { psql_q "SELECT extract(epoch FROM clock_timestamp())::numeric(20,3)"; }
golden_sha() { curl -s --max-time 10 "${MOCK}/__sha256/$1" || true; }

# image_path IMAGE -> the image's PATH (the backend finds grype on it)
image_path() {
  docker image inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$1" 2>/dev/null \
    | sed -n 's/^PATH=//p' | head -1
}
# image_has_grype IMAGE: 0 when a grype file sits in a directory of the image's PATH.
# GRYPE_AT is its path (the first one), which mask-grype.yml must cover.
image_has_grype() {
  local c d rc=1 p
  GRYPE_AT=""
  p="$(image_path "$1")"
  c="$(docker create "$1" 2>/dev/null)" || return 2
  for d in $(printf '%s' "${p:-/usr/local/bin:/usr/bin:/bin}" | tr ':' ' '); do
    if docker cp "${c}:${d}/grype" - >/dev/null 2>&1; then GRYPE_AT="${d}/grype"; rc=0; break; fi
  done
  docker rm -f "$c" >/dev/null 2>&1
  return $rc
}
# image_ref IMAGE -> "<repo digest or none> id=<image id>"
image_ref() {
  printf '%s id=%s' \
    "$(docker image inspect --format '{{if .RepoDigests}}{{index .RepoDigests 0}}{{else}}none{{end}}' "$1" 2>/dev/null)" \
    "$(docker image inspect --format '{{.Id}}' "$1" 2>/dev/null | cut -c1-19)"
}
image_present() { docker image inspect "$1" >/dev/null 2>&1 || docker pull -q "$1" >/dev/null 2>&1; }

up_api_and_worker() {
  local -a files=(-f "${DTF_DIR}/compose.base.yml" -f "${DTF_DIR}/profiles/storage.filesystem.yml"
                  -f "${DTF_DIR}/profiles/upstreams.mock-scan-formats.yml" -f "${HERE}/fixtures/api-and-worker.yml")
  [ "$MASK" = 1 ] && files+=(-f "${HERE}/fixtures/mask-grype.yml")
  DTF_SCANNER_IMAGE="$SCANNER_IMAGE" docker compose -p "$PROJECT" "${files[@]}" \
    up -d --no-deps --force-recreate --wait backend scan-worker >"${W}/recreate.log" 2>&1 \
    || { tail -20 "${W}/recreate.log"; return 1; }
  wait_until "API health after recreate" 120 curl -sf --max-time 3 "${BASE_URL}/health" || return 1
  auth_admin >/dev/null 2>&1
}

# grype_rows REPO SINCE_EPOCH -> "<completed fresh>|<failed>|<artifacts>" for REPO's artifacts:
# grype rows created after SINCE that ran (not reused), failed grype rows after SINCE
grype_rows() {
  psql_q "SELECT
     (SELECT count(DISTINCT s.artifact_id) FROM scan_results s JOIN artifacts a ON a.id = s.artifact_id
        JOIN repositories r ON r.id = a.repository_id
       WHERE r.key = '$1' AND s.scan_type = 'grype' AND s.status = 'completed'
         AND coalesce(s.is_reused, false) = false AND s.created_at > to_timestamp($2))
     || '|' ||
     (SELECT count(*) FROM scan_results s JOIN artifacts a ON a.id = s.artifact_id
        JOIN repositories r ON r.id = a.repository_id
       WHERE r.key = '$1' AND s.scan_type = 'grype' AND s.status = 'failed' AND s.created_at > to_timestamp($2))
     || '|' ||
     (SELECT count(*) FROM artifacts a JOIN repositories r ON r.id = a.repository_id
       WHERE r.key = '$1' AND a.is_deleted = false)"
}
all_scanned() { # REPO SINCE
  local r; r="$(grype_rows "$1" "$2")"
  [ -n "$r" ] && [ "${r%%|*}" = "${r##*|}" ] && [ "${r##*|}" -ge 1 ] 2>/dev/null
}
grype_findings() { # REPO SINCE -> findings of the newest completed grype row
  psql_q "SELECT s.findings_count FROM scan_results s JOIN artifacts a ON a.id = s.artifact_id
          JOIN repositories r ON r.id = a.repository_id
          WHERE r.key = '$1' AND s.scan_type = 'grype' AND s.status = 'completed' AND s.created_at > to_timestamp($2)
          ORDER BY s.created_at DESC LIMIT 1"
}
grype_errors() { # REPO SINCE
  psql_raw "SELECT left(coalesce(s.error_message, ''), 200) FROM scan_results s JOIN artifacts a ON a.id = s.artifact_id
            JOIN repositories r ON r.id = a.repository_id
            WHERE r.key = '$1' AND s.scan_type = 'grype' AND s.status = 'failed' AND s.created_at > to_timestamp($2)
            LIMIT 2" | tr '\n' ' '
}

prow() { psql_q "SELECT verdict || '|' || coalesce(scanner_version, '<null>') FROM proxy_scan_results WHERE checksum_sha256 = '$1' AND scan_type = 'grype'"; }
pscanned_at() { psql_q "SELECT extract(epoch FROM scanned_at)::numeric(20,3) FROM proxy_scan_results WHERE checksum_sha256 = '$1' AND scan_type = 'grype'"; }
prow_is() { [ "$(prow "$1" | cut -d'|' -f1)" = "$2" ]; }

BODY="${W}/body"
pull() { # REPO PATH -> ST, SCAN
  local hdr="${W}/hdr"
  ST=$(curl -s -D "$hdr" -o "$BODY" -w '%{http_code}' --max-time 180 "${BASE_URL}/maven/$1/$2" 2>/dev/null) || ST="000"
  SCAN=$(grep -i '^x-ak-scan:' "$hdr" 2>/dev/null | tr -d '\r' | sed 's/^[^:]*:[[:space:]]*//' | head -1) || true
}
scan_cfg() {
  api_put "/api/v1/repositories/$1/security" \
    "{\"scan_enabled\":true,\"scan_on_proxy\":true,\"proxy_scan_action\":\"$2\"}" 2>/dev/null \
    | jq -r '.proxy_scan_action // empty' 2>/dev/null
}

# =============================================================================
begin_test "SETUP: the API pod without grype, a scan worker with it, repositories"
MASK=0
SCANNER_IMAGE="${DTF_SCANNER_IMAGE:-}"
if [ -z "$SCANNER_IMAGE" ]; then
  base="${BACKEND_IMAGE%@*}"
  case "${base##*/}" in *:*) cand="${base}-scanner" ;; *) cand="${base}:latest-scanner" ;; esac
  if image_present "$cand"; then SCANNER_IMAGE="$cand"; else SCANNER_IMAGE="$BACKEND_IMAGE"; fi
fi
image_present "$SCANNER_IMAGE"
image_has_grype "$BACKEND_IMAGE"; api_grype=$?; api_at="$GRYPE_AT"
image_has_grype "$SCANNER_IMAGE"; worker_grype=$?
[ "$api_grype" = 0 ] && MASK=1
note "api image=${BACKEND_IMAGE} ships grype=$([ "$api_grype" = 0 ] && echo "yes at ${api_at}" || echo no) (masked=${MASK})"
note "worker image=${SCANNER_IMAGE} ($(image_ref "$SCANNER_IMAGE")) ships grype=$([ "$worker_grype" = 0 ] && echo "yes at ${GRYPE_AT}" || echo no)"
ok=1
[ "$worker_grype" = 0 ] || ok=0
# mask-grype.yml covers /usr/local/bin/grype only
[ "$MASK" = 0 ] || [ "$api_at" = "/usr/local/bin/grype" ] || ok=0
if [ "$ok" = 1 ]; then up_api_and_worker || ok=0; fi
# The binary itself, by path and resolved through PATH as the backend does:
# neither image has a shell.
docker exec "$API" /usr/local/bin/grype version >"${W}/api-grype.out" 2>&1; api_runs=$?
docker exec "$API" grype version >"${W}/api-grype-path.out" 2>&1; api_path_runs=$?
docker exec "$WORKER" /usr/local/bin/grype version >"${W}/worker-grype.out" 2>&1; worker_runs=$?
docker exec "$WORKER" grype version >"${W}/worker-grype-path.out" 2>&1; worker_path_runs=$?
note "grype runs: api exit=${api_runs} ($(head -c 120 "${W}/api-grype.out" | tr '\n' ' ')) worker exit=${worker_runs}"
note "grype on PATH: api exit=${api_path_runs} ($(head -c 120 "${W}/api-grype-path.out" | tr '\n' ' ')) worker exit=${worker_path_runs}"
[ "$api_runs" != 0 ] || ok=0
[ "$api_path_runs" != 0 ] || ok=0
[ "$worker_runs" = 0 ] || ok=0
[ "$worker_path_runs" = 0 ] || ok=0
CT_D=$(golden_sha "maven2/${CTEXT}"); L4_D=$(golden_sha "maven2/${LOG4J}"); CL_D=$(golden_sha "maven2/${CLEAN}")
curl -sf --max-time 20 -o "${W}/ctext.jar" "${MOCK}/maven2/${CTEXT}" || ok=0
[ -n "$CT_D" ] && [ -n "$L4_D" ] && [ -n "$CL_D" ] || ok=0
create_repo "$LOC" maven local || ok=0
api_put "/api/v1/repositories/${LOC}/security" '{"scan_enabled":true,"scan_on_upload":true}' >/dev/null 2>&1 || ok=0
create_repo "$FO" maven remote "${UP}/maven2" || ok=0
create_repo "$FC" maven remote "${UP}/maven2" || ok=0
create_repo "$FC2" maven remote "${UP}/maven2" || ok=0
acts="$(scan_cfg "$FO" fail_open)$(scan_cfg "$FC" fail_closed)$(scan_cfg "$FC2" fail_closed)"
[ "$acts" = "fail_openfail_closedfail_closed" ] || ok=0
if [ "$ok" = 1 ]; then pass
else
  infra_fail "setup failed (worker image grype=${worker_grype} api grype exit=${api_runs}/${api_path_runs:-} worker grype exit=${worker_runs}/${worker_path_runs:-} actions='${acts}')" "$DETAIL"
  end_suite
fi

# =============================================================================
reset_case
begin_test "FIX #5971: the API pod logs that hosted scans go to the scan workers"
docker logs "$API" >"${W}/api.log" 2>&1
if grep -q "grype is not installed: hosted scans go to the scan queue for the workers" "${W}/api.log"; then
  note "startup notice found"
else
  fail_g "no startup notice that this instance runs without grype and hands hosted scans to the workers"
fi
finish_case "the grype-less API pod does not say where its scans go"

# =============================================================================
reset_case
begin_test "CONTROL: an upload to a scan_on_upload repository is scanned on the worker"
T_UP="$(db_epoch)"
st=$(curl -s -o "${W}/put.out" -w '%{http_code}' --max-time 60 -X PUT -u "admin:${ADMIN_PASS}" \
  --data-binary "@${W}/ctext.jar" "${BASE_URL}/maven/${LOC}/${CTEXT}" 2>/dev/null || echo 000)
note "upload ${CTEXT##*/}: HTTP ${st}"
[[ "$st" =~ ^20[01]$ ]] || fail_g "the upload answered ${st}"
wait_until "upload scanned" 180 all_scanned "$LOC" "$T_UP"
r="$(grype_rows "$LOC" "$T_UP")"; f="$(grype_findings "$LOC" "$T_UP")"
note "grype rows (completed|failed|artifacts)=${r} findings=${f:-none}"
all_scanned "$LOC" "$T_UP" || fail_g "the upload has no completed grype scan (failed: $(grype_errors "$LOC" "$T_UP"))"
[ "$(echo "$r" | cut -d'|' -f2)" = "0" ] || fail_g "a grype row failed: $(grype_errors "$LOC" "$T_UP")"
[ "${f:-0}" -ge 1 ] 2>/dev/null || fail_g "commons-text 1.9 graded with no findings"
finish_case "the upload was not scanned on the worker"

# =============================================================================
reset_case
begin_test "FIX #5971: a repository rescan is scanned on the worker, not in the API pod"
sleep 2
T_RS="$(db_epoch)"
RID="$(api_get "/api/v1/repositories/${LOC}" 2>/dev/null | jq -r '.id // empty')"
resp="$(api_post "/api/v1/security/scan" "{\"repository_id\":\"${RID}\",\"bypass_dedup\":true}" 2>&1)"; rc=$?
note "rescan of ${LOC} (${RID}): rc=${rc} $(printf '%s' "$resp" | head -c 200)"
[ "$rc" = 0 ] || fail_g "the rescan request failed"
wait_until "repository rescan" 180 all_scanned "$LOC" "$T_RS"
r="$(grype_rows "$LOC" "$T_RS")"
note "grype rows since the rescan (completed|failed|artifacts)=${r}"
all_scanned "$LOC" "$T_RS" || fail_g "no completed grype rescan of every artifact (failed: $(grype_errors "$LOC" "$T_RS"))"
[ "$(echo "$r" | cut -d'|' -f2)" = "0" ] || fail_g "the rescan left failed grype rows: $(grype_errors "$LOC" "$T_RS")"
finish_case "the repository rescan did not run on the worker"

# =============================================================================
reset_case
begin_test "FIX #5971: a rescan-for-inventory is scanned on the worker, not in the API pod"
# The endpoint picks artifacts whose newest completed scan has no inventory rows.
psql_q "DELETE FROM scan_packages WHERE scan_result_id IN (SELECT s.id FROM scan_results s
          JOIN artifacts a ON a.id = s.artifact_id JOIN repositories r ON r.id = a.repository_id
          WHERE r.key = '${LOC}')" >/dev/null
sleep 2
T_INV="$(db_epoch)"
resp="$(api_post "/api/v1/admin/rescan-for-inventory" '{"limit":1000}' 2>&1)"; rc=$?
note "rescan-for-inventory: rc=${rc} $(printf '%s' "$resp" | head -c 200)"
[ "$rc" = 0 ] || fail_g "the rescan-for-inventory request failed"
[ "$(printf '%s' "$resp" | jq -r '.artifacts_enqueued // 0' 2>/dev/null)" -ge 1 ] 2>/dev/null \
  || fail_g "no artifact picked for the inventory rescan"
wait_until "inventory rescan" 180 all_scanned "$LOC" "$T_INV"
r="$(grype_rows "$LOC" "$T_INV")"
note "grype rows since the inventory rescan (completed|failed|artifacts)=${r}"
all_scanned "$LOC" "$T_INV" || fail_g "no completed grype rescan of the artifact (failed: $(grype_errors "$LOC" "$T_INV"))"
[ "$(echo "$r" | cut -d'|' -f2)" = "0" ] || fail_g "the inventory rescan left failed grype rows: $(grype_errors "$LOC" "$T_INV")"
finish_case "the inventory rescan did not run on the worker"

# =============================================================================
reset_case
begin_test "CONTROL: fail_open proxy pulls are served pending and scanned on the worker"
pull "$FO" "$CLEAN"; c_st="$ST"; c_sc="$SCAN"
pull "$FO" "$LOG4J"; l_st="$ST"; l_sc="$SCAN"
note "dtf-clean: ${c_st} X-AK-Scan=${c_sc:-none}; log4j-core: ${l_st} X-AK-Scan=${l_sc:-none}"
[ "$c_st" = "200" ] || fail_g "dtf-clean answered ${c_st}"
[ "$l_st" = "200" ] || fail_g "log4j-core answered ${l_st}"
wait_until "dtf-clean verdict" 180 prow_is "$CL_D" clean
wait_until "log4j-core verdict" 180 prow_is "$L4_D" vulnerable
note "verdicts: dtf-clean=$(prow "$CL_D") log4j-core=$(prow "$L4_D")"
prow_is "$CL_D" clean || fail_g "dtf-clean has no clean verdict: $(prow "$CL_D")"
prow_is "$L4_D" vulnerable || fail_g "log4j-core has no vulnerable verdict: $(prow "$L4_D")"
finish_case "the proxy pulls were not scanned on the worker"

# =============================================================================
reset_case
begin_test "FIX #5971: a fail_closed pull reuses the fresh clean verdict instead of scanning again"
wv=""
worker_reported() { wv="$(psql_q "SELECT string_agg(cve_scanner_version, ',') FROM scan_worker_scanner_versions WHERE reported_at > now() - interval '120 seconds'")"; [ -n "$wv" ]; }
wait_until "worker version heartbeat" 90 worker_reported
note "live worker versions: ${wv:-none}; stored dtf-clean verdict: $(prow "$CL_D")"
before="$(pscanned_at "$CL_D")"
pull "$FC" "$CLEAN"
after="$(pscanned_at "$CL_D")"
note "fail_closed dtf-clean: ${ST} X-AK-Scan=${SCAN:-none}; verdict scanned_at ${before} -> ${after}"
[ "$ST" = "200" ] || fail_g "the fail_closed pull answered ${ST}"
[ -n "$before" ] && [ "$before" = "$after" ] || fail_g "the verdict was graded again (scanned_at ${before} -> ${after})"
finish_case "fail_closed did not reuse the verdict the worker graded"

# =============================================================================
reset_case
begin_test "CONTROL: with no live worker reporting its version, a fail_closed pull does not reuse the verdict"
docker stop "$WORKER" >/dev/null 2>&1
aged="$(psql_q "WITH u AS (UPDATE scan_worker_scanner_versions SET reported_at = now() - interval '10 minutes' RETURNING 1) SELECT count(*) FROM u")"
note "worker version rows aged: ${aged:-none (no scan_worker_scanner_versions table)}"
# The API reads the worker versions at most every 30 s.
sleep 35
before="$(pscanned_at "$CL_D")"
pull "$FC2" "$CLEAN"
note "worker stopped: fail_closed dtf-clean via ${FC2}: ${ST} X-AK-Scan=${SCAN:-none}; verdict scanned_at ${before} -> $(pscanned_at "$CL_D")"
[ "$ST" = "423" ] || fail_g "answered ${ST}, not the fail-closed 423"
finish_case "a stale verdict was trusted with no worker alive"

end_suite
