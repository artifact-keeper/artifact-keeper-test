#!/usr/bin/env bash
# test-metrics-inflight-leak.sh - Verify in-flight gauge doesn't leak on client disconnect
#
# Regression test for:
#   #771 - in-flight gauge leak when client disconnects mid-request
#
# The metrics middleware increments ak_http_requests_in_flight on request
# start and decrements on completion. If the client disconnects mid-request
# (future cancelled), the decrement must still fire (via RAII drop guard).
# Without the fix, the gauge leaks upward and never returns to zero.
#
# Requires: curl, grep

source "$(dirname "$0")/../lib/common.sh"

begin_suite "metrics-inflight-leak"
auth_admin
setup_workdir

LOCAL_KEY="test-inflight-${RUN_ID}"

# get_inflight_gauge: print the in-flight gauge summed over every method/path.
# Prints nothing when the scrape fails or holds no gauge line, so a missing
# metric is never read as 0. The scrape is itself in flight and counts as 1.
get_inflight_gauge() {
  # Prometheus format: ak_http_requests_in_flight{method="...",path="..."} <value>
  api_get "/api/v1/admin/metrics" --max-time 10 2>/dev/null \
    | awk '/^ak_http_requests_in_flight\{/ {sum += $2; n++} END {if (n) printf "%.0f\n", sum}' || true
}

# judge_gauge VALUE CEILING WHEN: pass when VALUE is a number no higher than
# CEILING; fail when the gauge was absent or is higher.
judge_gauge() {
  if ! [[ "$1" =~ ^[0-9]+$ ]] || ! [[ "$2" =~ ^[0-9]+$ ]]; then
    fail "ak_http_requests_in_flight is absent from /api/v1/admin/metrics $3 (value '$1', ceiling '$2')"
  elif [ "$1" -le "$2" ]; then
    pass
  else
    fail "in-flight gauge is $1 $3 (expected at most $2)"
  fi
}

# ceiling_from BEFORE: BEFORE + 1, or nothing when BEFORE was absent.
ceiling_from() {
  if [[ "$1" =~ ^[0-9]+$ ]]; then echo $(( $1 + 1 )); fi
}

# =========================================================================
# Section 1: Baseline - verify gauge returns to 0 after normal requests
# =========================================================================

begin_test "Metrics endpoint is available"
if api_get "/api/v1/admin/metrics" --max-time 10 > /dev/null 2>&1; then
  pass
else
  fail "GET /api/v1/admin/metrics returned error"
fi

begin_test "In-flight gauge is zero when idle"
# Make a few normal requests first to ensure metrics are populated
curl -sf --max-time 5 "${BASE_URL}/health" > /dev/null 2>&1 || true
curl -sf --max-time 5 "${BASE_URL}/readyz" > /dev/null 2>&1 || true
sleep 1
GAUGE=$(get_inflight_gauge)
judge_gauge "$GAUGE" 1 "when idle"

# =========================================================================
# Section 2: Client disconnect during upload
# =========================================================================

begin_test "Create local repo for upload test"
if create_local_repo "$LOCAL_KEY" "generic"; then
  pass
else
  fail "could not create local repo"
fi

begin_test "In-flight gauge recovers after aborted upload"
# Create a large file (10MB) to upload
dd if=/dev/urandom of="${WORK_DIR}/large-file.bin" bs=1M count=10 2>/dev/null

# Record gauge before the aborted uploads
BEFORE=$(get_inflight_gauge)

# Start several uploads with very short timeouts so curl disconnects mid-transfer.
# Use --limit-rate to slow the upload so the server is still processing when
# curl gives up.
for i in $(seq 1 5); do
  curl -s --max-time 0.5 --limit-rate 100k \
    -u "${ADMIN_USER}:${ADMIN_PASS}" \
    -X PUT \
    -T "${WORK_DIR}/large-file.bin" \
    "${BASE_URL}/api/v1/repositories/${LOCAL_KEY}/artifacts/aborted-${i}/large-file.bin" \
    > /dev/null 2>&1 || true
done

# Give the server a moment to clean up cancelled futures
sleep 3

# Check gauge after aborted uploads
AFTER=$(get_inflight_gauge)

# Without the fix, it would be 5+ (one leaked increment per aborted request).
judge_gauge "$AFTER" "$(ceiling_from "$BEFORE")" "after aborted uploads (before: ${BEFORE:-absent})"

# =========================================================================
# Section 3: Rapid connect/disconnect
# =========================================================================

begin_test "In-flight gauge recovers after rapid connect/disconnect"
BEFORE=$(get_inflight_gauge)

# Rapidly connect and immediately close connection (0.1s timeout)
for i in $(seq 1 10); do
  curl -s --max-time 0.1 --connect-timeout 0.1 \
    -u "${ADMIN_USER}:${ADMIN_PASS}" \
    "${BASE_URL}/api/v1/repositories" \
    > /dev/null 2>&1 || true
done

sleep 2

AFTER=$(get_inflight_gauge)

judge_gauge "$AFTER" "$(ceiling_from "$BEFORE")" "after rapid disconnects (before: ${BEFORE:-absent})"

# =========================================================================
# Section 4: Normal requests still decrement properly
# =========================================================================

begin_test "In-flight gauge correct after normal request cycle"
# Run 20 normal requests
for i in $(seq 1 20); do
  curl -sf --max-time 5 \
    -u "${ADMIN_USER}:${ADMIN_PASS}" \
    "${BASE_URL}/health" > /dev/null 2>&1 || true
done

sleep 1
FINAL=$(get_inflight_gauge)

judge_gauge "$FINAL" 1 "after normal requests"

# =========================================================================
# Cleanup
# =========================================================================

api_delete "/api/v1/repositories/${LOCAL_KEY}" > /dev/null 2>&1 || true

end_suite
