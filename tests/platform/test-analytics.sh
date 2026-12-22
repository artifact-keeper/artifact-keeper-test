#!/usr/bin/env bash
# test-analytics.sh - Analytics endpoints E2E test
#
# Verifies that analytics endpoints return valid, structurally correct data.
source "$(dirname "$0")/../lib/common.sh"

begin_suite "analytics"
auth_admin
setup_workdir

# check_analytics PATH JQ_SHAPE DESCRIPTION: GET an analytics route and require
# HTTP 200 with a body that satisfies JQ_SHAPE.
check_analytics() {
  local path="/api/v1/admin/analytics/$1" shape="$2" desc="$3" status
  local body="${WORK_DIR}/analytics.json"
  status=$(curl -s -o "$body" -w '%{http_code}' $CURL_TIMEOUT \
    -H "$(auth_header)" "${BASE_URL}${path}") || status="000"
  if [ "$status" != "200" ]; then
    fail "GET ${path} returned HTTP ${status}, expected 200" "body: $(head -c 300 "$body" 2>/dev/null)"
  elif ! jq -e "$shape" "$body" > /dev/null 2>&1; then
    fail "GET ${path} did not return ${desc}" "body: $(head -c 300 "$body" 2>/dev/null)"
  else
    pass
  fi
}

begin_test "Storage breakdown returns per-repository rows"
check_analytics "storage/breakdown" \
  'type == "array" and all(.[]; (.repository_key | type) == "string" and (.storage_bytes | type) == "number")' \
  "an array of rows with repository_key and storage_bytes"

begin_test "Download trend returns daily rows"
check_analytics "downloads/trend" \
  'type == "array" and all(.[]; (.date | type) == "string" and (.download_count | type) == "number")' \
  "an array of rows with date and download_count"

begin_test "Growth summary returns storage growth"
check_analytics "storage/growth" \
  'type == "object" and (.storage_growth_bytes | type) == "number"' \
  "an object with storage_growth_bytes"

end_suite
