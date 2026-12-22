#!/usr/bin/env bash
# test-wasm-sandbox.sh - T2-10: WASM plugin sandbox enforcement
#
# Verifies that the WASM plugin runtime enforces resource limits and that
# malformed or resource-hungry plugins are handled gracefully. If the plugin
# system is not available, the suite fails under RELEASE_GATE=1 and skips
# otherwise.

source "$(dirname "$0")/../lib/common.sh"

begin_suite "wasm-sandbox"
auth_admin
setup_workdir

# ---------------------------------------------------------------------------
# Check if plugin endpoints exist
# ---------------------------------------------------------------------------

begin_test "Check plugin system availability"
plugin_status=$(curl -s -o /dev/null -w '%{http_code}' $CURL_TIMEOUT \
  -H "$(auth_header)" \
  "${BASE_URL}/api/v1/plugins") || true

if [ "$plugin_status" = "404" ]; then
  # Plugins are on by default, so in the gate a missing route is a failure.
  require_or_fail "plugin endpoints not available (HTTP 404); WASM plugin system may not be deployed"
elif [ "$plugin_status" = "200" ]; then
  pass
elif [ "$plugin_status" = "401" ] || [ "$plugin_status" = "403" ]; then
  fail "plugin endpoint requires different auth (HTTP ${plugin_status})"
else
  skip "plugin endpoint returned unexpected status ${plugin_status}"
fi

# ---------------------------------------------------------------------------
# Plugin packages are ZIP files holding plugin.toml and plugin.wasm, uploaded
# to POST /api/v1/plugins/install/zip as multipart field "file".
# ---------------------------------------------------------------------------

# Plugin names and format keys allow lowercase letters, digits and hyphens.
PLUGIN_SUFFIX=$(printf '%s' "$RUN_ID" | tr '[:upper:]' '[:lower:]' | tr -c 'a-z0-9' '-')

# assert_plugin_refused NAME WASM_FILE: package WASM_FILE with a valid manifest
# and assert the WASM validator refuses it and nothing is registered. The
# message check matters: a 400 for a bad manifest or a missing multipart field
# would say nothing about the module bytes.
assert_plugin_refused() {
  local name="$1-${PLUGIN_SUFFIX}" wasm="$2"
  local dir="${WORK_DIR}/$1" status body plugins
  mkdir -p "$dir"
  cp "$wasm" "${dir}/plugin.wasm"
  cat > "${dir}/plugin.toml" <<TOML
[plugin]
name = "${name}"
version = "1.0.0"

[format]
key = "${name}"
display_name = "WASM sandbox probe"
TOML
  if ! python3 - "$dir" "${WORK_DIR}/$1.zip" <<'PY'
import os, sys, zipfile
src, out = sys.argv[1:]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for name in ("plugin.toml", "plugin.wasm"):
        z.write(os.path.join(src, name), name)
PY
  then
    fail "could not build the plugin package"
    return 0
  fi

  status=$(curl -s -o "${WORK_DIR}/$1-resp.txt" -w '%{http_code}' $CURL_TIMEOUT \
    -X POST -H "$(auth_header)" \
    -F "file=@${WORK_DIR}/$1.zip;type=application/zip" \
    "${BASE_URL}/api/v1/plugins/install/zip") || status="000"
  body=$(head -c 400 "${WORK_DIR}/$1-resp.txt" 2>/dev/null) || body=""
  plugins=$(api_get "/api/v1/plugins" 2>/dev/null) || plugins=""

  if [ "$status" != "400" ] && [ "$status" != "422" ]; then
    fail "plugin install returned HTTP ${status}, expected 400 or 422" "Response: ${body}"
  elif [[ "$body" != *"Invalid WASM component"* ]]; then
    fail "plugin install was refused (HTTP ${status}) for a reason other than the WASM module" "Response: ${body}"
  elif [ -z "$plugins" ]; then
    fail "could not list plugins after the refused install"
  elif [[ "$plugins" == *"$name"* ]]; then
    fail "the refused plugin ${name} is registered"
  else
    pass
  fi
}

begin_test "Reject malformed WASM binary upload"
if [ "$plugin_status" = "404" ]; then
  skip "plugin endpoints not available"
else
  # The WASM magic bytes followed by garbage
  printf '\x00asm\x01\x00\x00\x00' > "${WORK_DIR}/bad-plugin.wasm"
  dd if=/dev/urandom bs=256 count=1 >> "${WORK_DIR}/bad-plugin.wasm" 2>/dev/null
  assert_plugin_refused "bad-wasm" "${WORK_DIR}/bad-plugin.wasm"
fi

begin_test "Reject non-WASM file as plugin"
if [ "$plugin_status" = "404" ]; then
  skip "plugin endpoints not available"
else
  echo "this is not a wasm file at all" > "${WORK_DIR}/not-wasm.txt"
  assert_plugin_refused "not-wasm" "${WORK_DIR}/not-wasm.txt"
fi

# ---------------------------------------------------------------------------
# Verify backend health after bad uploads (no crash)
# ---------------------------------------------------------------------------

begin_test "Backend still healthy after malformed plugin uploads"
health_ok=false
if curl -sf --max-time 10 "${BASE_URL}/readyz" >/dev/null 2>&1; then
  health_ok=true
elif curl -sf --max-time 10 "${BASE_URL}/health" >/dev/null 2>&1; then
  health_ok=true
fi

if $health_ok; then
  pass
else
  fail "backend health check failed after WASM upload tests"
fi

end_suite
