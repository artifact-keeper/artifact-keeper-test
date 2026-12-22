#!/usr/bin/env bash
# test-decompression-bomb.sh - T2-09: Decompression bomb handling
#
# Contract (backend source):
#   generic  uploads are opaque. The archive is stored compressed and served
#            back byte for byte; nothing expands it.
#   helm     POST /helm/{repo}/api/charts unpacks the chart to read Chart.yaml,
#            under a 4 MiB cap on that entry (formats/helm.rs) and a 128 MiB
#            budget on the whole stream (util/bounded_archive.rs). Breaching
#            either is a 400.
#
# Both bombs below are otherwise valid charts, identical to the accepted
# control except for the padding. Without the caps they would be accepted, so a
# 400 can only come from the caps.
#
# npm is not covered here: publish stores the tarball without expanding it, and
# the raw gzip this test used to send was refused as invalid JSON.

source "$(dirname "$0")/../lib/common.sh"

begin_suite "decompression-bomb"
auth_admin
setup_workdir

REPO_KEY="sec-decomp-bomb-${RUN_ID}"
HELM_REPO="sec-decomp-helm-${RUN_ID}"

cleanup_repos() {
  api_delete "/api/v1/repositories/${REPO_KEY}" >/dev/null 2>&1 || true
  api_delete "/api/v1/repositories/${HELM_REPO}" >/dev/null 2>&1 || true
}
add_exit_handler cleanup_repos

# ---------------------------------------------------------------------------
# Create the test repositories
# ---------------------------------------------------------------------------

begin_test "Create generic local repo"
if create_local_repo "$REPO_KEY" "generic"; then
  pass
else
  fail "could not create generic repo"
fi

begin_test "Create helm local repo"
if create_local_repo "$HELM_REPO" "helm"; then
  pass
else
  fail "could not create helm repo"
fi

# ---------------------------------------------------------------------------
# Generate a decompression bomb (100MB of zeros compressed to ~100KB)
# ---------------------------------------------------------------------------

begin_test "Generate decompression bomb archive"
if dd if=/dev/zero bs=1M count=100 2>/dev/null | gzip -9 > "${WORK_DIR}/bomb.gz" 2>/dev/null; then
  compressed_size=$(wc -c < "${WORK_DIR}/bomb.gz" | tr -d ' ')
  echo "  compressed size: ${compressed_size} bytes"
  if [ "$compressed_size" -gt 0 ] 2>/dev/null; then
    pass
  else
    fail "bomb.gz is empty"
  fi
else
  fail "could not generate decompression bomb"
fi

# ---------------------------------------------------------------------------
# Generic: stored compressed, never expanded
# ---------------------------------------------------------------------------

begin_test "Generic repo stores the bomb without expanding it"
status=$(curl -s -o "${WORK_DIR}/bomb-response.txt" -w '%{http_code}' "${CURL_TIMEOUT_ARGS[@]}" \
  -X PUT \
  -H "$(auth_header)" \
  -H "Content-Type: application/gzip" \
  --data-binary "@${WORK_DIR}/bomb.gz" \
  "${BASE_URL}/api/v1/repositories/${REPO_KEY}/artifacts/bomb/v1/bomb.gz") || true

if [ "$status" != "200" ] && [ "$status" != "201" ]; then
  fail "expected 200/201 storing an opaque archive, got HTTP ${status}" \
    "$(head -c 500 "${WORK_DIR}/bomb-response.txt" 2>/dev/null)"
else
  # No --compressed: the bytes on the wire are what is compared.
  dl_status=$(curl -s -o "${WORK_DIR}/bomb-stored.gz" -w '%{http_code}' "${CURL_TIMEOUT_ARGS[@]}" \
    -H "$(auth_header)" \
    "${BASE_URL}/api/v1/repositories/${REPO_KEY}/download/bomb/v1/bomb.gz") || true
  if [ "$dl_status" != "200" ]; then
    fail "expected 200 downloading the stored archive, got HTTP ${dl_status}"
  elif cmp -s "${WORK_DIR}/bomb.gz" "${WORK_DIR}/bomb-stored.gz"; then
    pass
  else
    fail "stored archive differs from the upload ($(wc -c < "${WORK_DIR}/bomb-stored.gz" | tr -d ' ') bytes served, ${compressed_size:-?} uploaded)"
  fi
fi

# ---------------------------------------------------------------------------
# Helm: the chart is unpacked on upload, within bounds
# ---------------------------------------------------------------------------

# build_chart NAME CHART_YAML_PAD_BYTES LEADING_PAD_BYTES
#
# Writes ${WORK_DIR}/NAME.tgz. The Chart.yaml padding is a YAML comment, so the
# file stays valid. The leading padding is a separate entry placed before
# Chart.yaml, so a reader has to inflate it to get there.
build_chart() {
  local name="$1" yaml_pad="$2" lead_pad="$3"
  local dir="${WORK_DIR}/chart-src/${name}"
  local entries=()
  mkdir -p "$dir" || return 1
  printf 'apiVersion: v2\nname: %s\nversion: 1.0.0\n' "$name" > "${dir}/Chart.yaml" || return 1
  if [ "$yaml_pad" -gt 0 ]; then
    { printf '# '; head -c "$yaml_pad" /dev/zero | tr '\0' 'a'; printf '\n'; } >> "${dir}/Chart.yaml" || return 1
  fi
  if [ "$lead_pad" -gt 0 ]; then
    head -c "$lead_pad" /dev/zero > "${dir}/pad.bin" || return 1
    entries+=("${name}/pad.bin")
  fi
  entries+=("${name}/Chart.yaml")
  tar -czf "${WORK_DIR}/${name}.tgz" -C "${WORK_DIR}/chart-src" "${entries[@]}" || return 1
  rm -rf "$dir"
}

# upload_chart NAME: sets CHART_STATUS. Returns non-zero on 503, which the
# backend answers while every extraction slot is taken by other suites.
CHART_STATUS="000"
upload_chart() {
  CHART_STATUS=$(curl -s -o "${WORK_DIR}/chart-response.txt" -w '%{http_code}' "${CURL_TIMEOUT_ARGS[@]}" \
    -X POST \
    -H "$(auth_header)" \
    -F "chart=@${WORK_DIR}/$1.tgz" \
    "${BASE_URL}/helm/${HELM_REPO}/api/charts") || true
  [ "$CHART_STATUS" != "503" ]
}

# test_chart_upload NAME CHART_YAML_PAD_BYTES LEADING_PAD_BYTES STATUS...
test_chart_upload() {
  local name="$1" yaml_pad="$2" lead_pad="$3" expected
  shift 3
  if ! build_chart "$name" "$yaml_pad" "$lead_pad"; then
    fail "could not build chart ${name}"
    return
  fi
  echo "  compressed size: $(wc -c < "${WORK_DIR}/${name}.tgz" | tr -d ' ') bytes"
  : > "${WORK_DIR}/chart-response.txt"
  wait_until "a free extraction slot for ${name}" 30 upload_chart "$name" || true
  for expected in "$@"; do
    if [ "$CHART_STATUS" = "$expected" ]; then
      pass
      return
    fi
  done
  if [ "$CHART_STATUS" = "503" ]; then
    # Slot contention from parallel jobs: the chart was never unpacked.
    infra_fail "chart ${name} never got an extraction slot in 30 seconds (HTTP 503 on every attempt)" \
      "$(head -c 500 "${WORK_DIR}/chart-response.txt" 2>/dev/null)"
    return
  fi
  fail "expected HTTP $* uploading chart ${name}, got ${CHART_STATUS}" \
    "$(head -c 500 "${WORK_DIR}/chart-response.txt" 2>/dev/null)"
}

begin_test "Helm repo accepts a normal chart (positive control)"
test_chart_upload "bomb-control" 0 0 200 201

begin_test "Helm repo rejects a chart whose Chart.yaml expands to 100MB"
test_chart_upload "bomb-entry" 104857600 0 400

begin_test "Helm repo rejects a chart that expands to 200MB before Chart.yaml"
test_chart_upload "bomb-stream" 0 209715200 400

end_suite
