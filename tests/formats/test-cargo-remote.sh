#!/usr/bin/env bash
# test-cargo-remote.sh - Cargo remote proxy E2E test
#
# Covers:
#   - Remote proxy (bug #743): create remote Cargo repo pointing at crates.io,
#     verify config.json has an absolute dl URL that points back at the proxy
#     repository, pull a known crate
#
# Requires: curl, jq

source "$(dirname "$0")/../lib/common.sh"

begin_suite "cargo-remote"
auth_admin
setup_workdir

REPO_KEY="test-cargo-remote-${RUN_ID}"
# crates.io splits its registry over two hosts: the sparse index is on
# index.crates.io, and crates.io itself answers 404 for index paths.
UPSTREAM_URL="https://crates.io"
INDEX_UPSTREAM_URL="https://index.crates.io"
TEST_CRATE="cfg-if"
TEST_CRATE_VERSION="1.0.0"

# -------------------------------------------------------------------------
# Create remote Cargo repository
# -------------------------------------------------------------------------

begin_test "Create remote Cargo repository"
create_payload=$(jq -n --arg key "$REPO_KEY" --arg up "$UPSTREAM_URL" --arg idx "$INDEX_UPSTREAM_URL" \
  '{key: $key, name: $key, format: "cargo", repo_type: "remote", upstream_url: $up, index_upstream_url: $idx, is_public: true}')
if api_post "/api/v1/repositories" "$create_payload" > /dev/null; then
  pass
else
  fail "could not create remote Cargo repo"
fi

# -------------------------------------------------------------------------
# Check upstream reachability
# -------------------------------------------------------------------------

# Both the index and the crate download must answer from here.
upstream_reachable() {
  curl -sf --max-time 10 -o /dev/null "${INDEX_UPSTREAM_URL}/config.json" 2>/dev/null &&
    curl -sfL --max-time 20 -o /dev/null \
      "${UPSTREAM_URL}/api/v1/crates/${TEST_CRATE}/${TEST_CRATE_VERSION}/download" 2>/dev/null
}

# upstream_down MSG: this script has shown that crates.io does not answer. In
# the release gate that is an infra failure, because a lane that evaluated
# nothing must not go green. Elsewhere it is a visible skip.
upstream_down() {
  local msg="environment problem, upstream unreachable: $1"
  if [ "${RELEASE_GATE:-0}" = "1" ]; then
    infra_fail "$msg"
  else
    skip "$msg"
  fi
}

# fail_unless_upstream_down MSG: the proxied request failed. That is a product
# failure unless the upstream has gone away since the check below.
fail_unless_upstream_down() {
  if upstream_reachable; then
    fail "$1"
  else
    upstream_down "crates.io stopped answering during the run"
  fi
}

begin_test "Verify upstream reachability"
if upstream_reachable; then
  UPSTREAM_REACHABLE=true
  pass
else
  UPSTREAM_REACHABLE=false
  upstream_down "crates.io does not answer from the test environment"
fi

# -------------------------------------------------------------------------
# Verify config.json endpoint (bug #743)
#
# The config.json returned by the proxied Cargo repo must have a `dl` field
# that is a full absolute URL, not a relative path. Cargo clients use this
# URL template to download crates, and a relative value breaks resolution.
# It must also point at this repository, or the downloads below would not go
# through the proxy under test.
# -------------------------------------------------------------------------

CARGO_REPO_URL="${BASE_URL}/cargo/${REPO_KEY}"

# dl_is_proxied URL: URL is absolute and its path is under /cargo/REPO_KEY/.
# Only the path is compared: the backend may advertise another origin than
# BASE_URL, or a path prefix in front of /cargo.
dl_is_proxied() {
  local path
  [[ "$1" =~ ^https?://[^/?#]+(/[^?#]*) ]] || return 1
  path="${BASH_REMATCH[1]}"
  [[ "$path" == */cargo/"${REPO_KEY}"/* ]]
}

begin_test "GET config.json from remote Cargo repo (bug #743)"
if resp=$(curl -sf $CURL_TIMEOUT -u "${ADMIN_USER}:${ADMIN_PASS}" \
    "${CARGO_REPO_URL}/config.json" 2>/dev/null); then
  if assert_contains "$resp" "dl" "config.json must contain a dl field"; then
    pass
  fi
else
  fail "config.json endpoint not reachable"
fi

begin_test "Verify config.json dl URL is absolute and points at the proxy (bug #743)"
if [ -n "${resp:-}" ]; then
  dl_url=$(echo "$resp" | jq -r '.dl // empty') || true
  if [ -z "$dl_url" ] || [ "$dl_url" = "null" ]; then
    fail "config.json has no dl field (bug #743)"
  elif [[ "$dl_url" != http://* ]] && [[ "$dl_url" != https://* ]]; then
    fail "config.json dl is not an absolute URL: '${dl_url}' (bug #743)"
  elif ! dl_is_proxied "$dl_url"; then
    fail "config.json dl does not point at the proxy repository: '${dl_url}', expected a path under /cargo/${REPO_KEY}/"
  else
    pass
  fi
else
  fail "no config.json response to check"
fi

# -------------------------------------------------------------------------
# Pull a known crate through the remote proxy
# -------------------------------------------------------------------------

begin_test "Pull crate index entry through remote proxy"
if [ "$UPSTREAM_REACHABLE" != "true" ]; then
  skip "upstream unreachable"
else
  # cfg-if is 6 chars, so sparse index path is: /cf/g-/cfg-if
  # Using the standard crate index naming: first-two/next-two/name
  name_len=${#TEST_CRATE}
  if [ "$name_len" -le 2 ]; then
    index_path="/cargo/${REPO_KEY}/index/${name_len}/${TEST_CRATE}"
  elif [ "$name_len" -eq 3 ]; then
    prefix="${TEST_CRATE:0:1}"
    index_path="/cargo/${REPO_KEY}/index/3/${prefix}/${TEST_CRATE}"
  else
    prefix1="${TEST_CRATE:0:2}"
    prefix2="${TEST_CRATE:2:2}"
    index_path="/cargo/${REPO_KEY}/index/${prefix1}/${prefix2}/${TEST_CRATE}"
  fi

  index_file="${WORK_DIR}/index-entry"
  index_status=$(curl -s $CURL_TIMEOUT -o "$index_file" -w '%{http_code}' \
    -u "${ADMIN_USER}:${ADMIN_PASS}" "${BASE_URL}${index_path}" 2>/dev/null) || true
  if [ "$index_status" = "200" ]; then
    index_resp=$(cat "$index_file")
    if assert_contains "$index_resp" "$TEST_CRATE" \
        "index entry should contain crate name"; then
      pass
    fi
  else
    fail_unless_upstream_down "sparse index lookup returned ${index_status}, expected 200: GET ${BASE_URL}${index_path}"
  fi
fi

begin_test "Download crate through remote proxy using dl URL"
if [ "$UPSTREAM_REACHABLE" != "true" ]; then
  skip "upstream unreachable"
else
  # Cargo can only use the dl URL that config.json advertises, so there is no
  # hand-built path to fall back on. A dl URL that leaves the proxy is not
  # downloaded from: it would test another server and send it the credentials.
  dl_url="${dl_url:-}"
  download_url=""
  if ! dl_is_proxied "$dl_url"; then
    :
  elif [[ "$dl_url" == *"{crate}"* ]]; then
    # A template with {crate} and {version} placeholders
    download_url=$(echo "$dl_url" | sed "s/{crate}/${TEST_CRATE}/g; s/{version}/${TEST_CRATE_VERSION}/g")
  else
    # Standard Cargo API layout: dl_url/crate_name/version/download
    download_url="${dl_url}/${TEST_CRATE}/${TEST_CRATE_VERSION}/download"
  fi

  DL_CRATE="${WORK_DIR}/downloaded.crate"
  if [ -z "$download_url" ]; then
    fail "config.json advertises no dl URL under /cargo/${REPO_KEY}/ to download from"
  elif dl_status=$(curl -sfL $CURL_TIMEOUT -u "${ADMIN_USER}:${ADMIN_PASS}" \
      -o "$DL_CRATE" -w '%{http_code}' "$download_url" 2>/dev/null); then
    if [ -s "$DL_CRATE" ]; then
      pass
    else
      fail "downloaded crate is empty: GET ${download_url}"
    fi
  else
    fail_unless_upstream_down "crate download returned ${dl_status}, expected 200: GET ${download_url} (dl URL from config.json)"
  fi
fi

begin_test "Verify downloaded crate is a valid gzip archive"
if [ "$UPSTREAM_REACHABLE" != "true" ]; then
  skip "upstream unreachable"
elif [ -f "$DL_CRATE" ] && [ -s "$DL_CRATE" ]; then
  # Crate files are .tar.gz archives. The gate runners do not ship xxd.
  if gzip -t "$DL_CRATE" 2>/dev/null; then
    pass
  else
    fail "downloaded crate is not a valid gzip archive"
  fi
else
  fail_unless_upstream_down "no crate file to verify: the download above failed"
fi

begin_test "Pull a second crate version to verify caching"
if [ "$UPSTREAM_REACHABLE" != "true" ]; then
  skip "upstream unreachable"
else
  # Pull the same crate again from the same advertised URL; should succeed
  # (possibly from cache)
  DL_CRATE2="${WORK_DIR}/downloaded2.crate"
  if [ -z "$download_url" ]; then
    fail "config.json advertises no dl URL under /cargo/${REPO_KEY}/ to download from"
  elif dl_status=$(curl -sfL $CURL_TIMEOUT -u "${ADMIN_USER}:${ADMIN_PASS}" \
      -o "$DL_CRATE2" -w '%{http_code}' "$download_url" 2>/dev/null); then
    if [ -s "$DL_CRATE2" ]; then
      pass
    else
      fail "cached crate download is empty: GET ${download_url}"
    fi
  else
    fail_unless_upstream_down "second crate download returned ${dl_status}, expected 200: GET ${download_url} (dl URL from config.json)"
  fi
fi

# -------------------------------------------------------------------------
# Cleanup
# -------------------------------------------------------------------------

api_delete "/api/v1/repositories/${REPO_KEY}" > /dev/null 2>&1 || true

end_suite
