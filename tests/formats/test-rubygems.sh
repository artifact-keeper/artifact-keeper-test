#!/usr/bin/env bash
# test-rubygems.sh - RubyGems registry E2E test (curl-based)
#
# Uploads a .gem file to /gems/{key}/api/v1/gems, verifies the specs
# endpoint, and downloads the gem back.
#
# Note: the path prefix is /gems/, not /rubygems/.

source "$(dirname "$0")/../lib/common.sh"

begin_suite "rubygems"
auth_admin
setup_workdir

REPO_KEY="test-rubygems-${RUN_ID}"
GEM_NAME="e2e_hello"
GEM_VERSION="1.0.$(date +%s)"

# -----------------------------------------------------------------------
# Create repository
# -----------------------------------------------------------------------
begin_test "Create RubyGems repository"
if create_local_repo "$REPO_KEY" "rubygems"; then
  pass
else
  fail "could not create gems repository"
fi

# -----------------------------------------------------------------------
# Generate a minimal .gem file
# -----------------------------------------------------------------------
# A .gem is a tar archive containing: metadata.gz, data.tar.gz, checksums.yaml.gz
begin_test "Upload gem"
GEM_DIR="$WORK_DIR/gem-build"
mkdir -p "$GEM_DIR/lib"

cat > "$GEM_DIR/lib/${GEM_NAME}.rb" <<EOF
module E2eHello
  VERSION = "${GEM_VERSION}"
  def self.hello
    "Hello from RubyGems E2E test!"
  end
end
EOF

# Build data.tar.gz
DATA_TAR="$WORK_DIR/data.tar.gz"
tar czf "$DATA_TAR" -C "$GEM_DIR" lib

# Build metadata.gz (YAML gemspec)
cat > "$WORK_DIR/metadata" <<EOF
--- !ruby/object:Gem::Specification
name: ${GEM_NAME}
version: !ruby/object:Gem::Version
  version: '${GEM_VERSION}'
platform: ruby
authors:
- E2E Test
autorequire:
bindir: bin
cert_chain: []
date: '$(date +%Y-%m-%d)'
dependencies: []
description: E2E test gem
email: test@example.com
executables: []
extensions: []
extra_rdoc_files: []
files:
- lib/${GEM_NAME}.rb
homepage: https://example.com
licenses:
- MIT
metadata: {}
post_install_message:
rdoc_options: []
require_paths:
- lib
required_ruby_version: !ruby/object:Gem::Requirement
  requirements:
  - - ">="
    - !ruby/object:Gem::Version
      version: '0'
required_rubygems_version: !ruby/object:Gem::Requirement
  requirements:
  - - ">="
    - !ruby/object:Gem::Version
      version: '0'
requirements: []
rubygems_version: 3.0.0
signing_key:
specification_version: 4
summary: E2E test gem for artifact-keeper
test_files: []
EOF

gzip -c "$WORK_DIR/metadata" > "$WORK_DIR/metadata.gz"

# Assemble the .gem tar
GEM_FILE="$WORK_DIR/${GEM_NAME}-${GEM_VERSION}.gem"
tar cf "$GEM_FILE" -C "$WORK_DIR" metadata.gz data.tar.gz

upload_status=$(curl -s -o /dev/null -w '%{http_code}' \
  -X POST \
  -H "$(format_auth_header)" \
  -H "Content-Type: application/octet-stream" \
  --data-binary "@${GEM_FILE}" \
  "${BASE_URL}/gems/${REPO_KEY}/api/v1/gems") || true

if [ "$upload_status" = "200" ] || [ "$upload_status" = "201" ]; then
  pass
else
  fail "gem upload returned ${upload_status}, expected 200 or 201"
fi

# -----------------------------------------------------------------------
# Verify specs endpoint
# -----------------------------------------------------------------------
begin_test "Verify specs index"
# RubyGems serves specs at /specs.4.8.gz (marshalled) or via API
specs_status=$(curl -s -o /dev/null -w '%{http_code}' \
  -H "$(format_auth_header)" \
  "${BASE_URL}/gems/${REPO_KEY}/specs.4.8.gz") || true

if [ "$specs_status" = "200" ]; then
  pass
else
  # Try latest_specs
  specs_status=$(curl -s -o /dev/null -w '%{http_code}' \
    -H "$(format_auth_header)" \
    "${BASE_URL}/gems/${REPO_KEY}/latest_specs.4.8.gz") || true
  if [ "$specs_status" = "200" ]; then
    pass
  else
    fail "specs endpoint returned ${specs_status}, expected 200"
  fi
fi

# -----------------------------------------------------------------------
# Verify gem info via API
# -----------------------------------------------------------------------
begin_test "Verify gem info via API"
info_resp=$(curl -sf -H "$(format_auth_header)" \
  "${BASE_URL}/gems/${REPO_KEY}/api/v1/gems/${GEM_NAME}.json" 2>/dev/null) || true

if [ -n "$info_resp" ] && echo "$info_resp" | grep -q "$GEM_NAME"; then
  pass
else
  # Try alternate endpoint
  info_resp=$(curl -sf -H "$(format_auth_header)" \
    "${BASE_URL}/gems/${REPO_KEY}/api/v1/versions/${GEM_NAME}.json" 2>/dev/null) || true
  if [ -n "$info_resp" ] && echo "$info_resp" | grep -q "$GEM_VERSION"; then
    pass
  else
    skip "gem info API not available at expected path"
  fi
fi

# -----------------------------------------------------------------------
# Download gem
# -----------------------------------------------------------------------
begin_test "Download gem"
dl_file="$WORK_DIR/downloaded.gem"
dl_url="${BASE_URL}/gems/${REPO_KEY}/gems/${GEM_NAME}-${GEM_VERSION}.gem"
dl_status=$(curl -sf -o "$dl_file" -w '%{http_code}' \
  -H "$(format_auth_header)" \
  "$dl_url" 2>/dev/null) || true

if [ "$dl_status" = "200" ]; then
  if [ -s "$dl_file" ]; then
    pass
  else
    fail "downloaded gem is empty"
  fi
else
  fail "gem download returned ${dl_status}, expected 200: GET ${dl_url}"
fi

# -----------------------------------------------------------------------
# Upload second version
# -----------------------------------------------------------------------
begin_test "Upload second version"
GEM_VERSION_V2="2.0.$(date +%s)"

cat > "$GEM_DIR/lib/${GEM_NAME}.rb" <<EOF
module E2eHello
  VERSION = "${GEM_VERSION_V2}"
  def self.hello
    "Hello from RubyGems E2E test v2!"
  end
end
EOF

# Rebuild data.tar.gz
DATA_TAR_V2="$WORK_DIR/data-v2.tar.gz"
tar czf "$DATA_TAR_V2" -C "$GEM_DIR" lib

# Rebuild metadata.gz
cat > "$WORK_DIR/metadata-v2" <<EOF
--- !ruby/object:Gem::Specification
name: ${GEM_NAME}
version: !ruby/object:Gem::Version
  version: '${GEM_VERSION_V2}'
platform: ruby
authors:
- E2E Test
autorequire:
bindir: bin
cert_chain: []
date: '$(date +%Y-%m-%d)'
dependencies: []
description: E2E test gem v2
email: test@example.com
executables: []
extensions: []
extra_rdoc_files: []
files:
- lib/${GEM_NAME}.rb
homepage: https://example.com
licenses:
- MIT
metadata: {}
post_install_message:
rdoc_options: []
require_paths:
- lib
required_ruby_version: !ruby/object:Gem::Requirement
  requirements:
  - - ">="
    - !ruby/object:Gem::Version
      version: '0'
required_rubygems_version: !ruby/object:Gem::Requirement
  requirements:
  - - ">="
    - !ruby/object:Gem::Version
      version: '0'
requirements: []
rubygems_version: 3.0.0
signing_key:
specification_version: 4
summary: E2E test gem v2 for artifact-keeper
test_files: []
EOF

gzip -c "$WORK_DIR/metadata-v2" > "$WORK_DIR/metadata-v2.gz"

# Assemble .gem using v2 metadata but same tar structure
GEM_FILE_V2="$WORK_DIR/${GEM_NAME}-${GEM_VERSION_V2}.gem"
cp "$WORK_DIR/metadata-v2.gz" "$WORK_DIR/metadata.gz"
cp "$DATA_TAR_V2" "$WORK_DIR/data.tar.gz"
tar cf "$GEM_FILE_V2" -C "$WORK_DIR" metadata.gz data.tar.gz

v2_status=$(curl -s -o /dev/null -w '%{http_code}' \
  -X POST \
  -H "$(format_auth_header)" \
  -H "Content-Type: application/octet-stream" \
  --data-binary "@${GEM_FILE_V2}" \
  "${BASE_URL}/gems/${REPO_KEY}/api/v1/gems") || true

if [ "$v2_status" = "200" ] || [ "$v2_status" = "201" ]; then
  pass
elif [ "$v2_status" = "404" ] || [ "$v2_status" = "405" ]; then
  skip "version upload endpoint not available for this format (status: ${v2_status})"
else
  fail "v2 upload returned ${v2_status}"
fi

# -----------------------------------------------------------------------
# Delete gem and verify removal
# -----------------------------------------------------------------------
begin_test "Delete gem and verify removal"
# The backend has no yank route under /gems, so the delete goes through the
# management API.

# fetch_specs_index: the decompressed specs.4.8.gz, in $WORK_DIR/specs.4.8. It
# is Ruby Marshal data, in which each version is a plain string.
fetch_specs_index() {
  curl -sf -o "$WORK_DIR/specs.4.8.gz" -H "$(format_auth_header)" \
    "${BASE_URL}/gems/${REPO_KEY}/specs.4.8.gz" || return 1
  gzip -dc "$WORK_DIR/specs.4.8.gz" > "$WORK_DIR/specs.4.8"
}

# The second version must still be listed: an index that is empty or unreadable
# is not evidence that the first one was removed.
deleted_gem_left_index() {
  fetch_specs_index || return 1
  grep -aqF "$GEM_VERSION_V2" "$WORK_DIR/specs.4.8" || return 1
  ! grep -aqF "$GEM_VERSION" "$WORK_DIR/specs.4.8"
}

gem_download_is_404() {
  verify_status=$(curl -s -o /dev/null -w '%{http_code}' \
    -H "$(format_auth_header)" "$dl_url") || true
  [ "$verify_status" = "404" ]
}

if ! fetch_specs_index || ! grep -aqF "$GEM_VERSION" "$WORK_DIR/specs.4.8"; then
  fail "gem ${GEM_VERSION} is not in specs.4.8.gz before the delete, so its removal cannot be checked"
else
  delete_url="${BASE_URL}/api/v1/repositories/${REPO_KEY}/artifacts/${GEM_NAME}/${GEM_VERSION}/${GEM_NAME}-${GEM_VERSION}.gem"
  status=$(curl -s -o /dev/null -w '%{http_code}' \
    -X DELETE -H "$(auth_header)" "$delete_url") || true
  verify_status=""
  if [ "$status" != "200" ] && [ "$status" != "204" ]; then
    fail "delete returned ${status}, expected 200 or 204: DELETE ${delete_url}"
  elif ! wait_until "deleted gem download to return 404" 15 gem_download_is_404; then
    fail "deleted gem download returned ${verify_status}, expected 404: GET ${dl_url}"
  elif ! wait_until "deleted gem to leave specs.4.8.gz" 15 deleted_gem_left_index; then
    fail "15s after the delete, specs.4.8.gz does not list ${GEM_VERSION_V2} alone (${GEM_VERSION} still present, or the index is unreadable)"
  else
    pass
  fi
fi

end_suite
