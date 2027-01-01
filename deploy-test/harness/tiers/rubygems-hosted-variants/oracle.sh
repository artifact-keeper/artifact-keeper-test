#!/usr/bin/env bash
# Push variants in reverse version order, then inspect the hosted RubyGems APIs.
set -uo pipefail
: "${COMMON_SH:?}" "${BASE_URL:?}"
# shellcheck source=/dev/null
source "$COMMON_SH"
begin_suite "rubygems-hosted-variants"
auth_admin
setup_workdir
require_cmd python3
repo="gem-variants-${RUN_ID}"
cleanup() { api_delete "/api/v1/repositories/${repo}" >/dev/null 2>&1 || true; }
begin_test "Push two native variants, an older release and a prerelease"
if ! create_local_repo "$repo" rubygems; then
  fail "Could not create hosted RubyGems repository"
  end_suite
  exit 1
fi
add_exit_handler cleanup
url="${BASE_URL}/gems/${repo}"
push_gem() {
  python3 - "$WORK_DIR/demo.gem" "$1" "$2" "$3" <<'PY' || return 1
import gzip, io, sys, tarfile
output, version, platform, author = sys.argv[1:]
metadata = f"""--- !ruby/object:Gem::Specification
name: platform-demo
version: !ruby/object:Gem::Version
  version: {version}
platform: {platform}
authors: [{author}]
email: [demo@example.test, support@example.test]
licenses: [MIT]
required_ruby_version: !ruby/object:Gem::Requirement
  requirements:
  - - ">="
    - !ruby/object:Gem::Version
      version: '3.4'
"""
with tarfile.open(output, "w") as archive:
    for name, payload in [("metadata.gz", metadata.encode()), ("data.tar.gz", bytes(1024))]:
        data = gzip.compress(payload)
        entry = tarfile.TarInfo(name)
        entry.size = len(data)
        archive.addfile(entry, io.BytesIO(data))
PY
  curl -fsS --max-time 30 -H "$(format_auth_header)" -H 'Content-Type: application/octet-stream' \
    --data-binary "@$WORK_DIR/demo.gem" "$url/api/v1/gems" >/dev/null
}
if push_gem 10.0.0 arm64-darwin DarwinAuthor && push_gem 10.0.0 x86_64-linux LinuxAuthor &&
   push_gem 9.9.0 x86_64-linux OlderAuthor && push_gem 11.0.0.rc1 x86_64-linux PreviewAuthor; then
  pass
else
  fail "Fixture push failed"
  end_suite
  exit 1
fi
fetch() { curl -fsS --max-time 20 -H "$(format_auth_header)" "$url/$1" -o "$WORK_DIR/$2"; }
# Inspect decompressed bytes without deserializing server-controlled Ruby objects.
index() { fetch "$1.4.8.gz" "$1.gz" && gzip -dc "$WORK_DIR/$1.gz" >"$WORK_DIR/$1"; }
has() { LC_ALL=C grep -aFq -- "$2" "$WORK_DIR/$1"; }
begin_test "CONTROL: Hosted indexes retain both native platforms after metadata and version selection"
if index specs && has specs arm64-darwin && has specs x86_64-linux &&
   fetch api/v1/versions/platform-demo.json versions &&
   jq -e '[.[] | select(.number == "10.0.0") | .platform] | sort == ["arm64-darwin","x86_64-linux"]' "$WORK_DIR/versions" >/dev/null; then
  pass
else
  fail "Missing release platform or incorrect version coordinates"
fi
begin_test "FIX #7695: the Linux quick gemspec carries the matching metadata"
if fetch quick/Marshal.4.8/platform-demo-10.0.0-x86_64-linux.gemspec.rz quick &&
   python3 -c 'import sys,zlib; sys.stdout.buffer.write(zlib.decompress(sys.stdin.buffer.read()))' <"$WORK_DIR/quick" >"$WORK_DIR/spec" &&
   has spec LinuxAuthor && ! has spec DarwinAuthor && has spec x86_64-linux &&
   has spec support@example.test && has spec MIT && has spec 3.4; then
  pass
else
  fail "Wrong variant or missing author, email, platform, license or Ruby requirement"
fi
begin_test "FIX #7718: latest is per platform and prereleases are isolated"
if index specs && ! has specs 11.0.0.rc1 && index latest_specs && has latest_specs 10.0.0 &&
   has latest_specs arm64-darwin && has latest_specs x86_64-linux &&
   ! has latest_specs 9.9.0 && ! has latest_specs 11.0.0.rc1 &&
   index prerelease_specs && has prerelease_specs 11.0.0.rc1 && ! has prerelease_specs 10.0.0 &&
   fetch api/v1/gems/platform-demo.json info && jq -e '.version == "10.0.0"' "$WORK_DIR/info" >/dev/null; then
  pass
else
  fail "Latest release or prerelease indexes disagree with the published versions"
fi
end_suite
