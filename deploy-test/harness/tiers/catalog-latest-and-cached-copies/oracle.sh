#!/usr/bin/env bash
# =============================================================================
# tiers/catalog-latest-and-cached-copies/oracle.sh
#   (artifact-keeper#7657, #7660, #7676, #7672, #7671, #7697)
#   Which version the catalog calls Latest, how pulls and cached manifests are
#   counted, and deleting a cached copy in a Remote. See the manifest for the
#   gates.
#
# run.sh exported BASE_URL, DB_CONTAINER, ADMIN_USER, ADMIN_PASS, RUN_ID,
# DTF_SLOT, TRIVY_PORT, COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${ADMIN_PASS:?}"; : "${DB_CONTAINER:?}"
: "${DTF_SLOT:?}"; : "${TRIVY_PORT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
set +e

BASE="$BASE_URL"
ADMIN="${ADMIN_USER:-admin}"
MOCK_CTL="http://127.0.0.1:${TRIVY_PORT}"
SFX="${DTF_SLOT}x$(printf '%s' "${RUN_ID##*-}$$" | tr -cd '0-9')"
R_NPM="cl-npm-${SFX}"; R_MVN="cl-maven-${SFX}"; R_GEN="cl-generic-${SFX}"
R_OCI="cl-oci-${SFX}"; R_REMOTE="cl-remote-${SFX}"

setup_workdir
W="$WORK_DIR"

jqr(){ jq -r "$1" 2>/dev/null || true; }
body(){ head -c 400 "$W/out.json" 2>/dev/null; }
sha_of(){ sha256sum "$1" | cut -d' ' -f1; }
psql_q(){ docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tAc "$1" 2>/dev/null | tr -d '[:space:]' || true; }
psql_x(){ docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -v ON_ERROR_STOP=1 -tAc "$1" >/dev/null 2>&1; }

# call <method> <path> [json body] -> sets CODE, body in $W/out.json
call(){
  local args=(-s --max-time 60 -o "$W/out.json" -w '%{http_code}' -X "$1" -H "$(auth_header)")
  : > "$W/out.json"
  [ $# -ge 3 ] && args+=(-H 'Content-Type: application/json' -d "$3")
  CODE="$(curl "${args[@]}" "$BASE$2" || true)"
}
cleanup(){
  local r
  for r in "$R_NPM" "$R_MVN" "$R_GEN" "$R_OCI" "$R_REMOTE"; do call DELETE "/api/v1/repositories/${r}"; done
}
setup_failed(){ infra_fail "setup failed: $1" "$(body)"; end_suite; exit 1; }

# send <method> <path> <content type> <file>: an upload, as the admin
send(){
  local c
  c="$(curl -s --max-time 60 -o "$W/out.json" -w '%{http_code}' -u "${ADMIN}:${ADMIN_PASS}" -X "$1" \
    -H "Content-Type: $3" --data-binary "@$4" "$BASE$2" || true)"
  case "$c" in 2??) ;; *) setup_failed "$1 $2 answered ${c}" ;; esac
}
# cataloged <repository> <package> <version>: wait for it, so that the next one is published later
in_catalog(){
  [ "$(psql_q "SELECT count(*) FROM package_versions pv JOIN packages p ON p.id = pv.package_id
    JOIN repositories r ON r.id = p.repository_id
    WHERE r.key = '$1' AND p.name LIKE '%$2' AND pv.version = '$3'")" = 1 ]
}
cataloged(){ wait_until "$2 $3 in the catalog" 30 in_catalog "$@" || setup_failed "$2 $3 is not in the catalog"; }
# package <repository> <package> -> its catalog entry as JSON
package(){
  call GET "/api/v1/packages?repository_key=$1&per_page=100"
  jq -c --arg n "$2" '[.items[] | select(.name | endswith($n))][0] // {}' "$W/out.json" 2>/dev/null
}
latest(){ package "$1" "$2" | jqr '.version // "not listed"'; }

# npm_publish <package> <dist-tag> <version>
npm_publish(){
  local d="$W/npm/package"
  mkdir -p "$d"
  jq -nc --arg n "$1" --arg v "$3" '{name:$n,version:$v}' > "$d/package.json"
  tar czf "$W/pkg.tgz" -C "$W/npm" package
  base64 < "$W/pkg.tgz" | tr -d '\n' > "$W/pkg.b64"
  jq -nc --rawfile b "$W/pkg.b64" --argjson s "$(wc -c < "$W/pkg.tgz" | tr -d ' ')" \
    --arg n "$1" --arg d "$2" --arg v "$3" --arg t "$BASE/npm/${R_NPM}/$1/-/$1-$3.tgz" \
    '{name:$n,"dist-tags":{($d):$v},versions:{($v):{name:$n,version:$v,dist:{tarball:$t}}},
      _attachments:{"\($n)-\($v).tgz":{content_type:"application/octet-stream",data:$b,length:$s}}}' > "$W/publish.json"
  send PUT "/npm/${R_NPM}/$1" application/json "$W/publish.json"
  cataloged "$R_NPM" "$1" "$3"
}
# mvn_publish <artifact> <version>
mvn_publish(){
  printf '<project><modelVersion>4.0.0</modelVersion><groupId>dtf</groupId><artifactId>%s</artifactId><version>%s</version></project>' "$1" "$2" > "$W/pom"
  send PUT "/maven/${R_MVN}/dtf/$1/$2/$1-$2.pom" application/xml "$W/pom"
  printf 'jar %s' "$2" > "$W/jar"
  send PUT "/maven/${R_MVN}/dtf/$1/$2/$1-$2.jar" application/java-archive "$W/jar"
  cataloged "$R_MVN" "$1" "$2"
}
# push <image> <content> <tag>...: one image under these tags
push(){
  local image="$1" d tag
  printf '{"architecture":"amd64","os":"linux","config":{"Labels":{"dtf":"%s"}},"rootfs":{"type":"layers","diff_ids":[]}}' "$2" > "$W/config"
  shift 2
  d="sha256:$(sha_of "$W/config")"
  jq -nc --arg d "$d" --argjson s "$(wc -c < "$W/config" | tr -d ' ')" \
    '{schemaVersion:2,mediaType:"application/vnd.oci.image.manifest.v1+json",
      config:{mediaType:"application/vnd.oci.image.config.v1+json",digest:$d,size:$s},layers:[]}' > "$W/image.json"
  send POST "/v2/${R_OCI}/${image}/blobs/uploads/?digest=${d}" application/octet-stream "$W/config"
  for tag in "$@"; do
    send PUT "/v2/${R_OCI}/${image}/manifests/${tag}" application/vnd.oci.image.manifest.v1+json "$W/image.json"
    cataloged "$R_OCI" "$image" "$tag"
  done
}
# pull <repository> <image> <tag> -> sets CODE, the manifest in $W/pulled
pull(){
  CODE="$(curl -s --max-time 60 -o "$W/pulled" -w '%{http_code}' -u "${ADMIN}:${ADMIN_PASS}" \
    -H 'Accept: application/vnd.oci.image.manifest.v1+json' "$BASE/v2/$1/$2/manifests/$3" || true)"
}

# =============================================================================
begin_suite "catalog-latest-and-cached-copies"
auth_admin
add_exit_handler "cleanup"

# =============================================================================
# #7660: prereleases
# =============================================================================
begin_test "setup: npm, Maven and generic packages, each in the order of the publishes"
create_local_repo "$R_NPM" npm || setup_failed "create ${R_NPM}"
create_local_repo "$R_MVN" maven || setup_failed "create ${R_MVN}"
create_local_repo "$R_GEN" generic || setup_failed "create ${R_GEN}"
npm_publish dtf-same latest 1.0.0; npm_publish dtf-same next 1.0.0-rc.1
npm_publish dtf-higher latest 1.10.0; npm_publish dtf-higher beta 2.0.0-beta.1
npm_publish dtf-preonly latest 1.0.0-beta.1; npm_publish dtf-preonly latest 1.0.0-beta.2
mvn_publish mvn-rc 2.0; mvn_publish mvn-rc 2.0-rc1
mvn_publish mvn-older 2.0.0; mvn_publish mvn-older 1.0.0
for v in 2.0.0 1.0.0; do
  printf 'generic %s' "$v" > "$W/generic"
  send PUT "/api/v1/repositories/${R_GEN}/artifacts/gen-older/${v}/file.bin" application/octet-stream "$W/generic"
  cataloged "$R_GEN" gen-older "$v"
done
pass

begin_test "FIX #7660: a release stays Latest when a prerelease is published after it"
GOT="$(latest "$R_NPM" dtf-same) $(latest "$R_NPM" dtf-higher) $(latest "$R_MVN" mvn-rc)"
if [ "$GOT" = "1.0.0 1.10.0 2.0" ]; then pass; else fail "npm, npm, Maven Latest: '${GOT}', expected '1.0.0 1.10.0 2.0'"; fi

begin_test "CONTROL: #7660 a package with prereleases only has the newest one as Latest"
GOT="$(latest "$R_NPM" dtf-preonly)"
if [ "$GOT" = 1.0.0-beta.2 ]; then pass; else fail "Latest is ${GOT}, expected 1.0.0-beta.2"; fi

begin_test "CONTROL: #7676 Maven and generic 1.0.0 published after 2.0.0 do not become Latest"
GOT="$(latest "$R_MVN" mvn-older) $(latest "$R_GEN" gen-older)"
if [ "$GOT" = "2.0.0 2.0.0" ]; then pass; else fail "Maven, generic Latest: '${GOT}', expected 2.0.0 for both"; fi

# =============================================================================
# #7676 and #7672: Latest and pulls of a hosted container package
# =============================================================================
begin_test "setup: a hosted Docker repository, and two pulls of an image with four tags"
create_local_repo "$R_OCI" docker || setup_failed "create ${R_OCI}"
push mixed old 2.0.0 sha-abc; push mixed new 2.1.0
push numeric three 3.0.0; push numeric two 2.9.9
push named first stable; push named second edge
push counted one 3 3.1 3.1.4 stable
for _ in 1 2; do pull "$R_OCI" counted 3.1; [ "$CODE" = 200 ] || setup_failed "pull of counted:3.1 answered ${CODE}"; done
two_pulls(){
  [ "$(psql_q "SELECT count(*) FROM download_statistics d JOIN artifacts a ON a.id = d.artifact_id
    JOIN repositories r ON r.id = a.repository_id WHERE r.key = '${R_OCI}'")" = 2 ]
}
wait_until "the two pulls recorded" 30 two_pulls || setup_failed "the pulls of counted:3.1 are not recorded as two"
pass

begin_test "FIX #7676: a version tag is Latest, not an older image's tag that starts with a letter"
GOT="$(latest "$R_OCI" mixed)"
if [ "$GOT" = 2.1.0 ]; then pass; else fail "Latest of 2.0.0, sha-abc, 2.1.0 is ${GOT}, expected 2.1.0"; fi

begin_test "FIX #7676: without a version tag the tag pushed last is Latest"
GOT="$(latest "$R_OCI" named)"
if [ "$GOT" = edge ]; then pass; else fail "Latest of stable, then edge is ${GOT}, expected edge"; fi

begin_test "CONTROL: #7676 a lower version tag pushed later does not become Latest"
GOT="$(latest "$R_OCI" numeric)"
if [ "$GOT" = 3.0.0 ]; then pass; else fail "Latest of 3.0.0, then 2.9.9 is ${GOT}, expected 3.0.0"; fi

PKG="$(package "$R_OCI" counted)"
begin_test "FIX #7672: two pulls of an image with four tags count as two"
GOT="$(jqr '.download_count' <<<"$PKG")"
if [ "$GOT" = 2 ]; then pass; else fail "download_count is ${GOT}, expected 2 (8 means once per tag)"; fi

begin_test "CONTROL: #7672 each of the four tags reports the pulls of its image"
call GET "/api/v1/packages/$(jqr '.id' <<<"$PKG")/versions"
GOT="$(jqr '[.versions[] | "\(.version)=\(.download_count)"] | sort | join(" ")' < "$W/out.json")"
if [ "$GOT" = "3.1.4=2 3.1=2 3=2 stable=2" ]; then pass; else fail "downloads per tag: '${GOT}'" "$(body)"; fi

# =============================================================================
# #7671 and #7697: a Remote with two images cached 200 days ago. app:runnable
#   was pulled just now, app:large 120 days ago.
# =============================================================================
begin_test "setup: a Docker Remote with two images cached 200 days ago, one of them pulled just now"
[ "$(curl -s --max-time 5 "${MOCK_CTL}/__readyz" || true)" = "ok" ] || setup_failed "mock upstream not ready on ${MOCK_CTL}"
create_repo "$R_REMOTE" docker remote "http://172.16.${DTF_SLOT}.83/" || setup_failed "create ${R_REMOTE}"
ID_REMOTE="$(psql_q "SELECT id FROM repositories WHERE key = '${R_REMOTE}'")"
# cached <image> <tag> <sha256>: the tag's row, its cached copy and its pull are written
cached(){
  [ "$(psql_q "SELECT (SELECT count(*) FROM artifacts WHERE repository_id = '${ID_REMOTE}' AND NOT is_deleted AND path = 'v2/$1/manifests/$2')
    || '/' || (SELECT count(*) FROM proxy_cache_artifacts WHERE repository_id = '${ID_REMOTE}' AND path = 'v2/$1/manifests/$2')
    || '/' || (SELECT count(*) FROM proxy_download_statistics WHERE repository_id = '${ID_REMOTE}' AND checksum_sha256 = '$3')")" = 1/1/1 ]
}
for tag in runnable large; do
  pull "$R_REMOTE" app "$tag"; [ "$CODE" = 200 ] || setup_failed "pull of app:${tag} answered ${CODE}"
  SHA="$(sha_of "$W/pulled")"
  wait_until "app:${tag} cached and its pull recorded" 60 cached app "$tag" "$SHA" || setup_failed "app:${tag} is not cached with one pull"
done
psql_x "UPDATE artifacts SET created_at = NOW() - INTERVAL '200 days' WHERE repository_id = '${ID_REMOTE}'" \
  && psql_x "UPDATE proxy_download_statistics SET downloaded_at = NOW() - INTERVAL '120 days' WHERE repository_id = '${ID_REMOTE}' AND checksum_sha256 = '${SHA}'" \
  || setup_failed "backdate the cached images and the pull of app:large"
pass

call GET "/api/v1/admin/analytics/artifacts/stale?days=90&limit=1000"
# stale <tag> -> "<pulls> pulls, <days> days" of that tag in the stale list
stale(){
  jq -r --arg r "$R_REMOTE" --arg p "v2/app/manifests/$1" \
    '[.[] | select(.repository_key == $r and .path == $p) | "\(.download_count) pulls, \(.days_since_download) days"][0] // "not listed"' "$W/out.json" 2>/dev/null
}
S_NEW="$(stale runnable)"; S_OLD="$(stale large)"
begin_test "FIX #7671: an image just pulled through the Remote is not stale"
if [ "$S_NEW" = "not listed" ]; then pass; else fail "app:runnable is listed with ${S_NEW} (HTTP ${CODE})" "$(body)"; fi

begin_test "FIX #7671: a stale image shows its pull through the Remote"
if [ "$S_OLD" = "1 pulls, 120 days" ]; then pass; else fail "app:large: '${S_OLD}', expected '1 pulls, 120 days' (HTTP ${CODE})"; fi

begin_test "CONTROL: #7671 an image last pulled 120 days ago is in the 90 day list"
if [ -n "$S_OLD" ] && [ "$S_OLD" != "not listed" ]; then pass; else fail "app:large: '${S_OLD}' (HTTP ${CODE})" "$(body)"; fi

call GET /api/v1/admin/analytics/storage/breakdown
# counted <repository> <jq expression> -> that value of its breakdown row
counted(){ jq -r --arg r "$1" "[.[] | select(.repository_key == \$r)][0] | $2" "$W/out.json" 2>/dev/null; }
begin_test "FIX #7697: cached manifests are no stored artifacts and no upload of the Remote"
GOT="$(counted "$R_REMOTE" '"\(.artifact_count) \(.last_upload_at)"')"
if [ "$GOT" = "0 null" ]; then pass; else fail "artifact_count and last_upload_at: '${GOT}', expected '0 null' (HTTP ${CODE})"; fi

begin_test "CONTROL: #7697 they count as cached, and pushed manifests as stored"
GOT="$(counted "$R_REMOTE" .proxy_artifact_count) $(counted "$R_OCI" .artifact_count)"
WANT="$(psql_q "SELECT count(*) FROM proxy_cache_artifacts WHERE repository_id = '${ID_REMOTE}'") $(psql_q "SELECT count(*) FROM artifacts a JOIN repositories r ON r.id = a.repository_id WHERE r.key = '${R_OCI}' AND NOT a.is_deleted")"
if [ "$GOT" = "$WANT" ] && [ "${GOT%% *}" -ge 2 ]; then pass; else fail "cached and stored: '${GOT}', expected '${WANT}' (HTTP ${CODE})"; fi

# =============================================================================
# #7657: deleting and invalidating a cached image
# =============================================================================
begin_test "setup: a third cached image"
pull "$R_REMOTE" other helm-chart; [ "$CODE" = 200 ] || setup_failed "pull of other:helm-chart answered ${CODE}"
wait_until "other:helm-chart cached" 60 cached other helm-chart "$(sha_of "$W/pulled")" || setup_failed "other:helm-chart is not cached"
pass
# grouped <image:tag> -> whether the grouped view lists it
grouped(){
  call GET "/api/v1/repositories/${R_REMOTE}/artifacts?group_by=docker_tag&per_page=100"
  jq -r --arg t "$1" 'any(.docker_tags[]; "\(.image):\(.tag)" == $t)' "$W/out.json" 2>/dev/null
}

begin_test "FIX #7657: the artifact API refuses to delete a cached tag, names the way out and keeps the tag"
call DELETE "/api/v1/repositories/${R_REMOTE}/artifacts/v2/app/manifests/runnable"; C="$CODE"; MSG="$(body)"
LISTED="$(grouped app:runnable)"
if [ "$C|$LISTED" = "400|true" ] && [[ "$MSG" == *cache/invalidate* ]]; then pass
else fail "DELETE ${C}, tag listed: ${LISTED}; expected 400 naming cache/invalidate, and true" "$MSG"; fi

begin_test "FIX #7657: the registry API refuses it too"
call DELETE "/v2/${R_REMOTE}/other/manifests/helm-chart"; C="$CODE"; MSG="$(body)"
LISTED="$(grouped other:helm-chart)"
if [ "$C|$LISTED" = "405|true" ]; then pass; else fail "DELETE ${C}, tag listed: ${LISTED}; expected 405 and true" "$MSG"; fi

[ "$(grouped app:large)" = true ] || setup_failed "app:large is not in the grouped view"
call POST "/api/v1/repositories/${R_REMOTE}/cache/invalidate?path=v2/app/manifests/large"; C="$CODE"; MSG="$(body)"
LEFT="$(psql_q "SELECT count(*) FROM proxy_cache_artifacts WHERE repository_id = '${ID_REMOTE}' AND path = 'v2/app/manifests/large'")"
begin_test "FIX #7657: invalidating a cached tag removes it from the grouped view"
LISTED="$(grouped app:large)"
if [ "$C|$LISTED" = "200|false" ]; then pass; else fail "invalidate ${C}, tag listed: ${LISTED}; expected 200 and false" "$MSG"; fi

begin_test "CONTROL: #7657 the invalidation takes the cached copy, and the next pull fetches it again"
pull "$R_REMOTE" app large
if [ "$C|$LEFT|$CODE" = "200|0|200" ]; then pass; else fail "invalidate ${C}, cached copies left ${LEFT}, next pull ${CODE}" "$MSG"; fi

end_suite
