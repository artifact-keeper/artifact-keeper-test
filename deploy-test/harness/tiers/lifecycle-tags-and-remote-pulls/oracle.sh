#!/usr/bin/env bash
# =============================================================================
# tiers/lifecycle-tags-and-remote-pulls/oracle.sh
#   (artifact-keeper#7651, #7673, #7678)
#   Tag pattern policies match an image's tag, no_downloads_days sees pulls
#   through a Remote, and a package version stays listed while one of its files
#   is live. See the manifest for the gates.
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
R_OCI="lc7651-${SFX}"
R_REMOTE="lc7673-${SFX}"
R_PYPI="lc7678-${SFX}"
PKG="dtflc${SFX}"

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

POLICIES=()
# mk_policy <repository id> <type> <config json> <enabled> -> sets POLICY
mk_policy(){
  call POST /api/v1/admin/lifecycle "$(jq -nc --arg n "lc-${SFX}-${#POLICIES[@]}" --arg r "$1" --arg t "$2" \
    --argjson c "$3" --argjson e "$4" '{name:$n,repository_id:$r,policy_type:$t,config:$c,enabled:$e}')"
  POLICY="$(jqr '.id // empty' < "$W/out.json")"
  [ -n "$POLICY" ] && POLICIES+=("$POLICY")
}
# preview <repository id> <type> <config json> -> sets MATCHED (a count, or the error)
preview(){
  mk_policy "$1" "$2" "$3" false
  if [ -z "$POLICY" ]; then MATCHED="create HTTP ${CODE} $(body)"; return; fi
  call POST "/api/v1/admin/lifecycle/${POLICY}/preview"
  if [ "$CODE" = 200 ]; then MATCHED="$(jqr '.artifacts_matched' < "$W/out.json")"
  else MATCHED="preview HTTP ${CODE} $(body)"; fi
}
# run_live <repository id> <type> <config json>: create it enabled, run it, delete it
run_live(){
  mk_policy "$1" "$2" "$3" true
  if [ -z "$POLICY" ]; then RUN_ERR="create HTTP ${CODE} $(body)"; return; fi
  call POST "/api/v1/admin/lifecycle/${POLICY}/execute"
  RUN_ERR=""; [ "$CODE" = 200 ] || RUN_ERR="execute HTTP ${CODE} $(body)"
  call DELETE "/api/v1/admin/lifecycle/${POLICY}"
}

cleanup(){
  local p r
  for p in ${POLICIES[@]+"${POLICIES[@]}"}; do call DELETE "/api/v1/admin/lifecycle/${p}"; done
  for r in "$R_OCI" "$R_REMOTE" "$R_PYPI"; do call DELETE "/api/v1/repositories/${r}"; done
}
setup_failed(){ infra_fail "setup failed: $1" "$(body)"; end_suite; exit 1; }

# =============================================================================
begin_suite "lifecycle-tags-and-remote-pulls"
auth_admin
add_exit_handler "cleanup"

# =============================================================================
# #7651: tag pattern policies on a hosted container repository
# =============================================================================
begin_test "setup: a hosted Docker repository with web:release-2.0, web:snapshot-9 and web:main"
create_local_repo "$R_OCI" docker || setup_failed "create ${R_OCI}"
ID_OCI="$(psql_q "SELECT id FROM repositories WHERE key = '${R_OCI}'")"
for tag in release-2.0 snapshot-9 main; do
  printf '{"architecture":"amd64","os":"linux","config":{"Labels":{"tag":"%s"}},"rootfs":{"type":"layers","diff_ids":[]}}' "$tag" > "$W/config"
  d="sha256:$(sha_of "$W/config")"
  jq -nc --arg d "$d" --argjson s "$(wc -c < "$W/config" | tr -d ' ')" \
    '{schemaVersion:2,mediaType:"application/vnd.oci.image.manifest.v1+json",
      config:{mediaType:"application/vnd.oci.image.config.v1+json",digest:$d,size:$s},layers:[]}' > "$W/image.json"
  c="$(curl -s --max-time 60 -o "$W/out.json" -w '%{http_code}' -u "${ADMIN}:${ADMIN_PASS}" -X POST \
    -H 'Content-Type: application/octet-stream' --data-binary "@$W/config" \
    "$BASE/v2/${R_OCI}/web/blobs/uploads/?digest=${d}" || true)"
  [ "$c" = 201 ] || setup_failed "config blob of web:${tag} answered ${c}"
  c="$(curl -s --max-time 60 -o "$W/out.json" -w '%{http_code}' -u "${ADMIN}:${ADMIN_PASS}" -X PUT \
    -H 'Content-Type: application/vnd.oci.image.manifest.v1+json' --data-binary "@$W/image.json" \
    "$BASE/v2/${R_OCI}/web/manifests/${tag}" || true)"
  [ "$c" = 201 ] || setup_failed "manifest web:${tag} answered ${c}"
done
live_images(){ psql_q "SELECT string_agg(a.name, ',' ORDER BY a.name) FROM artifacts a WHERE a.repository_id = '${ID_OCI}' AND NOT a.is_deleted"; }
[ "$(live_images)" = "web:main,web:release-2.0,web:snapshot-9" ] || setup_failed "the images are stored as '$(live_images)'"
pass

begin_test "CONTROL: #7651 tag_pattern_delete ':snapshot-', written for image:tag, matches the one snapshot image"
preview "$ID_OCI" tag_pattern_delete '{"pattern":":snapshot-"}'
if [ "$MATCHED" = 1 ]; then pass; else fail "matched ${MATCHED}, expected 1"; fi

begin_test "FIX #7651: tag_pattern_keep '^release-' spares the release tag in a preview"
preview "$ID_OCI" tag_pattern_keep '{"pattern":"^release-"}'
if [ "$MATCHED" = 2 ]; then pass; else fail "matched ${MATCHED} of 3 images, expected 2 (3 means the pattern saw only image:tag)"; fi

begin_test "FIX #7651: tag_pattern_delete '^snapshot-' matches the snapshot tag"
preview "$ID_OCI" tag_pattern_delete '{"pattern":"^snapshot-"}'
if [ "$MATCHED" = 1 ]; then pass; else fail "matched ${MATCHED}, expected 1 (0 means the pattern saw only image:tag)"; fi

begin_test "FIX #7651: tag_pattern_delete '^(?!release-)' spares the release tag"
preview "$ID_OCI" tag_pattern_delete '{"pattern":"^(?!release-)"}'
if [ "$MATCHED" = 2 ]; then pass; else fail "matched ${MATCHED} of 3 images, expected 2"; fi

begin_test "FIX #7651: a live tag_pattern_keep '^release-' run leaves exactly web:release-2.0"
run_live "$ID_OCI" tag_pattern_keep '{"pattern":"^release-"}'
LEFT="$(live_images)"
if [ -z "$RUN_ERR" ] && [ "$LEFT" = "web:release-2.0" ]; then pass
else fail "images left: '${LEFT}', expected 'web:release-2.0' ${RUN_ERR}"; fi

# =============================================================================
# #7673: no_downloads_days on a Remote
#   app:runnable was pulled just now, app:large 40 days ago; both were cached
#   40 days ago.
# =============================================================================
begin_test "setup: a Docker Remote with two images cached 40 days ago, one of them pulled just now"
[ "$(curl -s --max-time 5 "${MOCK_CTL}/__readyz" || true)" = "ok" ] || setup_failed "mock upstream not ready on ${MOCK_CTL}"
create_repo "$R_REMOTE" docker remote "http://172.16.${DTF_SLOT}.83/" || setup_failed "create ${R_REMOTE}"
ID_REMOTE="$(psql_q "SELECT id FROM repositories WHERE key = '${R_REMOTE}'")"
ACCEPT="Accept: application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
for tag in runnable large; do
  c="$(curl -s --max-time 60 -o "$W/pulled-${tag}" -w '%{http_code}' -u "${ADMIN}:${ADMIN_PASS}" -H "$ACCEPT" \
    "$BASE/v2/${R_REMOTE}/app/manifests/${tag}" || true)"
  [ "$c" = 200 ] || setup_failed "pull of app:${tag} answered ${c}"
done
SHA_NEW="$(sha_of "$W/pulled-runnable")"
SHA_OLD="$(sha_of "$W/pulled-large")"
# rows <sha256> -> live artifact rows of that image (the tag's and the digest's)
rows(){ psql_q "SELECT count(*) FROM artifacts WHERE repository_id = '${ID_REMOTE}' AND NOT is_deleted AND checksum_sha256 = '$1'"; }
pull_recorded(){
  [ "$(psql_q "SELECT count(*) > 0 FROM proxy_download_statistics WHERE repository_id = '${ID_REMOTE}' AND checksum_sha256 = '$1'")" = t ] \
    && [ "$(rows "$1")" -ge 1 ]
}
wait_until "app:runnable cached and its pull recorded" 60 pull_recorded "$SHA_NEW" || setup_failed "no artifact and pull rows for app:runnable"
wait_until "app:large cached and its pull recorded" 60 pull_recorded "$SHA_OLD" || setup_failed "no artifact and pull rows for app:large"
psql_x "UPDATE artifacts SET created_at = NOW() - make_interval(days => 40) WHERE repository_id = '${ID_REMOTE}'" \
  || setup_failed "backdate the cached images"
psql_x "UPDATE proxy_download_statistics SET downloaded_at = NOW() - make_interval(days => 40)
        WHERE repository_id = '${ID_REMOTE}' AND (checksum_sha256 = '${SHA_OLD}' OR path LIKE '%/manifests/large')" \
  || setup_failed "backdate the pull of app:large"
N_NEW="$(rows "$SHA_NEW")"; N_OLD="$(rows "$SHA_OLD")"
N_ALL="$(psql_q "SELECT count(*) FROM artifacts WHERE repository_id = '${ID_REMOTE}' AND NOT is_deleted")"
echo "   artifact rows: app:runnable ${N_NEW}, app:large ${N_OLD}, all ${N_ALL}"
[ "$SHA_NEW" != "$SHA_OLD" ] && [ "$N_ALL" = "$((N_NEW + N_OLD))" ] || setup_failed "unexpected artifact rows in the Remote"
pass

begin_test "FIX #7673: no_downloads_days 30 does not match an image just pulled through the Remote"
preview "$ID_REMOTE" no_downloads_days '{"days":30}'
if [ "$MATCHED" = "$N_OLD" ]; then pass
else fail "matched ${MATCHED} rows, expected the ${N_OLD} of app:large (${N_ALL} means the pull through the Remote was ignored)"; fi

begin_test "FIX #7673: a composite policy with no_downloads_days 30 does not match it either"
preview "$ID_REMOTE" composite '{"conditions":[{"type":"no_downloads_days","value":30}]}'
if [ "$MATCHED" = "$N_OLD" ]; then pass
else fail "matched ${MATCHED} rows, expected the ${N_OLD} of app:large"; fi

run_live "$ID_REMOTE" no_downloads_days '{"days":30}'
LEFT_NEW="$(rows "$SHA_NEW")"; LEFT_OLD="$(rows "$SHA_OLD")"
begin_test "FIX #7673: a live no_downloads_days 30 run keeps the image just pulled"
if [ -z "$RUN_ERR" ] && [ "$LEFT_NEW" = "$N_NEW" ]; then pass
else fail "${LEFT_NEW} of ${N_NEW} rows of app:runnable left ${RUN_ERR}"; fi

begin_test "CONTROL: #7673 the same run removes the image nobody pulled for 40 days"
if [ -z "$RUN_ERR" ] && [ "$LEFT_OLD" = 0 ]; then pass
else fail "${LEFT_OLD} of ${N_OLD} rows of app:large left, expected 0 ${RUN_ERR}"; fi

# =============================================================================
# #7678: a PyPI version with a wheel and an sdist
# =============================================================================
begin_test "setup: a hosted PyPI repository with 0.9.0 (sdist) and 1.0.0 (wheel and sdist)"
create_local_repo "$R_PYPI" pypi || setup_failed "create ${R_PYPI}"
python3 - "$W" "$PKG" <<'PY' || setup_failed "build the PyPI files"
import io, sys, tarfile, zipfile
out, name = sys.argv[1:]
def meta(version):
    return f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\nSummary: dtf\n"
for version in ("0.9.0", "1.0.0"):
    data = meta(version).encode()
    with tarfile.open(f"{out}/{name}-{version}.tar.gz", "w:gz") as tar:
        info = tarfile.TarInfo(f"{name}-{version}/PKG-INFO")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
info = f"{name}-1.0.0.dist-info"
with zipfile.ZipFile(f"{out}/{name}-1.0.0-py3-none-any.whl", "w") as whl:
    whl.writestr(f"{name}.py", "")
    whl.writestr(f"{info}/METADATA", meta("1.0.0"))
    whl.writestr(f"{info}/WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
    whl.writestr(f"{info}/RECORD", "")
PY
# py_upload <version> <filetype> <pyversion> <file>
py_upload(){
  c="$(curl -s --max-time 60 -o "$W/out.json" -w '%{http_code}' -u "${ADMIN}:${ADMIN_PASS}" -X POST "$BASE/pypi/${R_PYPI}/" \
    -F ':action=file_upload' -F protocol_version=1 -F metadata_version=2.1 -F "name=${PKG}" -F "version=$1" \
    -F "filetype=$2" -F "pyversion=$3" -F "sha256_digest=$(sha_of "$4")" -F "content=@$4;type=application/octet-stream" || true)"
  case "$c" in 2??) ;; *) setup_failed "upload of $(basename "$4") answered ${c}" ;; esac
}
SDIST="$W/${PKG}-1.0.0.tar.gz"
WHEEL="$W/${PKG}-1.0.0-py3-none-any.whl"
py_upload 0.9.0 sdist source "$W/${PKG}-0.9.0.tar.gz"
py_upload 1.0.0 bdist_wheel py3 "$WHEEL"
py_upload 1.0.0 sdist source "$SDIST"
# catalog -> "<latest>|<listed versions>", the checksum of 1.0.0 in NAMED
catalog(){
  call GET "/api/v1/packages?repository_key=${R_PYPI}&search=${PKG}"
  local id latest
  id="$(jq -r --arg n "$PKG" '[.items[] | select(.name == $n)][0].id // empty' "$W/out.json" 2>/dev/null)"
  latest="$(jq -r --arg n "$PKG" '[.items[] | select(.name == $n)][0].version // empty' "$W/out.json" 2>/dev/null)"
  if [ -z "$id" ]; then CATALOG="package not listed (HTTP ${CODE})"; return; fi
  call GET "/api/v1/packages/${id}/versions"
  CATALOG="${latest}|$(jqr '[.versions[].version] | sort | join(",")' < "$W/out.json")"
  NAMED="$(jqr '[.versions[] | select(.version == "1.0.0")][0].checksum_sha256 // empty' < "$W/out.json")"
}
NAMED=""
both_listed(){ catalog; [ "$CATALOG" = "1.0.0|0.9.0,1.0.0" ]; }
wait_until "both versions in the catalog" 30 both_listed || true
catalog
[ "$CATALOG" = "1.0.0|0.9.0,1.0.0" ] || setup_failed "the catalog reads '${CATALOG}'"
case "$NAMED" in
  "$(sha_of "$WHEEL")") OTHER="$(sha_of "$SDIST")" ;;
  "$(sha_of "$SDIST")") OTHER="$(sha_of "$WHEEL")" ;;
  *) setup_failed "the catalog names checksum '${NAMED}', which is neither file of 1.0.0" ;;
esac
# delete_file <sha256>: delete the live file with that checksum
delete_file(){
  local path
  path="$(psql_q "SELECT a.path FROM artifacts a JOIN repositories r ON r.id = a.repository_id
    WHERE r.key = '${R_PYPI}' AND NOT a.is_deleted AND a.checksum_sha256 = '$1'")"
  call DELETE "/api/v1/repositories/${R_PYPI}/artifacts/${path}"
  DELETED="DELETE ${path} HTTP ${CODE}"
  case "$CODE" in 2??) return 0 ;; *) return 1 ;; esac
}
pass

begin_test "FIX #7678: deleting the file the catalog names keeps the version listed and the latest"
if ! delete_file "$NAMED"; then fail "$DELETED" "$(body)"
else
  catalog
  if [ "$CATALOG" = "1.0.0|0.9.0,1.0.0" ]; then pass
  else fail "latest|versions is '${CATALOG}', expected '1.0.0|0.9.0,1.0.0': the other file of 1.0.0 is still live"; fi
fi

begin_test "CONTROL: #7678 deleting the second file removes the version from the catalog"
if ! delete_file "$OTHER"; then fail "$DELETED" "$(body)"
else
  catalog
  if [ "$CATALOG" = "0.9.0|0.9.0" ]; then pass
  else fail "latest|versions is '${CATALOG}', expected '0.9.0|0.9.0'"; fi
fi

end_suite
