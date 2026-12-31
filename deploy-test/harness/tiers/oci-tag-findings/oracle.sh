#!/usr/bin/env bash
# artifact-keeper#7674. Exercise both views of the admin findings API.
# Seed completed scan rows so the result does not depend on a live CVE feed.
set -uo pipefail
: "${COMMON_SH:?}" "${DB_CONTAINER:?}" "${BASE_URL:?}"
source "$COMMON_SH"
begin_suite "oci-tag-findings"
auth_admin
setup_workdir
repo="oci-findings-${RUN_ID}"
cleanup() { api_delete "/api/v1/repositories/${repo}" >/dev/null 2>&1 || true; }
begin_test "Seed two aliases, a different image and a second digest"
if ! create_local_repo "$repo" docker; then
  fail "Could not create Docker repository"
  end_suite
  exit 1
fi
add_exit_handler cleanup
db() {
  docker exec -i "$DB_CONTAINER" psql -X -qAt -v ON_ERROR_STOP=1 \
    -U "${DB_USER:-registry}" -d "${DB_NAME:-artifact_registry}" -v repo="$repo"
}
if ! id=$(db <<'SQL'
BEGIN;
SELECT id FROM repositories WHERE key=:'repo' \gset
WITH manifest(path, digest) AS (
  VALUES ('v2/team/demo/manifests/1.0','a'), ('v2/team/demo/manifests/latest','a'),
         ('v2/team/other/manifests/1.0','a'), ('v2/team/demo/manifests/2.0','b')
), inserted AS (
  INSERT INTO artifacts (repository_id, name, path, size_bytes, checksum_sha256, content_type, storage_key)
  SELECT :'id', split_part(path,'/',5), path, 256, repeat(digest,64),
         'application/vnd.oci.image.manifest.v1+json', :'repo' || '/' || path FROM manifest
  RETURNING id
), scans AS (
  INSERT INTO scan_results (repository_id,artifact_id,scan_type,status,started_at,completed_at,findings_count,critical_count)
  SELECT :'id',id,'dependency','completed',now(),now(),1,1 FROM inserted
  RETURNING id,artifact_id
)
INSERT INTO scan_findings (scan_result_id,artifact_id,severity,title,cve_id,affected_component)
SELECT id,artifact_id,'critical','test advisory','CVE-2024-1234','test-lib' FROM scans;
COMMIT;
SELECT :'id';
SQL
); then
  fail "Could not seed completed image scans"
  end_suite
  exit 1
fi
pass
path="/api/v1/admin/security/findings?repository_id=${id}"
begin_test "FIX #7674: count the same advisory once across tag aliases"
rows=$(api_get "$path") || rows=''
if jq -e '.total == 3 and (.items | length == 3)' <<<"$rows" >/dev/null; then
  pass
else
  fail "Expected three findings across four tags" "$rows"
fi
begin_test "FIX #7674: keep different images and digests separate in the grouped view"
groups=$(api_get "${path}&group_by=artifact") || groups=''
if jq -e '.total == 3 and (.artifacts | length == 3) and all(.artifacts[]; .critical == 1 and .total == 1)' <<<"$groups" >/dev/null; then
  pass
else
  fail "Expected three affected images with one critical finding each" "$groups"
fi
end_suite
