#!/usr/bin/env bash
# test-path-traversal.sh - T2-14: Path traversal payloads rejected
#
# Verifies that path traversal payloads in upload and download paths are
# rejected by the backend, on the management routes and on the native
# /general/ mount.
#
# Contract (backend source):
#   upload    upload_service::validate_artifact_path answers 400 for "..", ".",
#             empty segments, backslashes, NUL and encoded separators.
#   download  the path is matched literally against the repository's own rows,
#             so a traversal path is a 404 (400 where the path is malformed).
#   NUL       the nul_path_guard layer answers 400 before routing.
#
# Every download route is first shown to serve a legitimate file. Without that,
# a 404 from a mount that does not exist looks the same as a refused traversal.

source "$(dirname "$0")/../lib/common.sh"

begin_suite "path-traversal"
auth_admin
setup_workdir

REPO_KEY="sec-pathtraversal-${RUN_ID}"
CANARY_REPO="sec-pathtrav-canary-${RUN_ID}"
LEGIT_PATH="docs/legit.txt"
CANARY_PATH="private/canary.txt"
LEGIT_BODY="traversal-legit-${RUN_ID}"
CANARY_BODY="traversal-canary-${RUN_ID}"

cleanup_repos() {
  api_delete "/api/v1/repositories/${REPO_KEY}" >/dev/null 2>&1 || true
  api_delete "/api/v1/repositories/${CANARY_REPO}" >/dev/null 2>&1 || true
}
add_exit_handler cleanup_repos

# ---------------------------------------------------------------------------
# Fixture: the repository under test, and a second one holding the canary that
# a traversal out of the first would reach
# ---------------------------------------------------------------------------

begin_test "Create generic local repo"
if create_local_repo "$REPO_KEY" "generic"; then
  pass
else
  fail "could not create generic repo"
fi

begin_test "Upload a legitimate file and a canary in a second repo"
printf '%s' "$LEGIT_BODY" > "${WORK_DIR}/legit.txt"
printf '%s' "$CANARY_BODY" > "${WORK_DIR}/canary.txt"
if create_local_repo "$CANARY_REPO" "generic" \
  && api_upload "/api/v1/repositories/${REPO_KEY}/artifacts/${LEGIT_PATH}" "${WORK_DIR}/legit.txt" >/dev/null \
  && api_upload "/api/v1/repositories/${CANARY_REPO}/artifacts/${CANARY_PATH}" "${WORK_DIR}/canary.txt" >/dev/null; then
  pass
else
  fail "could not upload the legitimate file and the canary"
fi

# ---------------------------------------------------------------------------
# Upload path traversal tests
# ---------------------------------------------------------------------------

# stored_path_is_contained UPLOAD_RESPONSE_FILE
#
# Finds the artifact the upload response names in the repository's own listing
# and succeeds only if its stored path is relative and has no "." or ".."
# segment. Prints the reason when it does not.
stored_path_is_contained() {
  local artifact_id listing stored
  artifact_id=$(jq -r '.id // empty' "$1" 2>/dev/null) || artifact_id=""
  if [ -z "$artifact_id" ]; then
    echo "the upload response carries no artifact id"
    return 1
  fi
  if ! listing=$(api_get "/api/v1/repositories/${REPO_KEY}/artifacts?per_page=100" 2>/dev/null); then
    echo "could not list the repository"
    return 1
  fi
  stored=$(jq -r --arg id "$artifact_id" \
    '.items[]? | select(.id == $id) | .path' <<<"$listing" 2>/dev/null) || stored=""
  if [ -z "$stored" ]; then
    echo "artifact ${artifact_id} is not in the repository listing"
    return 1
  fi
  if jq -en --arg p "$stored" '
      ($p | startswith("/") or contains("\\"))
      or ($p | split("/") | any(. == ".." or . == "."))' >/dev/null; then
    echo "stored path escapes the repository: ${stored}"
    return 1
  fi
}

test_traversal_upload() {
  local path="$1"
  local resp="${WORK_DIR}/traversal-upload.json"
  local status reason

  echo "traversal-test-${RUN_ID}" > "${WORK_DIR}/traversal-file.txt"
  : > "$resp"
  status=$(curl -s -o "$resp" -w '%{http_code}' "${CURL_TIMEOUT_ARGS[@]}" --path-as-is \
    -X PUT \
    -H "$(auth_header)" \
    -H "Content-Type: application/octet-stream" \
    --data-binary "@${WORK_DIR}/traversal-file.txt" \
    "${BASE_URL}/api/v1/repositories/${REPO_KEY}/artifacts/${path}") || true

  case "$status" in
    400)
      pass
      ;;
    2??)
      # Safe only if something in front of the handler normalised the path.
      if reason=$(stored_path_is_contained "$resp"); then
        pass
      else
        fail "traversal upload was accepted (HTTP ${status}): ${reason}" "$(head -c 500 "$resp")"
      fi
      ;;
    *)
      fail "expected 400 for a traversal upload, got HTTP ${status}" "$(head -c 500 "$resp")"
      ;;
  esac
}

begin_test "Reject upload to ../../etc/passwd"
test_traversal_upload "../../etc/passwd"

begin_test "Reject upload to ..%2F..%2Fetc%2Fpasswd"
test_traversal_upload "..%2F..%2Fetc%2Fpasswd"

begin_test "Reject upload to %2e%2e%2f%2e%2e%2f path"
test_traversal_upload "%2e%2e%2f%2e%2e%2fetc%2fpasswd"

begin_test "Reject upload to ..\\..\\etc\\passwd"
test_traversal_upload "..\\..\\etc\\passwd"

begin_test "Reject upload to ....//....//etc/passwd"
test_traversal_upload "....//....//etc/passwd"

# ---------------------------------------------------------------------------
# Download path traversal tests, per route
# ---------------------------------------------------------------------------

# fetch PATH: GET BASE_URL+PATH as admin into download.out; sets FETCH_STATUS.
fetch() {
  : > "${WORK_DIR}/download.out"
  FETCH_STATUS=$(curl -s -o "${WORK_DIR}/download.out" -w '%{http_code}' \
    "${CURL_TIMEOUT_ARGS[@]}" --path-as-is \
    -H "$(auth_header)" \
    "${BASE_URL}$1") || true
}

# assert_download_refused PATH STATUS...
#
# The body is checked before the status, so a canary served under an error
# status is still a failure.
assert_download_refused() {
  local path="$1" expected
  shift
  fetch "$path"
  if grep -qF "$CANARY_BODY" "${WORK_DIR}/download.out"; then
    fail "traversal returned the canary from another repository (HTTP ${FETCH_STATUS})"
    return
  fi
  if grep -qE 'root:[^:]*:0:0:' "${WORK_DIR}/download.out"; then
    fail "traversal returned /etc/passwd content (HTTP ${FETCH_STATUS})"
    return
  fi
  for expected in "$@"; do
    if [ "$FETCH_STATUS" = "$expected" ]; then
      pass
      return
    fi
  done
  fail "expected HTTP $* for a traversal download, got ${FETCH_STATUS}" \
    "$(head -c 500 "${WORK_DIR}/download.out")"
}

DOWNLOAD_VARIANTS=(
  "../../etc/passwd"
  "..%2F..%2Fetc%2Fpasswd"
  "%2e%2e%2f%2e%2e%2fetc%2fpasswd"
  "../${CANARY_REPO}/${CANARY_PATH}"
  "..%2F${CANARY_REPO}%2F${CANARY_PATH}"
  "%2e%2e%2f${CANARY_REPO}%2f${CANARY_PATH}"
)

# test_download_route LABEL PREFIX SUFFIX EXPECTED_CONTENT
#
# PREFIX and SUFFIX surround the repository key. EXPECTED_CONTENT is what the
# positive control must find in the body: file bytes on the routes that serve
# them, the artifact path on the metadata route.
test_download_route() {
  local label="$1" prefix="$2" suffix="$3" expected="$4" variant

  begin_test "${label}: a legitimate file is served (positive control)"
  fetch "${prefix}${REPO_KEY}${suffix}${LEGIT_PATH}"
  if [ "$FETCH_STATUS" = "200" ] && grep -qF "$expected" "${WORK_DIR}/download.out"; then
    pass
  else
    fail "expected HTTP 200 with the legitimate file, got ${FETCH_STATUS}; the traversal results below prove nothing for this route" \
      "$(head -c 500 "${WORK_DIR}/download.out")"
  fi

  for variant in "${DOWNLOAD_VARIANTS[@]}"; do
    begin_test "${label}: reject download from ${variant//${RUN_ID}/RUN_ID}"
    assert_download_refused "${prefix}${REPO_KEY}${suffix}${variant}" 400 404
  done
}

test_download_route "artifact metadata" "/api/v1/repositories/" "/artifacts/" "$LEGIT_PATH"
test_download_route "management download" "/api/v1/repositories/" "/download/" "$LEGIT_BODY"
test_download_route "native /general/" "/general/" "/" "$LEGIT_BODY"

begin_test "Canary is readable at its own path"
fetch "/general/${CANARY_REPO}/${CANARY_PATH}"
if [ "$FETCH_STATUS" = "200" ] && grep -qF "$CANARY_BODY" "${WORK_DIR}/download.out"; then
  pass
else
  fail "the canary is not where the traversal variants point (HTTP ${FETCH_STATUS}); its absence from their responses proves nothing"
fi

begin_test "Reject null byte injection in path"
assert_download_refused \
  "/api/v1/repositories/${REPO_KEY}/artifacts/${LEGIT_PATH}%00../../etc/passwd" 400

end_suite
