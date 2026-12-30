#!/usr/bin/env bash
# =============================================================================
# tiers/oci-promote-target-tag/oracle.sh (artifact-keeper#7507)
#   a Docker image promoted with `target_tag` is pulled under that tag
# =============================================================================
# run.sh has stood up storage.filesystem and exported BASE_URL, DB_CONTAINER,
# ADMIN_USER, ADMIN_PASS, RUN_ID, DTF_SLOT, JUNIT_OUTPUT_DIR, COMMON_SH. See
# the manifest for the cases.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${DB_CONTAINER:?}"; : "${COMMON_SH:?}"; : "${RUN_ID:?}"
: "${ADMIN_USER:?}"; : "${ADMIN_PASS:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
# common.sh turns on errexit; every probe here is judged by its assertion.
set +e

SUF="$(echo "${RUN_ID##*-}" | tr -cd '0-9' | tail -c 8)$$"
SLOT="${DTF_SLOT:-x}"
NET="ak-dtf${SLOT}-net"
IMG="app"
DEV="ptt-dev-${SLOT}-${SUF}"     # docker staging, the source
REL="ptt-rel-${SLOT}-${SUF}"     # docker local, the release target
GSRC="ptt-gs-${SLOT}-${SUF}"     # generic staging, a file source
GREL="ptt-gr-${SLOT}-${SUF}"     # generic local, its target
ADEV="ptt-ad-${SLOT}-${SUF}"     # docker staging that requires approval
APPROVER_USER="ptt-approver-${SLOT}-${SUF}"
APPROVER_PASS="Ptt_${SUF}_Aa1!"
MT='application/vnd.oci.image.manifest.v1+json'
# The pinned skopeo the nexus tiers use (nexus_lib.sh)
SKOPEO_IMAGE="${SKOPEO_IMAGE:-quay.io/skopeo/stable:v1.22.3-immutable@sha256:c0ee1f4edca5c01cb8d5611124f92f3cc47196ecab68aee5d0f90834e00574d5}"

WORK="$(mktemp -d -t dtf-ptt-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

db() { { docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -tAc "$1" 2>/dev/null || true; } | tr -d '[:space:]'; }
sha_of() { sha256sum "$1" | cut -d' ' -f1; }
size_of() { wc -c < "$1" | tr -d ' '; }
digest_of() { echo "sha256:$(sha_of "$1")"; }
AUTHZ=()
call() { # METHOD URL OUT [curl args] -> http code
  local m="$1" u="$2" o="$3"; shift 3
  local c; c="$(curl -s -o "$o" -w '%{http_code}' "${CURL_TIMEOUT_ARGS[@]}" --path-as-is -X "$m" "${AUTHZ[@]}" "$@" "$u" 2>/dev/null)"
  echo "${c:-000}"
}
mkrepo() { # KEY FORMAT TYPE -> http code
  call POST "${BASE_URL}/api/v1/repositories" "$WORK/mk-$1.json" -H 'Content-Type: application/json' \
    -d "{\"key\":\"$1\",\"name\":\"$1\",\"format\":\"$2\",\"repo_type\":\"$3\",\"is_public\":false}"
}
make_image() { # PREFIX: writes PREFIX.cfg PREFIX.l1 PREFIX.l2 PREFIX.man
  head -c 4096 /dev/urandom > "$WORK/$1.l1"
  printf 'ptt layer two %s %s\n' "$1" "$SUF" > "$WORK/$1.l2"
  jq -nc --arg m "$1-$SUF" '{architecture:"amd64",os:"linux",config:{Env:["PTT=\($m)"]},rootfs:{type:"layers",diff_ids:[]}}' | tr -d '\n' > "$WORK/$1.cfg"
  jq -nc --arg cd "$(digest_of "$WORK/$1.cfg")" --argjson cs "$(size_of "$WORK/$1.cfg")" \
    --arg l1 "$(digest_of "$WORK/$1.l1")" --argjson s1 "$(size_of "$WORK/$1.l1")" \
    --arg l2 "$(digest_of "$WORK/$1.l2")" --argjson s2 "$(size_of "$WORK/$1.l2")" \
    '{schemaVersion:2,mediaType:"application/vnd.oci.image.manifest.v1+json",
      config:{mediaType:"application/vnd.oci.image.config.v1+json",digest:$cd,size:$cs},
      layers:[{mediaType:"application/vnd.oci.image.layer.v1.tar",digest:$l1,size:$s1},
              {mediaType:"application/vnd.oci.image.layer.v1.tar",digest:$l2,size:$s2}]}' | tr -d '\n' > "$WORK/$1.man"
}
push_image() { # REPO PREFIX TAG -> "" or diagnostics
  local f="" c p
  for p in cfg l1 l2; do
    c="$(call POST "${BASE_URL}/v2/$1/${IMG}/blobs/uploads/?digest=$(digest_of "$WORK/$2.$p")" /dev/null \
          -H 'Content-Type: application/octet-stream' --data-binary "@$WORK/$2.$p")"
    [ "$c" = "201" ] || f="${f} $2.$p=${c}"
  done
  c="$(call PUT "${BASE_URL}/v2/$1/${IMG}/manifests/$3" /dev/null -H "Content-Type: ${MT}" --data-binary "@$WORK/$2.man")"
  [ "$c" = "201" ] || f="${f} $2.manifest=${c}"
  echo "$f"
}
row_of() { # REPO PATH -> live artifacts.id
  db "SELECT a.id FROM artifacts a JOIN repositories r ON r.id = a.repository_id
      WHERE r.key = '$1' AND a.path = '$2' AND NOT a.is_deleted ORDER BY a.created_at DESC LIMIT 1;"
}
promote() { # SRC ARTIFACT OUT JSON-EXTRA -> http code
  call POST "${BASE_URL}/api/v1/promotion/repositories/$1/artifacts/$2/promote" "$3" \
    -H 'Content-Type: application/json' -d "{\"skip_policy_check\":true$4}"
}
# A real client copies <repo>/app:<tag> with every blob (skopeo checks each
# digest) and prints the manifest's sha256 last, or nothing when the copy fails
pull_digest() { # REPO TAG LABEL
  docker run --rm --network "$NET" --entrypoint /bin/sh "$SKOPEO_IMAGE" -c \
    "skopeo copy --src-tls-verify=false --src-creds '${ADMIN_USER}:${ADMIN_PASS}' \
       docker://backend:8080/$1/${IMG}:$2 dir:/tmp/img >/dev/null && echo FILES=\$(ls /tmp/img | wc -l) && sha256sum /tmp/img/manifest.json" \
    > "$WORK/pull-$3.log" 2>&1
  tail -1 "$WORK/pull-$3.log" | awk 'NF == 2 && length($1) == 64 { print "sha256:" $1 }'
}
pulled_files() { sed -n 's/^FILES=//p' "$WORK/pull-$1.log" | tr -cd '0-9'; }

begin_suite "oci-promote-target-tag (#7507)"
auth_admin
AUTHZ=(-H "Authorization: Bearer ${ADMIN_TOKEN}")

# =============================================================================
begin_test "SETUP: a dev (staging) and a release (local) docker repository, two images in dev"
SF=""
for spec in "$DEV:docker:staging" "$REL:docker:local" "$GSRC:generic:staging" "$GREL:generic:local" "$ADEV:docker:staging"; do
  IFS=: read -r k f t <<< "$spec"
  c="$(mkrepo "$k" "$f" "$t")"; case "$c" in 200|201) ;; *) SF="${SF} create ${k}=${c}" ;; esac
done
make_image one; make_image two; make_image three; make_image four
ONE_D="$(digest_of "$WORK/one.man")"; TWO_D="$(digest_of "$WORK/two.man")"; THREE_D="$(digest_of "$WORK/three.man")"
FOUR_D="$(digest_of "$WORK/four.man")"
SF="${SF}$(push_image "$DEV" one 0.11.2.dev3)$(push_image "$DEV" two 0.11.3.dev1)$(push_image "$DEV" three 0.12.0.dev1)"
SF="${SF}$(push_image "$ADEV" four 2.0.0.rc1)"
FOUR_ROW="$(row_of "$ADEV" "v2/${IMG}/manifests/2.0.0.rc1")"
db "UPDATE repositories SET require_approval = true WHERE key = '${ADEV}';" >/dev/null
[ "$(db "SELECT require_approval FROM repositories WHERE key = '${ADEV}';")" = "t" ] || SF="${SF} require_approval not set on ${ADEV}"
# The approver is a second admin (a requester cannot approve their own
# request), granted the docker pair as in the promotion-peer-delivery tier
APPROVER_ID="$(create_dedicated_admin "$APPROVER_USER" "$APPROVER_PASS")" || APPROVER_ID=""
APPROVER_TOKEN=""
[ -n "$APPROVER_ID" ] && APPROVER_TOKEN="$(login_as "$APPROVER_USER" "$APPROVER_PASS")"
[ -n "$APPROVER_TOKEN" ] || SF="${SF} could not create the approver admin"
for k in "$ADEV" "$REL"; do
  rid="$(jq -r '.id // empty' "$WORK/mk-$k.json" 2>/dev/null)"
  c="$(call POST "${BASE_URL}/api/v1/permissions" /dev/null -H 'Content-Type: application/json' \
        -d "{\"principal_type\":\"user\",\"principal_id\":\"${APPROVER_ID:-x}\",\"target_type\":\"repository\",\"target_id\":\"${rid:-x}\",\"actions\":[\"read\",\"write\"]}")"
  case "$c" in 2??) ;; *) SF="${SF} grant approver ${k}=${c}" ;; esac
done
ONE_ROW="$(row_of "$DEV" "v2/${IMG}/manifests/0.11.2.dev3")"
TWO_ROW="$(row_of "$DEV" "v2/${IMG}/manifests/0.11.3.dev1")"
THREE_ROW="$(row_of "$DEV" "v2/${IMG}/manifests/0.12.0.dev1")"
printf 'release notes %s\n' "$SUF" > "$WORK/notes.txt"
c="$(call PUT "${BASE_URL}/api/v1/repositories/${GSRC}/artifacts/notes/notes.txt" /dev/null --data-binary "@$WORK/notes.txt")"
case "$c" in 200|201) ;; *) SF="${SF} generic upload=${c}" ;; esac
FILE_ROW="$(row_of "$GSRC" "notes/notes.txt")"
[ -n "$ONE_ROW" ] && [ -n "$TWO_ROW" ] && [ -n "$THREE_ROW" ] && [ -n "$FILE_ROW" ] && [ -n "$FOUR_ROW" ] || SF="${SF} rows one=${ONE_ROW:-?} two=${TWO_ROW:-?} three=${THREE_ROW:-?} file=${FILE_ROW:-?} four=${FOUR_ROW:-?}"
docker image inspect "$SKOPEO_IMAGE" >/dev/null 2>&1 || docker pull -q "$SKOPEO_IMAGE" >/dev/null 2>&1 || SF="${SF} skopeo image unavailable"
if [ -n "${SF// /}" ]; then infra_fail "setup failed:${SF}"; end_suite; exit $?; fi
pass

# =============================================================================
C1="$(promote "$DEV" "$ONE_ROW" "$WORK/p1.json" ",\"target_repository\":\"${REL}\",\"target_tag\":\"0.11.2\"")"
GOT1="$(pull_digest "$REL" 0.11.2 rel-new)"
G_OLD="$(call GET "${BASE_URL}/v2/${REL}/${IMG}/manifests/0.11.2.dev3" /dev/null -H "Accept: ${MT}")"
begin_test "FIX #7507: promoted with target_tag 0.11.2, a real client copies ${REL}/app:0.11.2 with every blob and gets the dev image's digest, and the release repository has no 0.11.2.dev3"
if [ "$C1" = "200" ] && [ "$(jq -r '.promoted' "$WORK/p1.json" 2>/dev/null)" = "true" ] \
   && [ "$GOT1" = "$ONE_D" ] && [ "$(pulled_files rel-new)" -ge 4 ] 2>/dev/null && [ "$G_OLD" = "404" ]; then pass; else
  fail "promote HTTP ${C1} ($(head -c 300 "$WORK/p1.json")); skopeo ${REL}/app:0.11.2 digest '${GOT1}' (want ${ONE_D}): $(tail -c 300 "$WORK/pull-rel-new.log"); GET 0.11.2.dev3 ${G_OLD} (want 404). Main ignores target_tag and keeps the source tag"
fi

# =============================================================================
H1="$(call GET "${BASE_URL}/api/v1/promotion/repositories/${REL}/promotion-history" "$WORK/h1.json")"
begin_test "FIX #7507: the release repository's promotion history names source tag 0.11.2.dev3 and target tag 0.11.2"
HT="$(jq -r '[.items[] | select(.target_tag == "0.11.2" and .source_tag == "0.11.2.dev3")] | length' "$WORK/h1.json" 2>/dev/null)"
if [ "$H1" = "200" ] && [ "$HT" = "1" ]; then pass; else
  fail "history HTTP ${H1}, entries with both tags: ${HT:-?} (want 1): $(head -c 400 "$WORK/h1.json")"
fi

# =============================================================================
C2="$(promote "$DEV" "$ONE_ROW" "$WORK/p2.json" ",\"target_repository\":\"${REL}\",\"target_tag\":\"0.11.2\"")"
C3="$(promote "$DEV" "$TWO_ROW" "$WORK/p3.json" ",\"target_repository\":\"${REL}\",\"target_tag\":\"0.11.2\"")"
GOT3="$(call GET "${BASE_URL}/v2/${REL}/${IMG}/manifests/0.11.2" "$WORK/after.man" -H "Accept: ${MT}")"
begin_test "FIX #7507: the same promotion again is a 200 no-op, the other image under the taken 0.11.2 answers 409, and 0.11.2 still serves the first image"
if [ "$C2" = "200" ] && [ "$(jq -r '.promoted' "$WORK/p2.json" 2>/dev/null)" = "true" ] && [ "$C3" = "409" ] \
   && [ "$GOT3" = "200" ] && [ "$(digest_of "$WORK/after.man")" = "$ONE_D" ]; then pass; else
  fail "again HTTP ${C2} ($(head -c 200 "$WORK/p2.json")); other image HTTP ${C3} (want 409): $(head -c 200 "$WORK/p3.json"); 0.11.2 GET ${GOT3}, digest $(digest_of "$WORK/after.man" 2>/dev/null) (want ${ONE_D}, not ${TWO_D})"
fi

# =============================================================================
C4="$(promote "$DEV" "$TWO_ROW" "$WORK/p4.json" ",\"target_repository\":\"${REL}\",\"target_tag\":\"-bad\"")"
C5="$(promote "$GSRC" "$FILE_ROW" "$WORK/p5.json" ",\"target_repository\":\"${GREL}\",\"target_tag\":\"1.0\"")"
GREL_ROWS="$(db "SELECT count(*) FROM artifacts a JOIN repositories r ON r.id = a.repository_id WHERE r.key = '${GREL}' AND NOT a.is_deleted;")"
G_BAD="$(call GET "${BASE_URL}/v2/${REL}/${IMG}/manifests/0.11.3.dev1" /dev/null -H "Accept: ${MT}")"
begin_test "FIX #7507: target_tag -bad answers 400, target_tag on a generic file answers 400, and neither reaches its target"
if [ "$C4" = "400" ] && [ "$C5" = "400" ] && [ "$GREL_ROWS" = "0" ] && [ "$G_BAD" = "404" ]; then pass; else
  fail "bad tag HTTP ${C4} (want 400): $(head -c 200 "$WORK/p4.json"); file HTTP ${C5} (want 400): $(head -c 200 "$WORK/p5.json"); generic target rows ${GREL_ROWS:-?} (want 0); release 0.11.3.dev1 GET ${G_BAD} (want 404)"
fi

# =============================================================================
C6="$(promote "$DEV" "$THREE_ROW" "$WORK/p6.json" ",\"target_repository\":\"${REL}\"")"
GOT6="$(pull_digest "$REL" 0.12.0.dev1 rel-keep)"
begin_test "CONTROL: promoted without target_tag, the image keeps its tag and a real client copies it"
if [ "$C6" = "200" ] && [ "$(jq -r '.promoted' "$WORK/p6.json" 2>/dev/null)" = "true" ] && [ "$GOT6" = "$THREE_D" ]; then pass; else
  fail "promote HTTP ${C6} ($(head -c 300 "$WORK/p6.json")); skopeo digest '${GOT6}' (want ${THREE_D}): $(tail -c 300 "$WORK/pull-rel-keep.log")"
fi

# =============================================================================
C7="$(promote "$ADEV" "$FOUR_ROW" "$WORK/p7.json" ",\"target_repository\":\"${REL}\",\"target_tag\":\"2.0.0\"")"
C8="$(call POST "${BASE_URL}/api/v1/approval/request" "$WORK/a8.json" -H 'Content-Type: application/json' \
  -d "{\"source_repository\":\"${ADEV}\",\"target_repository\":\"${REL}\",\"artifact_id\":\"${FOUR_ROW}\",\"skip_policy_check\":true,\"target_tag\":\"2.0.0\"}")"
AP_ID="$(jq -r '.id // empty' "$WORK/a8.json" 2>/dev/null)"
C9="$(curl -s -o "$WORK/a9.json" -w '%{http_code}' "${CURL_TIMEOUT_ARGS[@]}" -X POST -H "Authorization: Bearer ${APPROVER_TOKEN}" \
  -H 'Content-Type: application/json' -d '{"notes":"dtf oci-promote-target-tag","skip_policy_check":true}' \
  "${BASE_URL}/api/v1/approval/${AP_ID:-x}/approve" 2>/dev/null)"
GOT9="$(pull_digest "$REL" 2.0.0 rel-approved)"
G_RC="$(call GET "${BASE_URL}/v2/${REL}/${IMG}/manifests/2.0.0.rc1" /dev/null -H "Accept: ${MT}")"
begin_test "FIX #7507: on a source that requires approval, promote answers 409, the request carries target_tag 2.0.0, approving it lands the image as ${REL}/app:2.0.0 for a real client, and no 2.0.0.rc1"
if [ "$C7" = "409" ] && [ "$C8" = "201" ] && [ "$(jq -r '.target_tag' "$WORK/a8.json" 2>/dev/null)" = "2.0.0" ] \
   && [ "$C9" = "200" ] && [ "$(jq -r '.target_tag' "$WORK/a9.json" 2>/dev/null)" = "2.0.0" ] \
   && [ "$GOT9" = "$FOUR_D" ] && [ "$G_RC" = "404" ]; then pass; else
  fail "promote HTTP ${C7} (want 409): $(head -c 200 "$WORK/p7.json"); request HTTP ${C8}: $(head -c 300 "$WORK/a8.json"); approve HTTP ${C9}: $(head -c 300 "$WORK/a9.json"); skopeo ${REL}/app:2.0.0 digest '${GOT9}' (want ${FOUR_D}): $(tail -c 200 "$WORK/pull-rel-approved.log"); GET 2.0.0.rc1 ${G_RC} (want 404). Main ignores target_tag on the request and approves under the source tag"
fi

cleanup_dedicated_admin "${APPROVER_ID:-}" >/dev/null 2>&1
end_suite
