#!/usr/bin/env bash
# =============================================================================
# tiers/promotion-chain-s3-same-bytes/oracle.sh (artifact-keeper#6546)
#   dev -> stage -> prod Docker promotion chain on S3; an owner of the key
#   with other bytes still blocks
# =============================================================================
# run.sh has stood up storage.s3 and exported BASE_URL, DB_CONTAINER,
# ADMIN_USER, ADMIN_PASS, RUN_ID, DTF_SLOT, RELEASE_GATE=1, JUNIT_OUTPUT_DIR,
# COMMON_SH. See the manifest for the gates.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${DB_CONTAINER:?}"; : "${COMMON_SH:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
# common.sh turns on errexit; every probe here is judged by its assertion.
set +e

SUF="$(echo "${RUN_ID##*-}" | tr -cd '0-9' | tail -c 8)$$"
SLOT="${DTF_SLOT:-x}"
IMG="pcsimg"
DEV="pcs-dev-${SLOT}-${SUF}"       # docker staging
STAGE="pcs-stg-${SLOT}-${SUF}"     # docker local (a promotion target, then a source)
PROD="pcs-prd-${SLOT}-${SUF}"      # docker local (single-route hop)
PRODB="pcs-prdb-${SLOT}-${SUF}"    # docker local (bulk-route hop)
PROD2="pcs-prd2-${SLOT}-${SUF}"    # docker local (hop refused by an other-bytes owner)
LEGACY="pcs-leg-${SLOT}-${SUF}"    # docker local: the seeded other-bytes owner
MT='application/vnd.oci.image.manifest.v1+json'

WORK="$(mktemp -d -t dtf-pcs-XXXXXX)"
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
mkrepo() { # KEY TYPE -> http code
  call POST "${BASE_URL}/api/v1/repositories" "$WORK/mk-$1.json" -H 'Content-Type: application/json' \
    -d "{\"key\":\"$1\",\"name\":\"$1\",\"format\":\"docker\",\"repo_type\":\"$2\",\"is_public\":false}"
}
make_image() { # PREFIX: writes PREFIX.cfg PREFIX.l1 PREFIX.l2 PREFIX.man
  head -c 2048 /dev/urandom > "$WORK/$1.l1"
  printf 'pcs layer two %s %s\n' "$1" "$SUF" > "$WORK/$1.l2"
  jq -nc --arg m "$1-$SUF" '{architecture:"amd64",os:"linux",config:{Env:["PCS=\($m)"]},rootfs:{type:"layers",diff_ids:[]}}' | tr -d '\n' > "$WORK/$1.cfg"
  jq -nc --arg cd "$(digest_of "$WORK/$1.cfg")" --argjson cs "$(size_of "$WORK/$1.cfg")" \
    --arg l1 "$(digest_of "$WORK/$1.l1")" --argjson s1 "$(size_of "$WORK/$1.l1")" \
    --arg l2 "$(digest_of "$WORK/$1.l2")" --argjson s2 "$(size_of "$WORK/$1.l2")" \
    '{schemaVersion:2,mediaType:"application/vnd.oci.image.manifest.v1+json",
      config:{mediaType:"application/vnd.oci.image.config.v1+json",digest:$cd,size:$cs},
      layers:[{mediaType:"application/vnd.oci.image.layer.v1.tar",digest:$l1,size:$s1},
              {mediaType:"application/vnd.oci.image.layer.v1.tar",digest:$l2,size:$s2}]}' | tr -d '\n' > "$WORK/$1.man"
}
push_image() { # REPO PREFIX -> "" or diagnostics
  local f="" c p
  for p in cfg l1 l2; do
    c="$(call POST "${BASE_URL}/v2/$1/${IMG}/blobs/uploads/?digest=$(digest_of "$WORK/$2.$p")" /dev/null \
          -H 'Content-Type: application/octet-stream' --data-binary "@$WORK/$2.$p")"
    [ "$c" = "201" ] || f="${f} $2.$p=${c}"
  done
  c="$(call PUT "${BASE_URL}/v2/$1/${IMG}/manifests/1.0" /dev/null -H "Content-Type: ${MT}" --data-binary "@$WORK/$2.man")"
  [ "$c" = "201" ] || f="${f} $2.manifest=${c}"
  echo "$f"
}
man_row() { # REPO -> live artifacts.id of the tag row
  db "SELECT a.id FROM artifacts a JOIN repositories r ON r.id = a.repository_id
      WHERE r.key = '$1' AND a.path = 'v2/${IMG}/manifests/1.0' AND NOT a.is_deleted ORDER BY a.created_at DESC LIMIT 1;"
}
promote() { # SRC ARTIFACT TARGET OUT -> http code
  call POST "${BASE_URL}/api/v1/promotion/repositories/$1/artifacts/$2/promote" "$4" \
    -H 'Content-Type: application/json' -d "{\"target_repository\":\"$3\",\"skip_policy_check\":true}"
}
serves() { # REPO -> "" or diagnostics: manifest by tag and digest = dev's, every blob HEADs 200
  local r="$1" f="" c p
  c="$(call GET "${BASE_URL}/v2/${r}/${IMG}/manifests/1.0" "$WORK/s-$r.man" -H "Accept: ${MT}")"
  if [ "$c" != "200" ]; then f="${f} tag=${c}"; elif [ "$(digest_of "$WORK/s-$r.man")" != "$MAN_D" ]; then f="${f} tag-digest-mismatch"; fi
  c="$(call GET "${BASE_URL}/v2/${r}/${IMG}/manifests/${MAN_D}" /dev/null -H "Accept: ${MT}")"; [ "$c" = "200" ] || f="${f} digest=${c}"
  for p in cfg l1 l2; do
    c="$(call HEAD "${BASE_URL}/v2/${r}/${IMG}/blobs/$(digest_of "$WORK/app.$p")" /dev/null -I)"; [ "$c" = "200" ] || f="${f} ${p}=${c}"
  done
  echo "$f"
}

begin_suite "promotion-chain-s3-same-bytes"
auth_admin
AUTHZ=(-H "Authorization: Bearer ${ADMIN_TOKEN}")

# =============================================================================
begin_test "SETUP: docker repositories on S3, an image in dev and another in the legacy repository"
SF=""
for spec in "$DEV:staging" "$STAGE:local" "$PROD:local" "$PRODB:local" "$PROD2:local" "$LEGACY:local"; do
  c="$(mkrepo "${spec%%:*}" "${spec##*:}")"; case "$c" in 200|201) ;; *) SF="${SF} create ${spec%%:*}=${c}" ;; esac
done
make_image app; make_image leg
MAN_D="$(digest_of "$WORK/app.man")"
SF="${SF}$(push_image "$DEV" app)$(push_image "$LEGACY" leg)"
BACKEND_KIND="$(db "SELECT storage_backend FROM repositories WHERE key = '${DEV}';")"
DEV_KEY="$(db "SELECT a.storage_key FROM artifacts a JOIN repositories r ON r.id = a.repository_id WHERE r.key = '${DEV}' AND a.path = 'v2/${IMG}/manifests/1.0' AND NOT a.is_deleted LIMIT 1;")"
[ "$BACKEND_KIND" = "s3" ] || SF="${SF} dev storage_backend='${BACKEND_KIND}' (want s3)"
[ "$DEV_KEY" = "oci-manifests/${MAN_D}" ] || SF="${SF} dev manifest key='${DEV_KEY}' (want oci-manifests/${MAN_D})"
if [ -n "${SF// /}" ]; then infra_fail "setup failed:${SF}"; end_suite; exit $?; fi
pass

# =============================================================================
C1="$(promote "$DEV" "$(man_row "$DEV")" "$STAGE" "$WORK/hop1.json")"
begin_test "CONTROL: hop one, dev (staging) -> stage (local), answers 200 and stage serves the image"
S="$(serves "$STAGE")"
if [ "$C1" = "200" ] && [ "$(jq -r '.promoted' "$WORK/hop1.json" 2>/dev/null)" = "true" ] && [ -z "${S// /}" ]; then pass; else
  fail "dev -> stage: HTTP ${C1} ($(head -c 300 "$WORK/hop1.json")); stage serves:${S:- ok}"
fi
STAGE_ROW="$(man_row "$STAGE")"
DEV_OWNS="$(db "SELECT count(*) FROM artifacts a JOIN repositories r ON r.id = a.repository_id WHERE r.key = '${DEV}' AND a.storage_key = 'oci-manifests/${MAN_D}';")"

# =============================================================================
C2="$(promote "$STAGE" "${STAGE_ROW:-x}" "$PROD" "$WORK/hop2.json")"
begin_test "FIX #6546: hop two, stage -> prod, answers 200 while dev still owns the key with the same bytes, and prod serves the image"
S="$(serves "$PROD")"
if [ "$DEV_OWNS" -ge 1 ] 2>/dev/null && [ "$C2" = "200" ] && [ "$(jq -r '.promoted' "$WORK/hop2.json" 2>/dev/null)" = "true" ] && [ -z "${S// /}" ]; then pass; else
  fail "stage -> prod: HTTP ${C2} ($(head -c 300 "$WORK/hop2.json")); prod serves:${S:- ok}; dev rows at the key: ${DEV_OWNS:-?} (want >= 1). Pre-#6546 dev was a foreign owner and the hop was 409"
fi

C3="$(call POST "${BASE_URL}/api/v1/promotion/repositories/${STAGE}/promote" "$WORK/hop2b.json" -H 'Content-Type: application/json' \
      -d "{\"target_repository\":\"${PRODB}\",\"skip_policy_check\":true,\"artifact_ids\":[\"${STAGE_ROW:-x}\"]}")"
begin_test "FIX #6546: the bulk route takes the same hop, stage -> prodb, and prodb serves the image"
S="$(serves "$PRODB")"
if [ "$C3" = "200" ] && [ "$(jq -r '.promoted' "$WORK/hop2b.json" 2>/dev/null)" = "1" ] && [ -z "${S// /}" ]; then pass; else
  fail "bulk stage -> prodb: HTTP ${C3} ($(head -c 400 "$WORK/hop2b.json")); prodb serves:${S:- ok}"
fi

# =============================================================================
# Seed an owner of the key with OTHER bytes: the legacy repository's own
# manifest row (its own checksum_sha256) re-pointed at the shared key.
LEG_SHA="$(db "SELECT a.checksum_sha256 FROM artifacts a JOIN repositories r ON r.id = a.repository_id WHERE r.key = '${LEGACY}' AND a.path = 'v2/${IMG}/manifests/1.0' AND NOT a.is_deleted LIMIT 1;")"
db "UPDATE artifacts a SET storage_key = 'oci-manifests/${MAN_D}' FROM repositories r
    WHERE r.id = a.repository_id AND r.key = '${LEGACY}' AND a.path = 'v2/${IMG}/manifests/1.0' AND NOT a.is_deleted;" >/dev/null
LEG_AT_KEY="$(db "SELECT count(*) FROM artifacts a JOIN repositories r ON r.id = a.repository_id WHERE r.key = '${LEGACY}' AND a.storage_key = 'oci-manifests/${MAN_D}' AND a.checksum_sha256 IS DISTINCT FROM '${MAN_D#sha256:}';")"
C4="$(promote "$STAGE" "${STAGE_ROW:-x}" "$PROD2" "$WORK/hop3.json")"
G4="$(call GET "${BASE_URL}/v2/${PROD2}/${IMG}/manifests/1.0" /dev/null -H "Accept: ${MT}")"
begin_test "CONTROL: a third repository holding OTHER bytes at the key still blocks stage -> prod2 with 409, and prod2 does not serve the image"
if [ "$LEG_AT_KEY" != "1" ]; then
  infra_fail "could not seed the other-bytes owner: legacy rows at the key with another sha256=${LEG_AT_KEY:-?} (legacy sha ${LEG_SHA:-?})"
elif [ "$C4" = "409" ] && grep -q "oci-manifests/${MAN_D}" "$WORK/hop3.json" && [ "$G4" != "200" ]; then pass; else
  fail "stage -> prod2 with an other-bytes owner: HTTP ${C4} (want 409 naming the key): $(head -c 300 "$WORK/hop3.json"); prod2 manifest GET ${G4} (want not 200)"
fi

end_suite
