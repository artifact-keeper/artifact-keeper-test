#!/usr/bin/env bash
# =============================================================================
# tiers/promotion-peer-delivery/oracle.sh (artifact-keeper#6549)
#   a promoted copy reaches the target repository's push peer without a
#   schedule: an OCI image with its blobs (single promote), generic files
#   (bulk promote and an approved request)
# See the manifest for THE PEER and the gates.
#
# run.sh exported BASE_URL (instance A), DB_CONTAINER (A's postgres),
# ADMIN_USER, ADMIN_PASS, RUN_ID, DTF_SLOT, TRIVY_PORT (instance B's published
# HTTP port), RELEASE_GATE=1, COMMON_SH.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${DB_CONTAINER:?}"; : "${COMMON_SH:?}"; : "${DTF_SLOT:?}"
: "${TRIVY_PORT:?}"; : "${ADMIN_PASS:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
# common.sh turns on errexit; every probe here records its outcome instead.
set +e

SLOT="${DTF_SLOT}"
SUF="$(echo "${RUN_ID##*-}" | tr -cd '0-9' | tail -c 8)$$"
A="${BASE_URL}"
B="http://127.0.0.1:${TRIVY_PORT}"
AUTH="${ADMIN_USER:-admin}:${ADMIN_PASS}"
OSTG="ppd-ostg-${SLOT}-${SUF}"   # docker staging on A
OREL="ppd-orel-${SLOT}-${SUF}"   # docker local on A, push-subscribed; also on B
GSTG="ppd-gstg-${SLOT}-${SUF}"   # generic staging on A
GREL="ppd-grel-${SLOT}-${SUF}"   # generic local on A, push-subscribed; also on B
IMG="ppdimg"
APPROVER_USER="ppd-approver-${SLOT}-${SUF}"
APPROVER_PASS="Ppd_${SUF}_Aa1!"
setup_workdir
W="$WORK_DIR"
DELIVERY_SECS=120

FAILS=0
DETAIL=""
fail_g(){ echo "   !!! GATE-FAIL: $1"; FAILS=$((FAILS+1)); DETAIL="${DETAIL}GATE-FAIL: $1
"; }
reset_case(){ FAILS=0; DETAIL=""; CASE_END=$(( $(date +%s) + DELIVERY_SECS )); }
finish_case(){ if [ "$FAILS" -eq 0 ]; then pass; else fail "$1" "$DETAIL"; fi; }

# --- helpers -----------------------------------------------------------------
psql_a() { docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -Atc "$1" 2>/dev/null || true; }
code() { curl -s -o "$W/last" -w '%{http_code}' --max-time 60 "$@" 2>/dev/null || echo 000; }
sha_of() { sha256sum "$1" | cut -d' ' -f1; }
size_of() { wc -c < "$1" | tr -d ' '; }
digest_of() { echo "sha256:$(sha_of "$1")"; }

repo_create() { # base key format type [public] -> id
  local body
  body="$(jq -nc --arg k "$2" --arg f "$3" --arg t "$4" --argjson p "${5:-false}" '{key:$k,name:$k,format:$f,repo_type:$t,is_public:$p}')"
  curl -s --max-time 60 -u "$AUTH" -X POST -H 'Content-Type: application/json' \
    -d "$body" "$1/api/v1/repositories" 2>/dev/null | jq -r '.id // empty' 2>/dev/null || true
}
push_blob() { # file -> HTTP code (monolithic POST with ?digest=) into OSTG
  code -u "$AUTH" -X POST -H 'Content-Type: application/octet-stream' --data-binary "@$1" \
    "${A}/v2/${OSTG}/${IMG}/blobs/uploads/?digest=$(digest_of "$1")"
}
gen_put() { # repo path file -> HTTP code
  code -u "$AUTH" -X PUT -H 'Content-Type: application/octet-stream' --data-binary "@$3" \
    "${A}/api/v1/repositories/$1/artifacts/$2"
}
art_id() { # repo path -> live artifact id on A
  psql_a "SELECT a.id FROM artifacts a JOIN repositories r ON r.id = a.repository_id
          WHERE r.key = '$1' AND a.path = '$2' AND NOT a.is_deleted ORDER BY a.created_at DESC LIMIT 1"
}
# get_b PATH: "<http>:<sha256 of the body>" of B's answer
get_b() {
  local c
  c="$(curl -s -o "$W/getb" -w '%{http_code}' --max-time 60 -u "$AUTH" \
    -H 'Accept: application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.v2+json' \
    "${B}$1" 2>/dev/null || echo 000)"
  if [ "$c" = "200" ]; then echo "${c}:$(sha_of "$W/getb")"; else echo "${c}:-"; fi
}
await_b() { # path want: polls until the case deadline CASE_END
  local end="$CASE_END"
  while [ "$(get_b "$1")" != "$2" ] && [ "$(date +%s)" -lt "$end" ]; do sleep 3; done
  [ "$(get_b "$1")" = "$2" ]
}
# check_b LABEL PATH FILE: wait (to the case deadline) for B to serve FILE's
# bytes at PATH. Every case gets DELIVERY_SECS from its reset_case, shared by
# its checks, so a red case costs DELIVERY_SECS once, not once per object.
check_b() {
  local want; want="200:$(sha_of "$3")"
  if ! await_b "$2" "$want"; then
    fail_g "$1 not on B within ${DELIVERY_SECS}s: GET ${2} -> $(get_b "$2") (want ${want})"
  fi
}
push_rows() { # artifact-id -> push sync_tasks rows for the peer on A
  psql_a "SELECT count(*) || ' (' || coalesce(string_agg(status::text, ','), '') || ')' FROM sync_tasks
          WHERE peer_instance_id = '${PEER_ID}' AND artifact_id = '${1:-00000000-0000-0000-0000-000000000000}'"
}

begin_suite "promotion-peer-delivery"
auth_admin

# =============================================================================
# SETUP
# =============================================================================
begin_test "SETUP: instance B is up, staging and release repositories on A, release repositories on B, B a push peer of the A releases"
SETUP_ERR=""
curl -sf --max-time 10 "${B}/health" >/dev/null 2>&1 || SETUP_ERR="instance B not healthy at ${B};"
declare -A RID=()
# The generic pair is public on A. The approver is a second admin, and the
# approval route checks the approver's tenant access to source and target
# (#3331); since GHSA-gj2p-hv3v-g2cr a public target takes a grant too, so the
# approver is granted the pair once it exists (below).
for spec in "$OSTG:docker:staging:false" "$OREL:docker:local:false" "$GSTG:generic:staging:true" "$GREL:generic:local:true"; do
  IFS=: read -r k f t pub <<<"$spec"
  RID[$k]="$(repo_create "$A" "$k" "$f" "$t" "$pub")"
  [ -n "${RID[$k]}" ] || SETUP_ERR="${SETUP_ERR} create ${k} on A failed;"
done
for spec in "$OREL:docker" "$GREL:generic"; do
  [ -n "$(repo_create "$B" "${spec%%:*}" "${spec##*:}" local)" ] || SETUP_ERR="${SETUP_ERR} create ${spec%%:*} on B failed;"
done
B_KEY="$(curl -s --max-time 30 -u "$AUTH" -X POST -H 'Content-Type: application/json' \
  -d "{\"name\":\"ppd-peer-a-${SUF}\",\"scopes\":[\"*\"]}" "${B}/api/v1/auth/tokens" 2>/dev/null | jq -r '.token // empty' 2>/dev/null)"
[ -n "$B_KEY" ] || SETUP_ERR="${SETUP_ERR} could not mint an API key on B;"
PEER_ID="$(curl -s --max-time 60 -u "$AUTH" -X POST -H 'Content-Type: application/json' \
  -d "$(jq -nc --arg n "ppd-peer-b-${SLOT}-${SUF}" --arg k "$B_KEY" '{name:$n,endpoint_url:"http://peer-backend:8080",api_key:$k}')" \
  "${A}/api/v1/peers" 2>/dev/null | jq -r '.id // empty' 2>/dev/null)"
if [ -z "$PEER_ID" ]; then
  SETUP_ERR="${SETUP_ERR} peer registration on A failed;"
else
  psql_a "UPDATE peer_instances SET status = 'online', last_heartbeat_at = NOW(), backoff_until = NULL WHERE id = '${PEER_ID}'" >/dev/null
  for k in "$OREL" "$GREL"; do
    c="$(code -u "$AUTH" -X POST -H 'Content-Type: application/json' \
      -d "{\"repository_id\":\"${RID[$k]:-x}\",\"sync_enabled\":true,\"replication_mode\":\"push\"}" \
      "${A}/api/v1/peers/${PEER_ID}/repositories")"
    [ "$c" = "200" ] || SETUP_ERR="${SETUP_ERR} subscribe ${k} -> ${c};"
  done
fi

# Fixtures on A: an OCI image in docker staging, three generic files in
# generic staging.
head -c 3072 /dev/urandom > "$W/l1"
printf 'ppd layer two %s\n' "$SUF" > "$W/l2"
jq -nc --arg m "$SUF" '{architecture:"amd64",os:"linux",config:{Env:["PPD=\($m)"]},rootfs:{type:"layers",diff_ids:[]}}' | tr -d '\n' > "$W/cfg"
jq -nc --arg cd "$(digest_of "$W/cfg")" --argjson cs "$(size_of "$W/cfg")" \
  --arg l1 "$(digest_of "$W/l1")" --argjson s1 "$(size_of "$W/l1")" \
  --arg l2 "$(digest_of "$W/l2")" --argjson s2 "$(size_of "$W/l2")" \
  '{schemaVersion:2,mediaType:"application/vnd.oci.image.manifest.v1+json",
    config:{mediaType:"application/vnd.oci.image.config.v1+json",digest:$cd,size:$cs},
    layers:[{mediaType:"application/vnd.oci.image.layer.v1.tar",digest:$l1,size:$s1},
            {mediaType:"application/vnd.oci.image.layer.v1.tar",digest:$l2,size:$s2}]}' | tr -d '\n' > "$W/man"
MAN_D="$(digest_of "$W/man")"
for f in cfg l1 l2; do
  c="$(push_blob "$W/$f")"; [ "$c" = "201" ] || SETUP_ERR="${SETUP_ERR} blob ${f} -> ${c};"
done
c="$(code -u "$AUTH" -X PUT -H 'Content-Type: application/vnd.oci.image.manifest.v1+json' --data-binary "@$W/man" \
  "${A}/v2/${OSTG}/${IMG}/manifests/1.0")"
[ "$c" = "201" ] || SETUP_ERR="${SETUP_ERR} manifest PUT -> ${c};"
for n in bulk-a bulk-b appr direct; do printf 'ppd %s %s %s\n' "$n" "$SUF" "$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')" > "$W/$n.bin"; done
for n in bulk-a bulk-b appr; do
  c="$(gen_put "$GSTG" "ppd/${n}.bin" "$W/$n.bin")"; case "$c" in 200|201) ;; *) SETUP_ERR="${SETUP_ERR} upload ${n} -> ${c};" ;; esac
done
MAN_SRC="$(art_id "$OSTG" "v2/${IMG}/manifests/1.0")"
[ -n "$MAN_SRC" ] || SETUP_ERR="${SETUP_ERR} no staging manifest row;"
APPROVER_ID="$(create_dedicated_admin "$APPROVER_USER" "$APPROVER_PASS")" || APPROVER_ID=""
APPROVER_TOKEN=""
[ -n "$APPROVER_ID" ] && APPROVER_TOKEN="$(login_as "$APPROVER_USER" "$APPROVER_PASS")"
[ -n "$APPROVER_TOKEN" ] || SETUP_ERR="${SETUP_ERR} could not create the approver admin;"
# A target takes a grant even when public (GHSA-gj2p-hv3v-g2cr), so the
# approver, who performs the approved promotion, is granted the generic pair.
if [ -n "$APPROVER_ID" ]; then
  for k in "$GSTG" "$GREL"; do
    c="$(code -u "$AUTH" -X POST -H 'Content-Type: application/json' \
      -d "{\"principal_type\":\"user\",\"principal_id\":\"${APPROVER_ID}\",\"target_type\":\"repository\",\"target_id\":\"${RID[$k]:-x}\",\"actions\":[\"read\",\"write\"]}" \
      "${A}/api/v1/permissions")"
    case "$c" in 2??) ;; *) SETUP_ERR="${SETUP_ERR} grant approver ${k} -> ${c};" ;; esac
  done
fi
if [ -n "$SETUP_ERR" ]; then infra_fail "setup could not complete: ${SETUP_ERR}"; end_suite; exit $?; fi
echo "-- peer ${PEER_ID}; manifest ${MAN_D}"
pass

# =============================================================================
reset_case
begin_test "CONTROL: the release subscriptions carry no schedule, and a file uploaded straight into the subscribed generic release reaches B"
SCHED="$(psql_a "SELECT count(*) FROM peer_repo_subscriptions WHERE peer_instance_id = '${PEER_ID}' AND replication_schedule IS NOT NULL")"
[ "$SCHED" = "0" ] || fail_g "subscriptions with a schedule: ${SCHED:-?} (want 0)"
c="$(gen_put "$GREL" "ppd/direct.bin" "$W/direct.bin")"
case "$c" in 200|201) ;; *) fail_g "direct upload -> ${c}" ;; esac
check_b "the direct upload" "/api/v1/repositories/${GREL}/download/ppd/direct.bin" "$W/direct.bin"
finish_case "the peer path does not deliver an upload"

# =============================================================================
# The three promotions, then the deliveries (B gets DELIVERY_SECS for each).
P1="$(code -u "$AUTH" -X POST -H 'Content-Type: application/json' -d "{\"target_repository\":\"${OREL}\",\"skip_policy_check\":true}" \
  "${A}/api/v1/promotion/repositories/${OSTG}/artifacts/${MAN_SRC}/promote")"; cp "$W/last" "$W/p1.json"
P2="$(code -u "$AUTH" -X POST -H 'Content-Type: application/json' \
  -d "{\"target_repository\":\"${GREL}\",\"skip_policy_check\":true,\"artifact_ids\":[\"$(art_id "$GSTG" ppd/bulk-a.bin)\",\"$(art_id "$GSTG" ppd/bulk-b.bin)\"]}" \
  "${A}/api/v1/promotion/repositories/${GSTG}/promote")"; cp "$W/last" "$W/p2.json"
AP_ID="$(curl -s --max-time 60 -u "$AUTH" -X POST -H 'Content-Type: application/json' \
  -d "{\"source_repository\":\"${GSTG}\",\"target_repository\":\"${GREL}\",\"artifact_id\":\"$(art_id "$GSTG" ppd/appr.bin)\",\"skip_policy_check\":true}" \
  "${A}/api/v1/approval/request" 2>/dev/null | jq -r '.id // empty' 2>/dev/null)"
P3="$(code -H "Authorization: Bearer ${APPROVER_TOKEN}" -X POST -H 'Content-Type: application/json' \
  -d '{"notes":"dtf promotion-peer-delivery","skip_policy_check":true}' "${A}/api/v1/approval/${AP_ID:-x}/approve")"; cp "$W/last" "$W/p3.json"

reset_case
begin_test "FIX #6549: an OCI image promoted into the subscribed docker release reaches B: manifest by tag and digest, config and both layers"
{ [ "$P1" = "200" ] && [ "$(jq -r '.promoted' "$W/p1.json" 2>/dev/null)" = "true" ]; } || fail_g "promote -> ${P1}: $(head -c 300 "$W/p1.json")"
check_b "the manifest by tag" "/v2/${OREL}/${IMG}/manifests/1.0" "$W/man"
check_b "the manifest by digest" "/v2/${OREL}/${IMG}/manifests/${MAN_D}" "$W/man"
for f in cfg l1 l2; do check_b "blob ${f}" "/v2/${OREL}/${IMG}/blobs/$(digest_of "$W/$f")" "$W/$f"; done
[ "$FAILS" -eq 0 ] || DETAIL="${DETAIL}push rows on A for the promoted manifest: $(push_rows "$(art_id "$OREL" "v2/${IMG}/manifests/1.0")")
"
finish_case "the promoted image did not reach the peer"

reset_case
begin_test "FIX #6549: two generic files promoted in one bulk call reach B with their bytes"
{ [ "$P2" = "200" ] && [ "$(jq -r '.promoted' "$W/p2.json" 2>/dev/null)" = "2" ]; } || fail_g "bulk promote -> ${P2}: $(head -c 300 "$W/p2.json")"
check_b "bulk-a" "/api/v1/repositories/${GREL}/download/ppd/bulk-a.bin" "$W/bulk-a.bin"
check_b "bulk-b" "/api/v1/repositories/${GREL}/download/ppd/bulk-b.bin" "$W/bulk-b.bin"
finish_case "the bulk-promoted files did not reach the peer"

reset_case
begin_test "FIX #6549: a file promoted through an approved request reaches B with its bytes"
{ [ -n "$AP_ID" ] && [ "${P3:0:1}" = "2" ]; } || fail_g "approval request id='${AP_ID}', approve -> ${P3}: $(head -c 300 "$W/p3.json")"
check_b "the approved file" "/api/v1/repositories/${GREL}/download/ppd/appr.bin" "$W/appr.bin"
finish_case "the approved promotion did not reach the peer"

end_suite
