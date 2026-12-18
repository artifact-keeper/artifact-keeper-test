#!/usr/bin/env bash
# =============================================================================
# tiers/terraform-remote-module-outage/oracle.sh - terraform init and tofu init
# of public registry modules through a Terraform Remote survive an outage of
# the registry and GitHub once the versions were installed
# =============================================================================
# run.sh has stood up the profiles and exported BASE_URL, ADMIN_PASS, RUN_ID,
# DTF_SLOT, COMMON_SH.
#
# Green: the #7310 PR. Red: upstream main before it (every FIX case; the
# controls pass on both).
# =============================================================================
set -uo pipefail
# common.sh turns on errexit; every probe below is an assignment or a test, so
# a failed client or curl must never end the run before end_suite.
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${RUN_ID:?}"; : "${DTF_SLOT:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"

begin_suite "terraform-remote-module-outage"
auth_admin
setup_workdir

REPO="tf-remote-7310"   # fixed: fixtures/Caddyfile.front names it
HOST="tfr.dtf.local"
TF="ak-dtf${DTF_SLOT}-client-terraform"
TOFU="ak-dtf${DTF_SLOT}-client-tofu"
FRONT="ak-dtf${DTF_SLOT}-caddy-tfr"
EGRESS="ak-dtf${DTF_SLOT}-tf-egress"
LABEL="cloudposse/label/null"
LABEL_V="0.25.0"
LABEL_SHA="488ab91e34a24a86957e397d9f7262ec5925586a"
LOC="/terraform/${REPO}/v1/modules/${LABEL}/${LABEL_V}/archive?archive=tar.gz"
W="$WORK_DIR"

cleanup() {
  docker start "$EGRESS" >/dev/null 2>&1 || true
  api_delete "/api/v1/repositories/${REPO}" >/dev/null 2>&1 || true
}
add_exit_handler "cleanup"

fails=0; detail=""
reset_case() { fails=0; detail=""; }
fail_g() { echo "   !!! GATE-FAIL: $1"; fails=$((fails + 1)); detail="${detail}GATE-FAIL: $1
"; }
note() { echo "   $1"; detail="${detail}$1
"; }
finish_case() { if [ "$fails" -eq 0 ]; then pass; else fail "$1" "$detail"; fi; }

# location of a /download answer: "<status> <X-Terraform-Get>"
download() { # coord version
  local hdr="$W/dl.hdr" st loc
  st=$(curl -s -D "$hdr" -o /dev/null -w '%{http_code}' --max-time 120 \
    "${BASE_URL}/terraform/${REPO}/v1/modules/$1/$2/download" 2>/dev/null) || st="000"
  loc=$(grep -i '^x-terraform-get:' "$hdr" 2>/dev/null | tr -d '\r' | sed 's/^[^:]*:[[:space:]]*//' | head -1) || true
  echo "${st} ${loc}"
}

# roots: label (init + apply, output id) and iam-user (get only: the module
# needs the aws provider, which get does not install)
write_roots() { # container
  docker exec -u root "$1" sh -c "rm -rf /root/lbl /root/sub && mkdir -p /root/lbl /root/sub && cat > /root/lbl/main.tf <<EOT
module \"label\" {
  source    = \"${HOST}/${LABEL}\"
  version   = \"${LABEL_V}\"
  namespace = \"dtf\"
  name      = \"outage\"
}
output \"id\" {
  value = module.label.id
}
EOT
cat > /root/sub/main.tf <<EOT
module \"user\" {
  source  = \"${HOST}/terraform-aws-modules/iam/aws//modules/iam-user\"
  version = \"5.48.0\"
  name    = \"dtf\"
}
EOT"
}

# fresh init + apply of the label root, the output proves the installed code
label_root() { # container binary
  local out rc id
  rc=0
  out="$(docker exec -u root -w /root/lbl "$1" sh -c "rm -rf .terraform .terraform.lock.hcl terraform.tfstate* && timeout 180 $2 init -no-color -input=false" 2>&1)" || rc=$?
  note "$2 init rc ${rc}: $(echo "$out" | grep -v '^$' | tail -6 | tr '\n' ' ')"
  [ "$rc" -eq 0 ] || { fail_g "$2 init failed"; return; }
  id="$(docker exec -u root -w /root/lbl "$1" sh -c "timeout 120 $2 apply -no-color -input=false -auto-approve >/dev/null 2>&1 && $2 output -raw id" 2>&1)" || true
  [ "$id" = "dtf-outage" ] || fail_g "$2 output id '${id}', expected 'dtf-outage'"
}

# fresh terraform get of the registry subdir module
sub_root() {
  local out rc
  rc=0
  out="$(docker exec -u root -w /root/sub "$TF" sh -c 'rm -rf .terraform && timeout 180 terraform get -no-color' 2>&1)" || rc=$?
  note "terraform get rc ${rc}: $(echo "$out" | grep -v '^$' | tail -6 | tr '\n' ' ')"
  [ "$rc" -eq 0 ] || { fail_g "terraform get failed"; return; }
  docker exec -w /root/sub "$TF" sh -c \
    'd=$(sed -n "s/.*\"Key\":\"user\",\"Source\":\"[^\"]*\",\"Version\":\"[^\"]*\",\"Dir\":\"\([^\"]*\)\".*/\1/p" .terraform/modules/modules.json); [ -n "$d" ] && [ -f "$d/main.tf" ] && grep -q aws_iam_user "$d/main.tf"' \
    >/dev/null 2>&1 || fail_g "the installed iam-user module has no main.tf with aws_iam_user"
}

# ---------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------
begin_test "Setup: containers, the egress to the public registry, the Remote and the front's CA"
err=""
for ctr in "$TF" "$TOFU" "$FRONT" "$EGRESS"; do
  [ "$(docker inspect -f '{{.State.Running}}' "$ctr" 2>/dev/null)" = "true" ] || err+="container ${ctr}; "
done
docker exec "$TF" sh -c "wget -q -O /dev/null http://registry.dtf.local/v1/modules/${LABEL}/versions" >/dev/null 2>&1 \
  || err+="registry.terraform.io through tf-egress; "
# the files of the pinned commit, as paths under codeload's top directory
# never fails: an unreadable archive lists nothing (pipefail + errexit)
listing() { { tar tzf "$1" 2>/dev/null || true; } | sed -e 's#/$##' | { grep -v '^$' || true; } | LC_ALL=C sort; }
curl -sfL --max-time 60 -o "$W/golden.tgz" "https://codeload.github.com/cloudposse/terraform-null-label/tar.gz/${LABEL_SHA}" 2>/dev/null || true
GOLDEN=$(listing "$W/golden.tgz" | sed -n 's#^[^/]*/##p' | LC_ALL=C sort) || true
[ "$(echo "$GOLDEN" | grep -cx 'main.tf')" = 1 ] || err+="codeload.github.com from the runner; "
create_repo "$REPO" terraform remote "http://registry.dtf.local" || err+="create ${REPO}; "
ca="$W/caddy-root.crt"; ok_ca=0
for _i in $(seq 1 20); do
  docker cp "${FRONT}:/data/caddy/pki/authorities/local/root.crt" "$ca" >/dev/null 2>&1 && ok_ca=1 && break
  # caddy mints its internal CA on the first TLS handshake it serves.
  docker exec "$TF" sh -c "wget -q -O /dev/null --no-check-certificate https://${HOST}/.well-known/terraform.json" >/dev/null 2>&1 || true
  sleep 1
done
if [ "$ok_ca" = 1 ]; then
  for ctr in "$TF" "$TOFU"; do
    docker cp "$ca" "${ctr}:/usr/local/share/ca-certificates/dtf-caddy-tfr.crt" >/dev/null 2>&1 || err+="CA into ${ctr}; "
    docker exec -u root "$ctr" sh -c 'update-ca-certificates >/dev/null 2>&1 || cat /usr/local/share/ca-certificates/dtf-caddy-tfr.crt >> /etc/ssl/certs/ca-certificates.crt'
    write_roots "$ctr" || err+="roots in ${ctr}; "
  done
else
  err+="caddy-tfr CA; "
fi
if [ -z "$err" ]; then
  pass
else
  infra_fail "setup failed" "$err"
  end_suite
fi

# ---------------------------------------------------------------------------
# Upstream up
# ---------------------------------------------------------------------------
begin_test "FIX #7310: /download answers 204 with the Remote's own /archive?archive=tar.gz for a GitHub-hosted registry module"
read -r ST WARM_LOC <<<"$(download "$LABEL" "$LABEL_V")"
if [ "$ST" = "204" ] && [ "$WARM_LOC" = "$LOC" ]; then
  pass
else
  fail "status=${ST} X-Terraform-Get='${WARM_LOC}' (main hands the client git::https://github.com/cloudposse/terraform-null-label?ref=${LABEL_SHA})"
fi

begin_test "FIX #7310: that /archive serves the pinned commit's files at the archive root (codeload's tarball, top directory stripped)"
st=$(curl -s -o "$W/label.tgz" -w '%{http_code}' --max-time 120 "${BASE_URL}${LOC%%\?*}" 2>/dev/null) || st="000"
got=$(listing "$W/label.tgz") || true
if [ "$st" = "200" ] && [ -n "$got" ] && [ "$got" = "$GOLDEN" ]; then
  pass
else
  fail "status=${st}, $(echo "$got" | wc -l | tr -d ' ') members, codeload has $(echo "$GOLDEN" | wc -l | tr -d ' ') under its top directory" "$(diff <(echo "$GOLDEN") <(echo "$got") | head -20)"
fi

begin_test "CONTROL: warm terraform init + apply, tofu init + apply and terraform get through the Remote"
reset_case
label_root "$TF" terraform
label_root "$TOFU" tofu
sub_root
finish_case "a warm install through the Remote failed"

# ---------------------------------------------------------------------------
# Outage: the backend loses registry.terraform.io and codeload.github.com
# ---------------------------------------------------------------------------
begin_test "CONTROL: with tf-egress stopped, a version never fetched answers /download 5xx"
docker stop "$EGRESS" >/dev/null 2>&1
read -r ST _ <<<"$(download "$LABEL" "0.24.1")"
case "$ST" in
  5*) pass ;;
  *) fail "status=${ST}, the upstream is still reachable, the outage below proves nothing" ;;
esac

begin_test "FIX #7310: during the outage /download of the installed version still answers 204 with the same location"
read -r ST LOC2 <<<"$(download "$LABEL" "$LABEL_V")"
if [ "$ST" = "204" ] && [ "$LOC2" = "$LOC" ]; then
  pass
else
  fail "status=${ST} X-Terraform-Get='${LOC2}' (main asks the registry on every /download: 502)"
fi

begin_test "FIX #7310: during the outage a fresh terraform init + apply succeeds"
reset_case
label_root "$TF" terraform
finish_case "terraform init through the Remote failed during the outage"

begin_test "FIX #7310: during the outage a fresh tofu init + apply succeeds"
reset_case
label_root "$TOFU" tofu
finish_case "tofu init through the Remote failed during the outage"

begin_test "FIX #7310: during the outage a fresh terraform get of a registry subdir module succeeds"
reset_case
sub_root
finish_case "terraform get of iam-user through the Remote failed during the outage"

docker start "$EGRESS" >/dev/null 2>&1 || true
end_suite
