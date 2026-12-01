#!/usr/bin/env bash
# =============================================================================
# tiers/conda-client-acceptance/oracle.sh: pixi and classic conda install a
# 50-package subset of the generated scale channel and link every marker
# (artifact-keeper#4187 acceptance)
# =============================================================================
# run.sh has stood up storage.filesystem and exported BASE_URL, DB_CONTAINER,
# COMMON_SH, DTF_DIR, DTF_SLOT, RUN_ID. See the manifest for the design.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${DTF_DIR:?}"; : "${DTF_SLOT:?}"
# shellcheck source=/dev/null
source "$COMMON_SH"
# common.sh turns on errexit; this oracle checks every status itself.
set +e

require_cmd jq

GEN="${DTF_DIR}/fixtures/conda/gen-channel.sh"
UPLOAD="${DTF_DIR}/fixtures/conda/upload-channel.sh"
NET="ak-dtf${DTF_SLOT}-net"
PIXI_IMAGE="${ACCEPT_PIXI_IMAGE:-ghcr.io/prefix-dev/pixi:0.81.0}"
CONDA_IMAGE="${ACCEPT_CONDA_IMAGE:-condaforge/miniforge3:25.11.0-1}"
export CONDA_FIXTURE_CACHE="${CONDA_FIXTURE_CACHE:-$(dtf_work_parent)/conda-fixtures}"

SUF="$(printf '%s' "${RUN_ID}" | tr -cd '[:alnum:]' | tail -c 8)"
H="ca-h-${SUF}"
CHAN="http://backend:8080/conda/${H}"
dtf_mktemp_dir W dtf-conda-accept
CH="$W/channel"

areq() { # <label> <method> <path> [curl args...] -> $W/<label>.{body,code}
  local l="$1" m="$2" p="$3"; shift 3
  curl -s --max-time 120 -X "$m" -H "$(auth_header)" -o "$W/$l.body" -w '%{http_code}' "$@" "${BASE_URL}$p" \
    > "$W/$l.code" 2>/dev/null || echo 000 > "$W/$l.code"
}
code_of() { cat "$W/$1.code" 2>/dev/null || echo 000; }
body_of() { head -c 300 "$W/$1.body" 2>/dev/null | tr -d '\0'; }
# client <label> <image> <script>: run <script> with sh in a fresh client
# container (cold cache, prefix under /tmp), /w the work dir; the script
# prints RC=<install exit status>, then the linked marker count last. Output in $W/<label>.log.
client() {
  docker run --rm --network "$NET" --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -e CONDA_PKGS_DIRS=/tmp/pkgs -e CONDA_NUMBER_CHANNEL_NOTICES=0 -e PIXI_CACHE_DIR=/tmp/cache \
    -v "$W:/w:ro" --entrypoint /bin/sh "$2" -c "$3" > "$W/$1.log" 2>&1
  # The install's own exit status, printed by the script as RC=<n>.
  grep -o '^RC=[0-9]*' "$W/$1.log" | tail -1 | cut -d= -f2
}
linked_of() { tail -1 "$W/$1.log" | tr -cd '0-9'; }

begin_suite "conda-client-acceptance (#4187)"

begin_test "setup: generate the 3,000-name channel, upload a closed 50-name subset to a hosted repository"
SETUP_ERR=""
auth_admin
bash "$GEN" --names 3000 --versions 5 --builds 2 --subdirs linux-64,noarch \
  --deps-per-package 3 --seed 4187 --locks 1000,2000,3000 --out "$CH" >/dev/null 2>"$W/gen.err" \
  || SETUP_ERR+=" generator: $(tail -c 200 "$W/gen.err");"
areq create POST /api/v1/repositories -H 'Content-Type: application/json' \
  -d "{\"key\":\"${H}\",\"name\":\"${H}\",\"format\":\"conda\",\"repo_type\":\"local\",\"is_public\":true}"
case "$(code_of create)" in 200|201) ;; *) SETUP_ERR+=" create: HTTP $(code_of create) $(body_of create);" ;; esac
bash "$GEN" locks --channel "$CH" --sizes 50 --channel-url "$CHAN" --out "$W/locks" >/dev/null 2>"$W/locks.err" \
  || SETUP_ERR+=" relock: $(tail -c 200 "$W/locks.err");"
cut -f1 "$W/locks/env-50/urls.tsv" | awk -F/ '{print $(NF-1)"/"$NF}' > "$W/subset"
NAMES="$(awk -F/ '{print $NF}' "$W/subset" | sed -E 's/-[^-]+-[^-]+$//' | sort -u | tr '\n' ' ')"
export AUTH_HEADER; AUTH_HEADER="$(auth_header)"
UP="$(UPLOAD_ONLY="$W/subset" bash "$UPLOAD" "$CH" "$H" 2>"$W/up.err" | tail -1)"
[ "$UP" = "uploaded=50 present=0 failed=0" ] || SETUP_ERR+=" upload: '${UP}' $(tail -c 200 "$W/up.err");"
mkdir -p "$W/frozen" "$W/solve"
cp "$W/locks/env-50/pixi.lock" "$W/frozen/pixi.lock"
printf '[workspace]\nname = "dtf-accept"\nchannels = ["%s"]\nplatforms = ["linux-64"]\n' "$CHAN" > "$W/frozen/pixi.toml"
{ printf '[workspace]\nname = "dtf-accept-solve"\nchannels = ["%s"]\nplatforms = ["linux-64"]\n\n[dependencies]\n' "$CHAN"
  for n in $NAMES; do printf '%s = "*"\n' "$n"; done; } > "$W/solve/pixi.toml"
chmod -R a+rX "$W"
if [ -z "$SETUP_ERR" ]; then
  pass "upload ${UP}; $(printf '%s\n' $NAMES | wc -l | tr -d ' ') names"
else
  infra_fail "setup failed:${SETUP_ERR}"
  end_suite
fi

COUNT='ls "$P"/share/*/marker.txt 2>/dev/null | wc -l'

begin_test "pixi (rattler): install --frozen from the 50-package pixi.lock links all 50 markers"
rc="$(client pixi-frozen "$PIXI_IMAGE" "cp -r /w/frozen /tmp/ws && cd /tmp/ws && pixi install --frozen; echo RC=$?; P=/tmp/ws/.pixi/envs/default; ${COUNT}")"
n="$(linked_of pixi-frozen)"
if [ "${rc:-x}" = 0 ] && [ "$n" = 50 ]; then pass "exit 0, ${n}/50 markers"; else fail "exit ${rc:-?}, ${n:-0}/50 markers" "$(tail -c 800 "$W/pixi-frozen.log")"; fi

begin_test "pixi (rattler): solving the 50 names from the hosted channel walks their dependency edges and links all 50 markers"
rc="$(client pixi-solve "$PIXI_IMAGE" "cp -r /w/solve /tmp/ws && cd /tmp/ws && pixi install; echo RC=$?; P=/tmp/ws/.pixi/envs/default; ${COUNT}")"
n="$(linked_of pixi-solve)"
if [ "${rc:-x}" = 0 ] && [ "$n" = 50 ]; then pass "exit 0, ${n}/50 markers"; else fail "exit ${rc:-?}, ${n:-0}/50 markers" "$(tail -c 800 "$W/pixi-solve.log")"; fi

begin_test "classic conda: create --file from the @EXPLICIT export links all 50 markers"
rc="$(client conda-explicit "$CONDA_IMAGE" "conda create -y -q -p /tmp/env --file /w/locks/env-50/explicit.txt; echo RC=$?; P=/tmp/env; ${COUNT}")"
n="$(linked_of conda-explicit)"
if [ "${rc:-x}" = 0 ] && [ "$n" = 50 ]; then pass "exit 0, ${n}/50 markers"; else fail "exit ${rc:-?}, ${n:-0}/50 markers" "$(tail -c 800 "$W/conda-explicit.log")"; fi

begin_test "classic conda: solving the 50 names with --override-channels links all 50 markers"
rc="$(client conda-solve "$CONDA_IMAGE" "conda create -y -q -p /tmp/env --override-channels -c '${CHAN}' ${NAMES}; echo RC=$?; P=/tmp/env; ${COUNT}")"
n="$(linked_of conda-solve)"
if [ "${rc:-x}" = 0 ] && [ "$n" = 50 ]; then pass "exit 0, ${n}/50 markers"; else fail "exit ${rc:-?}, ${n:-0}/50 markers" "$(tail -c 800 "$W/conda-solve.log")"; fi

end_suite
