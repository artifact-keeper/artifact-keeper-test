#!/usr/bin/env bash
# =============================================================================
# tiers/conda-jlap-trim-batched/oracle.sh: a hosted subdir's JLAP is trimmed
#   in batches, so a client's range request continues the file it holds
#   (artifact-keeper#5005)
# =============================================================================
# run.sh has stood up `storage.filesystem conda.jlap-revisions-3`
# (AK_CONDA_JLAP_REVISIONS=3: at least 2 patch lines kept) and exported
# BASE_URL, DB_CONTAINER, RUN_ID, DTF_SLOT, DTF_DIR, RELEASE_GATE=1, COMMON_SH.
#
# A client model: after each upload the oracle renders the revision, then
# asks for the JLAP the way conda does, `Range: bytes=<pos>-` where <pos> is
# the offset of the footer of the JLAP it fetched last time, and splices the
# answer onto the bytes it held before <pos>. The splice verifies when the
# file only grew at its end.
#
# Gates (1.13.0; RED on main before the fix):
#   CONTROL  every full JLAP verifies, and the window holds at least 2 lines
#            once two changes are recorded.
#   FIX      the third and fourth changes (the window is full) each answer
#            206 to the client's range, and the splice verifies (main: the
#            window drops a line per change, the splice fails).
#   CONTROL  the fifth change trims the window back to 2 lines (the JLAP
#            does not grow without bound), and the full file verifies.
# =============================================================================
set -uo pipefail
: "${BASE_URL:?}"; : "${COMMON_SH:?}"; : "${DTF_DIR:?}"; : "${DTF_SLOT:?}"; : "${RUN_ID:?}"

# shellcheck source=/dev/null
source "$COMMON_SH"
set +e

SUF="${RUN_ID##*-}-$$"
H="jlaptrim-${DTF_SLOT}-${SUF}"
TIER_DIR="${DTF_DIR}/harness/tiers/conda-jlap-trim-batched"
SPLICE="${TIER_DIR}/fixtures/jlap_splice.py"
BUILD="${DTF_DIR}/fixtures/conda/build.sh"
AUTH="${ADMIN_USER:-admin}:${ADMIN_PASS:-admin123}"

W="$(mktemp -d -t dtf-jlaptrim-XXXXXX)"
trap 'rm -rf "$W"' EXIT

code() { curl -s -o "$1" -w '%{http_code}' --max-time 60 -u "$AUTH" "${@:2}" 2>/dev/null || echo 000; }
jlap_url() { echo "${BASE_URL}/conda/${H}/noarch/repodata.jlap"; }
render() { code "$W/rd" "${BASE_URL}/conda/${H}/noarch/repodata.json" >/dev/null; }
# Offset of the footer line (the second to last) in a JLAP file.
footer_offset() {
  python3 -I -c 'import sys; d=open(sys.argv[1],"rb").read(); i=d.rstrip(b"\n").rfind(b"\n"); j=d.rfind(b"\n", 0, i); print(j+1)' "$1"
}
lines() { python3 -I "$SPLICE" lines "$1"; }

begin_suite "conda-jlap-trim-batched (#5005)"
auth_admin

begin_test "SETUP: a hosted conda channel and six packages"
setup_err=""
create_repo "$H" conda local >/dev/null 2>&1 || setup_err+="create ${H}; "
for i in 1 2 3 4 5 6; do
  bash "$BUILD" "$W" "dtftrim-p${i}" 1.0 0 noarch >/dev/null 2>&1 || setup_err+="build p${i}; "
done
if [ -n "$setup_err" ]; then infra_fail "setup did not complete" "$setup_err"; end_suite; exit $?; fi
pass

put() { # i -> status
  code "$W/put" -X PUT --data-binary "@$W/dtftrim-p$1-1.0-0.tar.bz2" \
    "${BASE_URL}/conda/${H}/noarch/dtftrim-p$1-1.0-0.tar.bz2"
}

# The first upload and the client's first full fetch.
c="$(put 1)"; render
c_full="$(code "$W/held" "$(jlap_url)")"
declare -a LINES=() RANGE=() SPLICED=()
for i in 2 3 4 5 6; do
  pos="$(footer_offset "$W/held")"
  c_put="$(put "$i")"; render
  c_rng="$(code "$W/range" -H "Range: bytes=${pos}-" "$(jlap_url)")"
  code "$W/full" "$(jlap_url)" >/dev/null
  LINES[$i]="$(lines "$W/full")"
  RANGE[$i]="$c_rng"
  if [ "$c_rng" = "206" ]; then
    SPLICED[$i]="$(python3 -I "$SPLICE" splice "$W/held" "$W/range" "$pos")"
  else
    SPLICED[$i]="no-206"
  fi
  echo "  upload p${i}: PUT ${c_put}; range from ${pos}: ${c_rng} ${SPLICED[$i]}; lines ${LINES[$i]}"
  cp "$W/full" "$W/held"
done

begin_test "CONTROL: every full JLAP verifies, and the window holds at least 2 lines once two changes are recorded"
ok=1
for i in 2 3 4 5 6; do [ "${LINES[$i]}" = "bad" ] && ok=0; done
if [[ "$c" == 20? ]] && [ "$c_full" = "200" ] && [ "$ok" = 1 ] && [ "${LINES[3]}" -ge 2 ] 2>/dev/null; then
  pass
else
  fail "the stored JLAP is not a verifiable window" "first PUT ${c}, first fetch ${c_full}; lines ${LINES[*]}"
fi

begin_test "FIX #5005: with the window full, the third and fourth changes answer the client's range with 206 and the splice verifies"
if [ "${SPLICED[4]}" = "ok" ] && [ "${SPLICED[5]}" = "ok" ]; then
  pass
else
  fail "a change trimmed the window, so the client's saved position no longer continues the file" \
    "change 3: ${RANGE[4]} ${SPLICED[4]} (lines ${LINES[4]}); change 4: ${RANGE[5]} ${SPLICED[5]} (lines ${LINES[5]})"
fi

begin_test "CONTROL: the window is still bounded: the fifth change trims it back to 2 lines and the full file verifies"
if [ "${LINES[6]}" = "2" ]; then
  pass
else
  fail "the JLAP window was not trimmed" "lines after each change: ${LINES[*]}"
fi

end_suite
