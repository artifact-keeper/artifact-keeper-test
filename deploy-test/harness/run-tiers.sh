#!/usr/bin/env bash
# =============================================================================
# harness/run-tiers.sh — run an ordered list of DTF tiers against ONE image
# =============================================================================
# The CI-gate driver for issue artifact-keeper#2697: the release gate runs a
# fixed tier set against the exact candidate image digest, and any tier failure
# must fail the job. This wrapper keeps the workflow step thin and testable:
#
#   run-tiers.sh --backend-image <img> <tier> [<tier> ...]
#
#   * pulls <img> up front, retried through a registry blip (fail loud on a
#     missing/unpullable candidate)
#   * when <img> is digest-pinned (contains @sha256:), asserts after the pull
#     that the local image's RepoDigests carry that exact digest, so the log
#     PROVES the tiers ran the pinned bytes (mirror of the release-gate deploy
#     job's "Assert deployed pod runs the pinned digest" step)
#   * runs each tier SEQUENTIALLY via harness/run.sh (each tier claims its own
#     slot, health-gates up, and `down -v` cleans before the next)
#   * prints a per-tier PASS/FAIL summary and exits non-zero if ANY tier failed
#     (the job's blocking predicate)
#
# Aggregate exit code (artifact-keeper-test#378): 0 when every tier passed (or
# is NOT ON THIS LINE); 1 when ANY tier is a FAIL of any class below, even if
# other tiers were INFRA (a product verdict always wins over "could not
# evaluate"); 11 (DTF_EXIT_INFRA) only when no tier FAILed and at least one was
# INFRA; 10 when the candidate could not be pulled. Every non-zero code is RED
# for a blocking caller. A soft caller (release-gate.yml dtf-advisory) reads
# 10/11 as "unjudged" and anything else as a product FAIL. With
# DTF_INFRA_TIERS_FILE=<path> set, the file is truncated at start and gets one
# INFRA tier name per line, so such a caller can re-run only those tiers.
#
# Failure-class labeling (triage aid, NOT a soft-fail): every non-zero tier
# outcome is RED either way, but the summary distinguishes
#   FAIL(tier)     oracle ran and asserted a real regression — the ONLY class
#                  that is a statement about the candidate
#   FAIL(infra)    oracle exit 11: the oracle started but could not evaluate
#                  the tier (probe binary missing, token mint empty/4xx,
#                  fixture precondition unmet, backend unreachable). The
#                  candidate is UNJUDGED; fix the harness/environment and
#                  re-run (artifact-keeper-test#323)
#   FAIL(stack-up) run.sh exit 7: the compose stack never became healthy —
#                  either the candidate does not boot on a clean deploy (real)
#                  or a sidecar/infra pull flaked; the per-container state
#                  and log tails run.sh prints before teardown are the
#                  discriminator (#890)
#   INFRA(fixture) run.sh exit 11 after a fixture container exited non-zero
#                  before any candidate container started, on the first
#                  stack-up and again on its one retry (any fixture, not
#                  necessarily the same one). The candidate never
#                  ran. A crash that the retry clears is a PASS (or whatever
#                  the oracle says) with "[fixture crash at stack-up ...,
#                  retried once]" on its summary line.
#   FAIL(harness)  run.sh exit 2-6: bad tier name / missing overlay / corpus /
#                  slot — a wiring bug in this repo, never the candidate
# so a red gate can be triaged from the summary line alone. See
# harness/lib/exit_codes.sh for the full contract.
#
# NOT ON THIS LINE (the one non-zero outcome that is not RED): when
# scripts/switch-tests-ref.sh moved the working tree to a release/X.Y.x suite
# it writes deploy-test/.tests-ref, and a tier main's gate matrix names but
# the line's branch has no manifest for makes run.sh exit 12 after emitting a
# ::warning and a JUnit <skipped/>. This driver lists those tiers in the
# summary and does not fail the group for them: a main matrix necessarily
# names tiers for features a maintenance line never received. Without the
# marker (a main suite) a missing manifest is still FAIL(harness), rc 4. The
# skip is loud, not a waiver: a line must carry the companion tiers of every
# fix backported to it (artifact-keeper-test#424).
#
# Environment passthrough: everything run.sh honors (AK_TEST_ROOT,
# SCANNER_ADAPTER_IMAGE, TRIVY_DB_REPOSITORY, UPGRADE_OLD_IMAGE, ...). DTF_SLOT_PIN=N
# runs every tier of this invocation on slot N, so several groups can be
# proven side by side on one host.
# =============================================================================
set -uo pipefail

HARNESS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/exit_codes.sh
source "${HARNESS_DIR}/lib/exit_codes.sh"
# shellcheck source=lib/registry_retry.sh
source "${HARNESS_DIR}/lib/registry_retry.sh"
TESTS_REF="$(dtf_tests_ref "${HARNESS_DIR}/..")"
# Created first, so a caller can tell this driver (#378) from an older one.
if [ -n "${DTF_INFRA_TIERS_FILE:-}" ]; then
  : > "$DTF_INFRA_TIERS_FILE"
fi

BACKEND_IMAGE_ARG=""
TIERS=()

while [ $# -gt 0 ]; do
  case "$1" in
    --backend-image) BACKEND_IMAGE_ARG="$2"; shift 2 ;;
    -h|--help) sed -n '2,72p' "${BASH_SOURCE[0]}"; exit 0 ;;
    -*) echo "!! unknown argument: $1" >&2; exit 2 ;;
    *) TIERS+=("$1"); shift ;;
  esac
done

if [ -z "$BACKEND_IMAGE_ARG" ]; then
  echo "!! --backend-image is required" >&2
  exit 2
fi
if [ ${#TIERS[@]} -eq 0 ]; then
  echo "!! at least one tier is required" >&2
  exit 2
fi

# --- Pull the candidate up front (fail loud, before any stack comes up) ------
# Local/dev mode: a rig-built image (e.g. ak-backend:fix-XXXX) is not
# pullable but is present in the local daemon, so a failed pull of a local
# image is not retried. CI candidates are always registry refs: their pull is
# retried through a ghcr.io blip, and an unpullable AND locally-absent ref is a
# hard fail, an INFRA failure (exit 10) distinguishable from a tier failure.
CANDIDATE_LOCAL_ONLY=0
pull_candidate() {
  docker pull "$1" && return 0
  docker image inspect "$1" >/dev/null 2>&1 || return 1
  CANDIDATE_LOCAL_ONLY=1
}
echo ">> pulling candidate image: ${BACKEND_IMAGE_ARG}"
if ! registry_retry "docker pull candidate" pull_candidate "$BACKEND_IMAGE_ARG"; then
  echo "!! cannot pull candidate image '${BACKEND_IMAGE_ARG}' (and it does not exist locally)" >&2
  echo "!! this is an INFRA failure (registry/auth), not a tier verdict" >&2
  exit 10
fi
if [ "$CANDIDATE_LOCAL_ONLY" = 1 ]; then
  echo ">> pull failed but the image exists locally; continuing (local/dev mode)"
fi

# --- Digest-parity assertion (only when the ref is digest-pinned) ------------
# `docker pull name:tag@sha256:...` is content-addressed by construction, but
# we assert and LOG the parity anyway so the gate's evidence trail shows the
# tiers ran the exact bytes resolve-candidate-digest pinned (#2697).
case "$BACKEND_IMAGE_ARG" in
  *@sha256:*)
    PINNED_DIGEST="sha256:${BACKEND_IMAGE_ARG##*@sha256:}"
    REPO_DIGESTS="$(docker image inspect --format '{{join .RepoDigests " "}}' "$BACKEND_IMAGE_ARG" 2>/dev/null || true)"
    echo ">> pinned digest:      ${PINNED_DIGEST}"
    echo ">> local RepoDigests:  ${REPO_DIGESTS:-<none>}"
    case " ${REPO_DIGESTS} " in
      *"@${PINNED_DIGEST} "*)
        echo ">> OK: local image carries the pinned digest" ;;
      *)
        # A tag@digest pull can record only the per-arch platform digest in
        # RepoDigests on some runtimes; the pull itself already verified the
        # manifest-list digest. Surface the mismatch loudly but treat a pull
        # that SUCCEEDED on the @digest ref as authoritative.
        echo "!! WARNING: RepoDigests does not list ${PINNED_DIGEST} verbatim;" \
             "the successful @digest pull above is the content-addressed proof" >&2 ;;
    esac
    ;;
  *)
    echo ">> ref is not digest-pinned; running by tag only"
    ;;
esac

# --- Run the tiers sequentially ----------------------------------------------
if [ -n "$TESTS_REF" ]; then
  echo ">> tests ref: ${TESTS_REF} (deploy-test/.tests-ref); a tier with no manifest here is NOT ON THIS LINE"
fi
declare -a PASSED=() FAILED=() INFRA=() NOT_ON_LINE=()
for tier in "${TIERS[@]}"; do
  echo ""
  echo "############################################################"
  echo "## DTF tier: ${tier}"
  echo "############################################################"
  # run.sh writes this when a fixture crashed at stack-up and it retried the
  # stack (#890); a stale one from an earlier local run must not leak in.
  retry_marker="${HARNESS_DIR}/../results/${tier}/stack-up-retry.txt"
  rm -f "$retry_marker"
  "${HARNESS_DIR}/run.sh" "$tier" --backend-image "$BACKEND_IMAGE_ARG"
  rc=$?
  retry_note=""
  if [ -f "$retry_marker" ]; then
    retry_note=" [$(head -n 1 "$retry_marker")]"
  fi
  if [ "$rc" -eq 0 ]; then
    PASSED+=("${tier}${retry_note}")
  else
    case "$rc" in
      "$DTF_EXIT_INFRA")
        # #323: the oracle could not evaluate the tier. Tracked separately so
        # the summary never attributes a harness/setup failure to the
        # candidate. Still counted as RED below (fail-closed). run.sh also
        # exits 11 when a fixture crashed twice before the candidate started
        # (#890); retry_note says so.
        INFRA+=("${tier} (INFRA/SETUP: harness could not evaluate the tier — NOT a product verdict, rc=${rc})${retry_note}")
        if [ -n "${DTF_INFRA_TIERS_FILE:-}" ]; then
          printf '%s\n' "$tier" >> "$DTF_INFRA_TIERS_FILE"
        fi ;;
      "$DTF_EXIT_NOT_ON_LINE")
        # Only honoured on a release-line suite; anywhere else rc 12 is a
        # harness wiring bug like any other unexpected driver code.
        if [ -n "$TESTS_REF" ]; then
          NOT_ON_LINE+=("$tier")
        else
          FAILED+=("${tier} (harness: NOT ON THIS LINE without a release-line marker, rc=${rc})")
        fi ;;
      7) FAILED+=("${tier} (stack-up: candidate/sidecar never healthy, rc=7)${retry_note}") ;;
      2|3|4|5|6) FAILED+=("${tier} (harness: bad tier/overlay/corpus/slot, rc=${rc})") ;;
      *) FAILED+=("${tier} (tier: oracle asserted a regression, rc=${rc})${retry_note}") ;;
    esac
  fi
done

# --- Summary + blocking exit --------------------------------------------------
echo ""
echo "=== DTF tier summary (image: ${BACKEND_IMAGE_ARG}) ==="
for tier in "${PASSED[@]:-}"; do
  [ -n "$tier" ] && echo "  PASS  ${tier}"
done
for tier in "${FAILED[@]:-}"; do
  [ -n "$tier" ] && echo "  FAIL  ${tier}"
done
for tier in "${INFRA[@]:-}"; do
  [ -n "$tier" ] && echo "  INFRA ${tier}"
done
for tier in "${NOT_ON_LINE[@]:-}"; do
  [ -n "$tier" ] && echo "  SKIP  ${tier} (NOT ON THIS LINE: no manifest on ${TESTS_REF})"
done

if [ ${#NOT_ON_LINE[@]} -gt 0 ]; then
  echo ""
  echo ">> ${#NOT_ON_LINE[@]} of ${#TIERS[@]} tier(s) NOT ON THIS LINE (${TESTS_REF}), skipped, not failed: ${NOT_ON_LINE[*]}"
fi

if [ ${#INFRA[@]} -gt 0 ]; then
  echo ""
  echo "!! ${#INFRA[@]} of ${#TIERS[@]} tier(s) hit an INFRA/SETUP FAILURE — the harness" >&2
  echo "!! could not evaluate them, so the candidate is UNJUDGED on those tiers." >&2
  echo "!! This is NOT a product verdict. Fix the harness/environment and re-run." >&2
fi
if [ ${#FAILED[@]} -gt 0 ] || [ ${#INFRA[@]} -gt 0 ]; then
  echo ""
  # Fail-closed: a required tier that cannot run cannot certify, so an
  # INFRA/SETUP outcome is just as RED as an assertion failure — it is only
  # LABELED differently (artifact-keeper-test#323).
  echo "!! $(( ${#FAILED[@]} + ${#INFRA[@]} )) of ${#TIERS[@]} tier(s) did not pass — gate is RED" >&2
  # A product FAIL wins over INFRA in the aggregate (#378): exit 11 says the
  # candidate is unjudged, so it is only true when nothing asserted against it.
  if [ ${#FAILED[@]} -gt 0 ]; then
    exit 1
  fi
  exit "$DTF_EXIT_INFRA"
fi
if [ ${#NOT_ON_LINE[@]} -gt 0 ]; then
  echo ">> ${#PASSED[@]} tier(s) passed, ${#NOT_ON_LINE[@]} not on ${TESTS_REF}: gate is GREEN"
else
  echo ">> all ${#TIERS[@]} tier(s) passed — gate is GREEN"
fi
exit 0
