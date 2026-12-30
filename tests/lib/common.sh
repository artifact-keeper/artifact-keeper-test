#!/usr/bin/env bash
# common.sh - Shared test helpers for artifact-keeper-test
#
# Source this at the top of every test script:
#   source "$(dirname "$0")/../lib/common.sh"
#
# Provides: configuration defaults, auth, HTTP helpers, repository helpers,
# test framework (begin_suite/begin_test/pass/fail/end_suite with JUnit XML),
# assertions, and utility functions.
#
# Stress-test knobs (consumed by tests/stress/*.sh, documented here so that
# `grep -nE 'STEP_|SUSTAINED_' tests/lib/common.sh` is enough to find them):
#
#   STEP_MAX_RETRIES                attempts per step in test-concurrent-api-clients
#                                   (default 3); retries only fire on transient-class
#                                   HTTP statuses (000/401/429/503/5xx)
#   STEP_RETRY_DELAY                seconds between attempts (default 1)
#   SUSTAINED_DURATION              sustained-load workload duration in seconds
#                                   (default 60)
#   SUSTAINED_AUTH_USER             credential used by test-sustained-load.sh
#                                   (default: $ADMIN_USER, falling back to "admin").
#                                   Must be in the backend's
#                                   RATE_LIMIT_EXEMPT_USERNAMES list for the
#                                   default 55% threshold to apply.
#   SUSTAINED_AUTH_PASS             password for SUSTAINED_AUTH_USER
#                                   (default: $ADMIN_PASS)
#   SUSTAINED_ERROR_PCT_THRESHOLD   pass/fail ceiling for sustained-load error rate
#                                   (default 55; TODO #153 makes this baseline-relative)
#
# Other knobs already in common.sh: BASE_URL, ADMIN_USER, ADMIN_PASS, RUN_ID,
# TEST_TIMEOUT, JUNIT_OUTPUT_DIR, STRESS_LOG_DIR, CREATE_REPO_MAX_ATTEMPTS,
# CREATE_REPO_RETRY_DELAY.

set -euo pipefail

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

export BASE_URL="${BASE_URL:-http://localhost:8080}"
export ADMIN_USER="${ADMIN_USER:-admin}"
export ADMIN_PASS="${ADMIN_PASS:-TestRunner!2026secure}"
export RUN_ID="${RUN_ID:-local-$(date +%s)}"
export TEST_TIMEOUT="${TEST_TIMEOUT:-120}"
export JUNIT_OUTPUT_DIR="${JUNIT_OUTPUT_DIR:-/tmp/test-results}"

# STRESS_LOG_DIR is the deterministic path where stress-test scripts append
# per-request HTTP status code rows. The release-gate workflow uploads this
# directory as an artifact so a failed run can be debugged endpoint-by-endpoint
# (see artifact-keeper-test#138, artifact-keeper#1088). Each row is space-
# separated: <epoch_ms> <suite> <method> <endpoint> <http_code> <elapsed_ms>.
export STRESS_LOG_DIR="${STRESS_LOG_DIR:-/tmp/stress-logs}"

mkdir -p "$JUNIT_OUTPUT_DIR"
mkdir -p "$STRESS_LOG_DIR"

# log_request - Append one per-request row to the stress log for this suite.
#
# Usage:
#   log_request <method> <endpoint> <http_code> <elapsed_ms>
#
# The suite name comes from $_SUITE_NAME (set by begin_suite). If begin_suite
# has not been called yet (e.g. logging from a worker that runs before the
# suite is named) the suite column falls back to "unknown".
log_request() {
  local method="${1:-?}"
  local endpoint="${2:-?}"
  local code="${3:-000}"
  local elapsed_ms="${4:-0}"
  local suite="${_SUITE_NAME:-unknown}"
  local ts_ms
  ts_ms=$(date +%s%3N 2>/dev/null || true)
  # macOS / BSD date doesn't understand %3N and returns "<seconds>N". Fall
  # back to seconds-with-zero-millis in that case so the log row stays a
  # pure integer in the timestamp column. Linux ARC runners (the actual
  # release-gate environment) emit the millisecond form natively.
  if [ -z "$ts_ms" ] || ! [[ "$ts_ms" =~ ^[0-9]+$ ]]; then
    ts_ms="$(date +%s)000"
  fi
  # Strip the BASE_URL prefix so the log is portable across runs.
  # Defensive: BASE_URL is set at top of file but ${VAR:-} guards against
  # any caller that `unset BASE_URL` before sourcing this helper.
  endpoint="${endpoint#"${BASE_URL:-}"}"
  # Strip query strings before logging: defense against future callers that
  # accidentally log URLs containing `?token=...`, `?api_key=...`, or signed
  # share-link / pre-signed-S3 URLs. The artifact is retained 90 days; keeping
  # secrets out by construction is cheaper than scrubbing later.
  endpoint="${endpoint%%\?*}"
  # Replace any whitespace in the endpoint with %20 so the row stays single-
  # field-per-column when grep/awk-ed later.
  endpoint="${endpoint// /%20}"
  printf '%s %s %s %s %s %s\n' \
    "$ts_ms" "$suite" "$method" "$endpoint" "$code" "$elapsed_ms" \
    >> "${STRESS_LOG_DIR}/${suite}.log"
}

# ---------------------------------------------------------------------------
# Internal state
# ---------------------------------------------------------------------------

_SUITE_NAME=""
_SUITE_START=0
_TEST_NAME=""
_TEST_START=0
_PASS_COUNT=0
_FAIL_COUNT=0
_SKIP_COUNT=0
# Subset of _SKIP_COUNT recorded by skip_not_applicable: tests the CANDIDATE
# cannot run because the feature they cover does not exist at its version.
# Tracked separately so end_suite can tell "nothing to certify here" from
# "nothing got certified" (artifact-keeper-test#396).
_NA_COUNT=0
_INFRA_COUNT=0
_JUNIT_CASES=""

# Explicit marker written into the recorded reason and the JUnit message of a
# not-applicable skip. The classification is carried by _NA_COUNT and by the
# primitive the caller chose, never inferred from the wording of a reason; this
# prefix exists so a human or a dashboard reading the XML sees the same verdict
# the harness acted on.
_NOT_APPLICABLE_PREFIX="NOT APPLICABLE TO THIS VERSION"

# Last backend version require_feature actually observed, for end_suite's
# reporting. get_backend_version is reached through a command substitution, so
# the BACKEND_VERSION cache it fills lives in a subshell and is invisible to
# every later caller; require_feature runs in the caller's own shell, so this
# assignment survives. Empty when no feature gate ran in this suite.
_OBSERVED_BACKEND_VERSION=""

# ---------------------------------------------------------------------------
# INFRA/SETUP outcome (artifact-keeper-test#323)
# ---------------------------------------------------------------------------
# A blocking gate must never report its OWN broken setup as a product finding.
# `fail` = an oracle assertion about the candidate fired (a product verdict).
# `infra_fail` = the harness could not even evaluate the tier (probe build
# failed, token mint returned empty/4xx, a fixture precondition was not met,
# the deploy was unreachable). Both are RED — a required tier that cannot run
# cannot certify, so we stay fail-closed — but they must be LABELED apart so an
# operator is never trained to wave a red gate through.
#
# EXIT CODE: 11. NOT 2-7 (harness/run.sh already owns those for its own
# pre-oracle failures: bad arg / missing overlay / missing manifest / missing
# corpus / no free slot / stack never healthy) and NOT 10 (run-tiers.sh's
# unpullable-candidate infra exit). 11 is the first free code, so an oracle's
# INFRA outcome is unambiguous in the tier summary.
#
# Under the DTF the code comes from the harness's single source of truth
# (deploy-test/harness/lib/exit_codes.sh, exported DTF_DIR); the literal below
# is the standalone fallback for the plain corpus suites and MUST match it.
if [ -n "${DTF_DIR:-}" ] && [ -f "${DTF_DIR}/harness/lib/exit_codes.sh" ]; then
  # shellcheck source=/dev/null
  source "${DTF_DIR}/harness/lib/exit_codes.sh"
else
  DTF_EXIT_INFRA=11
fi

# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------

ADMIN_TOKEN=""

# AUTH_ADMIN_MAX_ATTEMPTS / AUTH_ADMIN_RETRY_DELAY can be overridden by callers
# that need a different retry budget. Defaults give ~60s of total wait time,
# which is enough to absorb short backend hiccups (rate-limiter window resets,
# OpenSearch JVM warmup, GC pauses, brief pod readiness flaps) that happen
# when many test suites run concurrently against a single namespace. The
# previous 5x3s = 15s budget was too tight: it would tip over during parallel
# release-gate runs and leave the very next suite to recover, which manifested
# as "first script in suite fails, rest pass" (release-gate run 24934467423).
AUTH_ADMIN_MAX_ATTEMPTS="${AUTH_ADMIN_MAX_ATTEMPTS:-12}"
AUTH_ADMIN_RETRY_DELAY="${AUTH_ADMIN_RETRY_DELAY:-5}"

# ---------------------------------------------------------------------------
# Backend feature detection
# ---------------------------------------------------------------------------
#
# Tests should never assume the backend supports every feature in the suite.
# When a test exercises a feature that only ships in a specific minor (or
# later), call `require_feature "<name>"` at the start. If the backend is
# older than the version that introduced the feature, the helper records the
# current test as `skip_not_applicable` with a precise reason and returns 1;
# the caller should `return` immediately. If supported, the helper returns 0
# and the test runs as normal.
#
# A version shortfall is recorded as NOT APPLICABLE rather than as a plain
# skip, and that distinction is load-bearing under RELEASE_GATE=1: see
# skip_not_applicable and end_suite's applicability floor
# (artifact-keeper-test#396). "The feature is not in this release" is a verdict
# on the candidate; "the environment could not run the test" is not.
#
# The feature -> minimum-version map below is the single source of truth for
# the gate suite. When a feature ships in a release, add an entry here in
# the SAME PR that ships the feature.
#
# This pattern lets one main branch of the test repo run cleanly against
# any backend version. v1.2.0 backend auto-skips v1.3.0 features; v1.3.0
# backend runs them automatically.

# Cached result of `GET /health` so we only hit the backend once per suite.
BACKEND_VERSION=""

# Source the branch-aware feature flag layer (issue #65). This must run
# before the first require_feature call. The file is small and exports
# AK_FEATURES via feature_flags_init; if the file is missing for any
# reason (e.g. an old checkout), require_feature gracefully falls back
# to the legacy backend-probe path because feature_enabled_via_env will
# not be defined.
# Absolute path of tests/lib, resolved once at source time. BASH_SOURCE is
# relative to the invoking cwd, and test scripts commonly `cd "$WORK_DIR"`
# before calling a helper that needs a sibling file (mock-upstream.py).
_AK_TEST_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# shellcheck source=feature-flags.sh
if [ -f "$(dirname "${BASH_SOURCE[0]}")/feature-flags.sh" ]; then
  # shellcheck disable=SC1091
  source "$(dirname "${BASH_SOURCE[0]}")/feature-flags.sh"
fi

# Strip a leading 'v' if present and return the cleaned version string.
_strip_v_prefix() {
  local v="$1"
  echo "${v#v}"
}

# Compare two semver strings. Returns 0 if $1 >= $2, 1 otherwise.
# Pre-release suffixes (-rc.N) are stripped before comparison so a release
# candidate validates the same feature set as its target release. We only ship
# -rc.N suffixes, never -alpha/-beta, so dropping the suffix is safe.
version_ge() {
  local a_core b_core
  a_core=$(_strip_v_prefix "$1")
  b_core=$(_strip_v_prefix "$2")
  a_core="${a_core%%-*}"
  b_core="${b_core%%-*}"
  if [ "$a_core" = "$b_core" ]; then
    return 0
  fi
  local lower
  lower=$(printf '%s\n%s\n' "$a_core" "$b_core" | sort -V | head -n1)
  [ "$lower" = "$b_core" ]
}

# Retry budget for the /health version probe. This one probe is the sole input
# to every require_feature decision in the process, and its result is cached, so
# a single transient failure used to convert an entire suite into skips
# (artifact-keeper-test#339). One 5s shot with no retry is not a generous budget
# on a namespace that has only just come up, which is exactly when the gate runs
# it. Defaults give ~4 tries over ~14s, well inside every suite's timeout.
BACKEND_VERSION_PROBE_ATTEMPTS="${BACKEND_VERSION_PROBE_ATTEMPTS:-4}"
BACKEND_VERSION_PROBE_DELAY="${BACKEND_VERSION_PROBE_DELAY:-3}"
BACKEND_VERSION_PROBE_TIMEOUT="${BACKEND_VERSION_PROBE_TIMEOUT:-5}"

# Read the backend version from /health, cache it, return it on stdout.
#
# This deliberately stays a PURE stdout function that degrades to "unknown".
# Callers reach it through `$(get_backend_version)` — a command substitution,
# i.e. a SUBSHELL. Calling infra_fail (or any other reporting helper) from in
# here would print its message into the captured value and increment
# _INFRA_COUNT in a child shell where the increment dies on return. The fix
# would read correctly and do nothing. The fail-closed decision therefore lives
# in require_feature, which runs in the caller's own shell.
get_backend_version() {
  if [ -z "$BACKEND_VERSION" ]; then
    local _attempt _probe
    for _attempt in $(seq 1 "$BACKEND_VERSION_PROBE_ATTEMPTS"); do
      _probe=$(curl -sf --max-time "$BACKEND_VERSION_PROBE_TIMEOUT" "${BASE_URL}/health" 2>/dev/null \
                 | jq -r '.version // empty' 2>/dev/null) || _probe=""
      if [ -n "$_probe" ]; then
        BACKEND_VERSION="$_probe"
        break
      fi
      if [ "$_attempt" -lt "$BACKEND_VERSION_PROBE_ATTEMPTS" ]; then
        sleep "$BACKEND_VERSION_PROBE_DELAY"
      fi
    done
    if [ -z "$BACKEND_VERSION" ]; then
      BACKEND_VERSION="unknown"
    fi
  fi
  echo "$BACKEND_VERSION"
}

# Handle "the /health probe never produced a version" for require_feature.
#
# Under RELEASE_GATE=1 this is an INFRA outcome, not a skip. The gate deploys a
# digest-pinned candidate, so an undeterminable version does not mean "old
# backend, feature legitimately absent" — it means the harness could not
# evaluate the tier at all. Routing it through infra_fail reuses the existing
# machinery: the case is RED in every dashboard, it is LABELLED as a harness
# problem rather than a product verdict, and end_suite exits DTF_EXIT_INFRA.
#
# Outside the gate the graceful skip is preserved: local dev against a stopped
# or unreachable backend must not become a hard error.
_feature_probe_unavailable() {
  local feature="$1"
  if [ "${RELEASE_GATE:-0}" = "1" ]; then
    infra_fail \
      "could not determine backend version from ${BASE_URL}/health after ${BACKEND_VERSION_PROBE_ATTEMPTS} attempt(s); cannot evaluate feature '${feature}'" \
      "Skipping here would leave the suite certifying nothing while still exiting 0 (artifact-keeper-test#339). Under RELEASE_GATE=1 an undeterminable backend version is a harness/environment failure, not a feature-absence signal."
    return 0
  fi
  skip "could not determine backend version, skipping ${feature}"
}

# Map of feature flag -> minimum backend version that ships it.
# Add entries here in the same PR that ships the feature.
_feature_min_version() {
  case "$1" in
    # maven_grouped_hosted_direct_put: the grouped Maven component view
    # (GET /api/v1/repositories/{key}/artifacts?group_by=maven_component)
    # returns real components for artifacts uploaded to a HOSTED repo via
    # the plain HTTP PUT path. Pre-1.7.1 backends stored the catalog name
    # from the GAV path parser but the version from the raw path segment,
    # so the grouped listing reported pagination.total > 0 with an empty
    # components array (artifact-keeper#3064, fixed by artifact-keeper#3093).
    "maven_grouped_hosted_direct_put") echo "1.7.1" ;;
    # pypi_scoped_token_publish: artifact upload paths (including the PyPI
    # twine endpoint) accept the colon-form write:artifacts scope. Pre-1.7.0
    # backends gated upload on the bare "write" scope which ALLOWED_SCOPES
    # cannot mint, so a least-privilege write:artifacts token was always
    # rejected with 403 "Token does not have required scope"
    # (artifact-keeper#3041, fixed by artifact-keeper#2993).
    "pypi_scoped_token_publish")      echo "1.7.0" ;;
    # system_stats_proxy_cache: GET /api/v1/admin/stats reports proxy-cache
    # (pull-through) totals via proxy_artifact_count / proxy_storage_bytes.
    # Proxy-cached objects live in proxy_cache_artifacts, not artifacts, so
    # pre-1.7.1 backends silently excluded them from system stats
    # (artifact-keeper#3087, fixed by artifact-keeper#3088).
    "system_stats_proxy_cache")       echo "1.7.1" ;;
    # quality_checks_admin_list: the admin quality-checks list-all endpoint
    # GET /api/v1/admin/quality-checks (#2419) — a repository-scoped (or
    # unscoped) paginated `{items,total,page,per_page}` view that backs the web
    # admin quality-checks page. The artifact-scoped GET /api/v1/quality/checks
    # keeps its #2334 contract (400 without artifact_id). Pre-1.6.0 backends
    # have no list-all endpoint (the page 400s), so the gate skips there.
    "quality_checks_admin_list")      echo "1.6.0" ;;
    "conan_remote_search_forward")    echo "1.3.0" ;;
    "conan_virtual_search_aggregate") echo "1.3.0" ;;
    # v1.3.0 release-gate additions (see rig FixSpec v130-test-gates-plan.md).
    # metrics_unmatched_path: the metrics middleware collapses requests that
    # match no route to a single path="unmatched" series instead of echoing
    # the raw request path, closing the per-path label-cardinality DoS
    # (artifact-keeper#2217). Pre-1.3.0 backends emit one series per junk path.
    "metrics_unmatched_path")         echo "1.3.0" ;;
    # streaming_large_artifact: artifacts larger than the 16 MiB in-memory
    # buffer cap are streamed to/from storage rather than buffered, so a
    # >16 MiB upload/download returns 2xx instead of 502/OOM (the #1608
    # streaming-invariant trilogy). Pre-1.3.0 backends buffer and 502/OOM.
    "streaming_large_artifact")       echo "1.3.0" ;;
    # composer_dist_cache: a warm composer dist fetch is served from the
    # pull-through cache without re-dialing upstream (artifact-keeper#2204).
    # Pre-1.3.0 backends re-fetch upstream on every dist request.
    "composer_dist_cache")            echo "1.3.0" ;;
    # npm_packument_swr: npm packument responses are served stale-while-
    # revalidate from cache within the TTL window (no upstream re-hit) and
    # refreshed after a new version lands (artifact-keeper#2166).
    "npm_packument_swr")              echo "1.3.0" ;;
    # oci_gc_two_phase: the OCI/storage GC sweep reclaims a genuinely
    # unreferenced blob (manifest deleted, grace elapsed) and leaves no
    # dangling manifest reference behind (artifact-keeper#1660). Pre-1.3.0
    # backends do not maintain the manifest->blob reference table the sweep
    # needs, so the reclaim assertion cannot be driven there.
    "oci_gc_two_phase")               echo "1.3.0" ;;
    # recipe_latest / recipe_revisions filter by user/channel rather than
    # collapsing variants to _/_/latest. Backported via artifact-keeper#869.
    # v1.1.x backend lacks this scoping; tracked for v1.1.10 backport in #986.
    "conan_user_channel_scoping")     echo "1.2.0" ;;
    # Virtual-repo recipe_latest fans out across non-Remote members. Landed
    # via artifact-keeper#875. v1.1.x backend lacks this; tracked in #986.
    "conan_virtual_recipe_fanout")    echo "1.2.0" ;;
    "maven_virtual_snapshot")         echo "1.2.0" ;;
    "guest_access_toggle")            echo "1.2.0" ;;
    "opensearch_indexing")            echo "1.2.0" ;;
    # sbom_declared_dependencies: SBOM generation merges the artifact's own
    # declared dependencies (Maven POM, npm package.json, Helm Chart.yaml) with
    # scanner output, so an artifact a scanner cannot enumerate (a bare Maven
    # jar with no lockfile) no longer produces an authoritative empty SBOM, and
    # the document carries a completeness signal (complete/declared/partial/
    # none). artifact-keeper#870, lands in v1.2.0. Pre-1.2.0 backends return an
    # empty SBOM for the declared-only case, so the gate skips there.
    "sbom_declared_dependencies")     echo "1.2.0" ;;
    # proxy_stampede_protection: ProxyService gains a per-(repo,path) semaphore
    # capping concurrent upstream fetches at proxy_max_concurrent_fetches and
    # emitting 503 when proxy_queue_timeout_secs fires. Tracked by backend
    # work to land in v1.2.0 (companion to discussion #872 customer pain).
    "proxy_stampede_protection")      echo "1.2.0" ;;
    # Strict-contract assertions on virtual repository member endpoints
    # (PUT /:key/members, DELETE /:key/members/:member_key, PUT /:key/cache-ttl).
    # The endpoints themselves exist in 1.1.x. This flag gates the v1.2.0
    # follow-on tests (response-shape assertions, DELETE idempotency,
    # malformed-JSON 400 contract, 401/403 auth-failure paths) so they
    # only run against a 1.2.0+ backend and stay out of the in-flight
    # 1.1.9 release-gate. Tracks artifact-keeper-test#92, #93, #94, #95.
    "virtual_member_strict_contract") echo "1.2.0" ;;
    # virtual_member_replace_contract: PUT /:key/members has FULL-SET REPLACE
    # semantics. The request body is the complete desired member list: absent
    # members are removed, listed members are inserted or have their priority
    # refreshed, and an empty list clears the membership. Introduced by
    # artifact-keeper#2795 and ratified as the intended API contract in
    # artifact-keeper#2899. #2795 merged after v1.6.0 and is contained in
    # v1.6.1 (first tag carrying 2120b3b2), so 1.6.1 is the floor.
    #
    # This replaces virtual_member_partial_update_contract, which gated the
    # PRE-#2795 priorities-only contract. That flag is gone: #2899 ratified
    # replace, so the partial-update assertions it guarded were rewritten
    # rather than kept behind an upper-bounded flag.
    #
    # Gates tests/repos/test-virtual-members-concurrent-put.sh. That suite runs
    # in the repo-tests job, which does not set AK_BACKEND_BRANCH, so this
    # probe-path entry is the one that actually fires there; the branch-aware
    # entry in feature-flags.sh covers jobs that do set it.
    "virtual_member_replace_contract") echo "1.6.1" ;;
    # Auth/Epic-11 features. Targeted for v1.1.9 because security-flavoured
    # work (rotation + token revocation on deactivate) is likely to land on
    # the release/1.1.x maintenance branch as a backport rather than wait
    # for the next minor. If a backport ships earlier than 1.1.9, drop the
    # min-version here; if any of these slip past 1.1.9 to 1.2.0, raise it.
    # Tracked: artifact-keeper#929, #930, #931 (milestone v1.1.9).
    "refresh_token_rotation")         echo "1.1.9" ;;
    "download_ticket_consumer")       echo "1.1.9" ;;
    "user_deactivation_token_flush")  echo "1.1.9" ;;
    # Conan error-path correctness work. v1.1.x conan handler lacks repo
    # existence checks before format dispatch (uploads to non-existent repos
    # return 500 instead of 404), the /v2/ping endpoint short-circuits before
    # repo lookup (returns 200 for any repo path), and the file-upload handler
    # panics on >255-char path segments instead of returning a structured
    # error. These are correctness gaps that pre-date v1.1.x rather than
    # regressions, so they're slated for v1.1.10 / v1.2.0. Tracked in
    # artifact-keeper#990.
    "conan_error_correctness")        echo "1.1.10" ;;
    # webhook_event_producer: the in-process EventBus -> webhook_deliveries
    # producer task. Subscribes to domain events and enqueues delivery rows
    # for the existing retry scheduler. v1.1.x ships the wire contract
    # (webhook CRUD, /test, signing, retry scheduler) but not the producer:
    # rows only appear in webhook_deliveries when /test is hit synchronously.
    # Real EventBus events do not produce rows on 1.1.x. Producer wire-up is
    # epic artifact-keeper#919 (E3) for v1.2.0. Until then, tests that assert
    # "delivery row appears after a domain event" must skip on 1.1.x backends
    # to avoid hard-failing on the absence of an unshipped feature.
    "webhook_event_producer")         echo "1.2.0" ;;
    # proxy_ttl_eviction_correctness: the proxy correctly serves the
    # cached upstream response within the configured cache_ttl_seconds
    # window and only refetches after the TTL expires. v1.1.x backends
    # have a latent bug where the within-TTL fetch already shows
    # upstream's new content, indicating a missing or wrong cache-
    # validity check in the proxy fetch path. Tracked for v1.2.0; the
    # eviction E2E test gates against this feature so 1.1.x releases
    # do not block on a known-broken behaviour.
    "proxy_ttl_eviction_correctness") echo "1.2.0" ;;
    # pypi_legacy_json_xmlrpc: the PyPI handler serves the legacy JSON API
    # (GET /pypi/{repo}/pypi/{name}/json, /{name}/{version}/json) and the
    # XML-RPC browse endpoint (POST /pypi/{repo}/pypi) that JupyterLab's
    # Extension Manager uses, on hosted, remote and virtual repositories
    # (artifact-keeper#3783, shipped by artifact-keeper#3788 after 1.9.0).
    # Gates tests/formats/test-pypi-jupyterlab-extension-manager.sh so a
    # 1.9.x hotfix gate skips it instead of going red on 404s.
    "pypi_legacy_json_xmlrpc")        echo "1.10.0" ;;
    # virtual_nested_members: virtual repository member expansion is
    # recursive (a nested virtual contributes its leaf members, inlined
    # depth-first in priority order, with cycle guard + depth cap), cache
    # invalidation walks every ancestor virtual, and an npm publish/dist-tag
    # write addressed at a virtual routes to its first writable hosted
    # member (artifact-keeper#3840, artifact-keeper#968, milestone 1.11.0).
    # Unfixed backends list nothing through a nested virtual and reject the
    # through-virtual publish with 400. The floor is the 1.11.0 dev-window
    # version main reports (crate version 1.10.0 until release-prep bumps
    # it), so the companion gate actually runs against development builds;
    # release branches below the floor skip.
    # Gates tests/pullthrough/test-virtual-nested-members.sh.
    "virtual_nested_members")         echo "1.10.0" ;;
    # maven_prefixes_no_nesting: .meta/prefixes.txt drops entries whose parent
    # prefix is listed (artifact-keeper#4367). Floor is the version main reports
    # in the 1.11.0 dev window, as for virtual_nested_members.
    # Gates tests/formats/test-maven-prefixes.sh.
    "maven_prefixes_no_nesting")      echo "1.10.0" ;;
    # MCP Registry (artifact-keeper#5253). The floor is the version main
    # reports while the format is in development; it keeps lines older than
    # main out. It cannot keep release/1.11.x (1.11.11) out, so the suites
    # also probe the backend (tests/lib/mcp-helpers.sh) and stand down through
    # the mcp_registry_format / mcp_registry_proxy / mcp_registry_later_phase
    # rows of _CAPABILITY_EXEMPTIONS when the probe proves the capability is
    # absent. Phase 2/3 tokens share the floor for the same reason; raise a
    # floor here if a capability ships on a line whose version says otherwise.
    "mcp_registry"|"mcp_registry_proxy"|"mcp_validate"|"mcp_lint"|"mcp_capabilities"|"mcp_holds_route"|"mcp_tombstone"|"mcp_mirror"|"mcp_bundles"|"mcp_namespace_grants") echo "1.11.3" ;;
    *) return 1 ;;
  esac
}

# Skip the current test if the backend doesn't support the named feature.
# Usage:
#   begin_test "Search through remote proxy"
#   require_feature "conan_remote_search_forward" || return
#   ... rest of the test ...
require_feature() {
  local feature="$1"

  # Fast path: branch-aware AK_FEATURES env (issue #65). The release-gate
  # workflow sets AK_BACKEND_BRANCH once per matrix job; feature_flags_init
  # (sourced below) derives AK_FEATURES from that. If we got an explicit
  # answer here we use it and skip the backend probe entirely. Probe-only
  # fallback runs when AK_FEATURES is unset (local dev path).
  if declare -F feature_enabled_via_env >/dev/null 2>&1; then
    feature_enabled_via_env "$feature"
    case $? in
      0)
        # Env says enabled -- but "enabled" here is derived from a coarse
        # BRANCH label, not from the deploy. release-gate.yml maps every
        # backend_tag that does not start 1.1./1.2. to
        # AK_BACKEND_BRANCH=main, so the main bundle claims every main-line
        # feature regardless of which main-line tag is actually deployed.
        # Taking that answer unconditionally marks a feature ENABLED on a
        # backend that predates it: re-running the gate against backend_tag
        # 1.7.0 enabled system_stats_proxy_cache (floor 1.7.1) and the suite
        # hard-failed on missing fields -- a false red on a shipped release.
        # Worse, the two mechanisms disagreed on the same deploy: the
        # format-tests jobs do not set AK_BACKEND_BRANCH, so they took the
        # probe path below and correctly skipped the very same suite.
        #
        # So intersect the two signals: the feature is enabled only when the
        # branch bundle lists it AND the running backend is at or above the
        # version that ships it.
        local _env_min_ver
        if _env_min_ver=$(_feature_min_version "$feature"); then
          local _env_backend_ver
          _env_backend_ver=$(get_backend_version)
          _OBSERVED_BACKEND_VERSION="$_env_backend_ver"
          # An undiscoverable version leaves the env answer standing. Soft-
          # skipping on a failed /health probe is the silent-success class the
          # env layer exists to kill (see tests/lib/feature-flags.sh header),
          # so we do not reintroduce it here.
          if [ "$_env_backend_ver" != "unknown" ] && \
             ! version_ge "$_env_backend_ver" "$_env_min_ver"; then
            # Version shortfall, established against the running deploy: the
            # feature is not in this candidate, so this test has nothing to
            # certify here. Not an environment gap (#396).
            skip_not_applicable "feature '${feature}' ships in backend >= ${_env_min_ver}; candidate reports ${_env_backend_ver} (it is in AK_FEATURES for backend branch '${AK_BACKEND_BRANCH:-?}', which is a coarse branch label, not the deploy)"
            return 1
          fi
        fi
        # Either no version floor is registered for this flag (the env answer
        # is the only signal there is) or the floor is met. Enabled.
        return 0
        ;;
      1)
        # Env says explicitly disabled. Two very different situations reach
        # here and they must not be reported the same way (#396):
        #
        #   a) the running backend is genuinely below the feature's declared
        #      floor. The branch bundle and the deploy agree; the feature does
        #      not exist in this candidate. Fixing the mapping would change
        #      nothing, so this is NOT APPLICABLE, same as the probe path
        #      below. This is the shape a maintenance-line gate takes when the
        #      release branch is mapped to a bundle that predates the feature.
        #
        #   b) anything else -- no floor registered for the flag, or the
        #      backend is at or above the floor and the bundle simply does not
        #      list the feature. That is a stale workflow mapping, the deploy
        #      could have run the test, and it must stay a loud ordinary skip
        #      that the coverage floor reds under the gate.
        local _dis_min_ver _dis_backend_ver
        if _dis_min_ver=$(_feature_min_version "$feature"); then
          _dis_backend_ver=$(get_backend_version)
          _OBSERVED_BACKEND_VERSION="$_dis_backend_ver"
          if [ "$_dis_backend_ver" != "unknown" ] && \
             ! version_ge "$_dis_backend_ver" "$_dis_min_ver"; then
            skip_not_applicable "feature '${feature}' ships in backend >= ${_dis_min_ver}; candidate reports ${_dis_backend_ver} (also absent from AK_FEATURES for backend branch '${AK_BACKEND_BRANCH:-?}')"
            return 1
          fi
        fi
        skip "feature '${feature}' not enabled on backend branch '${AK_BACKEND_BRANCH:-?}' (AK_FEATURES=${AK_FEATURES:-})"
        return 1
        ;;
      2)
        # No env hint. Fall through to backend probe (legacy path).
        ;;
    esac
  fi

  local min_ver
  min_ver=$(_feature_min_version "$feature") || {
    fail "require_feature: unknown feature '$feature' (add to _feature_min_version map in tests/lib/common.sh)"
    return 1
  }
  local backend_ver
  backend_ver=$(get_backend_version)
  _OBSERVED_BACKEND_VERSION="$backend_ver"
  if [ "$backend_ver" = "unknown" ]; then
    _feature_probe_unavailable "$feature"
    return 1
  fi
  if version_ge "$backend_ver" "$min_ver"; then
    return 0
  else
    # A genuine version shortfall stays a SKIP even under RELEASE_GATE=1. The
    # gate is invocable against older backend_tags on purpose (release-gate.yml
    # maps 1.1.*/1.2.* onto their release branches for the feature-flag layer),
    # so a 1.7.x-floor feature legitimately does not exist on such a run and
    # hard-failing it would red the gate for a correct outcome.
    #
    # It is recorded through skip_not_applicable, not plain skip, so end_suite's
    # coverage floor can tell it apart from a provisioning skip (#396). The
    # floor fires on the OUTCOME (zero passes) and cannot see the reason for an
    # individual skip, so before #396 a suite whose every test was gated on an
    # unshipped feature -- the normal state of a maintenance-line gate, since a
    # release branch always lags the features main tests -- was reported as an
    # infrastructure failure. The systemic hazard the floor exists for is
    # unchanged: any suite that skipped for an environment reason and certified
    # nothing still reds the gate.
    skip_not_applicable "feature '${feature}' ships in backend >= ${min_ver}; candidate reports ${backend_ver}"
    return 1
  fi
}

auth_admin() {
  # Wait for backend readiness (handles parallel suite load bursts)
  local _ready=false
  for _i in $(seq 1 15); do
    if curl -sf --max-time 5 "${BASE_URL}/readyz" >/dev/null 2>&1 || \
       curl -sf --max-time 5 "${BASE_URL}/health" >/dev/null 2>&1; then
      _ready=true
      break
    fi
    sleep 2
  done
  if ! $_ready; then
    echo "FATAL: backend not ready at ${BASE_URL} after 30s"
    exit 1
  fi

  local resp=""
  local _attempt
  local _http_status=""
  local _body=""
  local _max="$AUTH_ADMIN_MAX_ATTEMPTS"
  local _delay="$AUTH_ADMIN_RETRY_DELAY"
  for _attempt in $(seq 1 "$_max"); do
    # Capture status + body separately so a 429 / 503 / 401 surfaces in logs.
    # We deliberately drop -f here (it suppresses the body on >=400) so we can
    # report what actually came back instead of an opaque "auth failed".
    local _tmp
    _tmp=$(mktemp)
    _http_status=$(curl -s --max-time 10 -o "$_tmp" -w '%{http_code}' \
      -X POST "${BASE_URL}/api/v1/auth/login" \
      -H "Content-Type: application/json" \
      -d "{\"username\":\"${ADMIN_USER}\",\"password\":\"${ADMIN_PASS}\"}" 2>/dev/null) || _http_status="000"
    _body=$(cat "$_tmp" 2>/dev/null || true)
    rm -f "$_tmp"

    if [ "$_http_status" = "200" ] && [ -n "$_body" ]; then
      resp="$_body"
      break
    fi

    # Truncate body for log output to avoid spamming on large error pages.
    local _body_snip="${_body:0:200}"
    echo "  auth attempt ${_attempt}/${_max} failed (HTTP ${_http_status}, body: ${_body_snip:-<empty>}), retrying in ${_delay}s..."

    # If we got a 429, honor Retry-After when present by waiting a bit longer.
    if [ "$_http_status" = "429" ]; then
      sleep "$(( _delay * 2 ))"
    else
      sleep "$_delay"
    fi
  done
  if [ -z "$resp" ]; then
    echo "FATAL: failed to authenticate as ${ADMIN_USER} at ${BASE_URL} after ${_max} attempts (last HTTP ${_http_status})"
    exit 1
  fi

  ADMIN_TOKEN=$(echo "$resp" | jq -r '.token // .access_token // empty')
  if [ -z "$ADMIN_TOKEN" ]; then
    echo "FATAL: auth response did not contain a token"
    echo "Response: ${resp}"
    exit 1
  fi
  export ADMIN_TOKEN
}

auth_header() {
  echo "Authorization: Bearer ${ADMIN_TOKEN}"
}

# Format-native endpoints (e.g. /conan/, /vscode/, /lfs/, /huggingface/) have
# their own auth middleware that only accepts Basic auth.  Use this header for
# any call that hits a format-native route.
format_auth_header() {
  echo "Authorization: Basic $(printf '%s:%s' "$ADMIN_USER" "$ADMIN_PASS" | base64)"
}

# PUT a file to a format-native endpoint with retry on transient auth/rate-limit
# failures. Echoes the final HTTP status on stdout.
#
# The 1.1.x backend reauthenticates Basic credentials on every format-native
# request via bcrypt(cost=12) inside spawn_blocking. Under back-to-back PUT
# bursts within the same suite (and parallel suites sharing the same admin
# user), the spawn_blocking pool can transiently drop a verify task, surfacing
# as HTTP 401 even though credentials are valid. The 1.2.x backend grew
# RATE_LIMIT_EXEMPT_USERNAMES (#697) to take the admin user off the auth
# bucket, but that exemption was never backported to release/1.1.x, so the
# release-gate (which targets 1.1.6) needs test-side resilience.
#
# Retries on HTTP 401, 429, 503, and network errors. Returns the final status
# so callers can assert success.
#
# Usage:
#   status=$(format_put_with_retry "$URL" "$DATA_FILE" [extra_curl_args...])
format_put_with_retry() {
  local url="$1"
  local data_file="$2"
  shift 2
  local _max="${FORMAT_PUT_MAX_ATTEMPTS:-4}"
  local _delay="${FORMAT_PUT_RETRY_DELAY:-2}"
  local _attempt _status="000"
  for _attempt in $(seq 1 "$_max"); do
    _status=$(curl -s -o /dev/null -w '%{http_code}' $CURL_TIMEOUT -X PUT \
      -H "$(format_auth_header)" \
      -H "Content-Type: application/octet-stream" \
      --data-binary "@${data_file}" \
      "$@" \
      "$url" 2>/dev/null) || _status="000"

    # Success
    if [ "$_status" -ge 200 ] 2>/dev/null && [ "$_status" -lt 300 ] 2>/dev/null; then
      echo "$_status"
      return 0
    fi

    # Non-transient failure: stop retrying
    if [ "$_status" != "401" ] && [ "$_status" != "429" ] && \
       [ "$_status" != "503" ] && [ "$_status" != "000" ]; then
      break
    fi

    if [ "$_attempt" -lt "$_max" ]; then
      sleep "$_delay"
    fi
  done
  echo "$_status"
  return 1
}

# GET from a format-native endpoint with retry on transient auth/rate-limit
# failures. Writes body to OUT_FILE (-) and echoes the final HTTP status.
# Same retry rationale as format_put_with_retry.
#
# Usage:
#   status=$(format_get_with_retry "$URL" "$OUT_FILE")
format_get_with_retry() {
  local url="$1"
  local out_file="${2:-/dev/null}"
  local _max="${FORMAT_PUT_MAX_ATTEMPTS:-4}"
  local _delay="${FORMAT_PUT_RETRY_DELAY:-2}"
  local _attempt _status="000"
  for _attempt in $(seq 1 "$_max"); do
    _status=$(curl -s -o "$out_file" -w '%{http_code}' $CURL_TIMEOUT \
      -H "$(format_auth_header)" \
      "$url" 2>/dev/null) || _status="000"

    if [ "$_status" -ge 200 ] 2>/dev/null && [ "$_status" -lt 300 ] 2>/dev/null; then
      echo "$_status"
      return 0
    fi

    if [ "$_status" != "401" ] && [ "$_status" != "429" ] && \
       [ "$_status" != "503" ] && [ "$_status" != "000" ]; then
      break
    fi

    if [ "$_attempt" -lt "$_max" ]; then
      sleep "$_delay"
    fi
  done
  echo "$_status"
  return 1
}

# Publish a Conan recipe or package revision by PUTting its conanmanifest.txt,
# the last file the Conan client uploads. Echoes the HTTP status.
#
# Since artifact-keeper 1.11.0 (artifact-keeper#4329) a revision's files stay
# unlisted (/latest, /revisions, /search, /files) until its manifest is
# stored, and the manifest is refused with 409 until the files the client's
# integrity checks need are there: conanfile.py for a recipe (plus
# conan_export.tgz when the manifest names exported files), conaninfo.txt and
# conan_package.tgz for a package. A suite that PUTs files by hand must end
# each revision with this call, as the client does. Older backends store the
# manifest as one more file.
#
# FILES_URL is the revision's .../files URL. The manifest lists FILE...
# (default: conanfile.py) with placeholder md5s; the server does not check
# them.
#
# Usage:
#   status=$(conan_publish_revision "${BASE}/revisions/${RREV}/files" [FILE...])
conan_publish_revision() {
  local files_url="$1"
  shift
  [ "$#" -gt 0 ] || set -- conanfile.py
  local manifest
  manifest=$(mktemp "${WORK_DIR:-/tmp}/conanmanifest.XXXXXX")
  {
    echo "1713000000"
    local f
    for f in "$@"; do
      echo "${f}: d41d8cd98f00b204e9800998ecf8427e"
    done
  } > "$manifest"
  local status
  status=$(format_put_with_retry "${files_url}/conanmanifest.txt" "$manifest") || true
  rm -f "$manifest"
  echo "$status"
  [ "$status" -ge 200 ] 2>/dev/null && [ "$status" -lt 300 ] 2>/dev/null
}

# ---------------------------------------------------------------------------
# HTTP helpers
#
# All helpers use the admin Bearer token. They pass through curl's -sf flags
# so callers get a non-zero exit code on HTTP errors, which works well with
# set -euo pipefail. Wrap calls in `if` or `|| true` when a non-2xx response
# is expected.
# ---------------------------------------------------------------------------

# All curl calls use --max-time to prevent indefinite hangs in CI.
CURL_TIMEOUT="--max-time 60 --connect-timeout 10"

# Array form of the same flags. CURL_TIMEOUT is a bare word-split string, so
# every call site that uses it reports SC2086 under shellcheck. New scripts
# should expand "${CURL_TIMEOUT_ARGS[@]}" instead and stay clean at default
# severity. The string form is kept because ~150 existing call sites use it.
# shellcheck disable=SC2034 # consumed by tests that source this file
CURL_TIMEOUT_ARGS=(--max-time 60 --connect-timeout 10)

api_get() {
  local path="$1"; shift
  curl -sf $CURL_TIMEOUT -H "$(auth_header)" "$@" "${BASE_URL}${path}"
}

# fetch_all_pages PATH OUT_FILE [HEADER]
#
# Walk a paginated `{items, pagination: {page, per_page, total, total_pages}}`
# listing (users, repositories, ...) page by page at per_page=100 and write
# every item into OUT_FILE as `{"items": [...]}`. A suite that looks for its
# own fixture in page 1 of a listing passes on a fresh gate install and fails
# on any instance holding more than 20 rows of prior state
# (artifact-keeper-test#725); this reads all of them.
#
# HEADER is passed to curl as one -H (e.g. "$(auth_header)"); omit it for an
# anonymous listing. A bare JSON array answer is accepted as a single page.
# Sets FETCH_ALL_STATUS to the last HTTP status. Returns 0 when every page
# answered 200; otherwise returns 1 with that page's body left in OUT_FILE,
# so a caller can still judge a 401/403 the way it judged page 1 before.
# Stops after FETCH_ALL_MAX_PAGES (default 200) pages.
fetch_all_pages() {
  local path="$1" out="$2" header="${3:-}"
  local sep='?' page=1 total_pages=1 max="${FETCH_ALL_MAX_PAGES:-200}"
  local tmp="${out}.page" acc="${out}.acc"
  local -a args
  [[ "$path" == *\?* ]] && sep='&'
  printf '[]' > "$acc"
  FETCH_ALL_STATUS=000
  while :; do
    args=(-s -o "$tmp" -w '%{http_code}' "${CURL_TIMEOUT_ARGS[@]}")
    [ -n "$header" ] && args+=(-H "$header")
    FETCH_ALL_STATUS=$(curl "${args[@]}" "${BASE_URL}${path}${sep}page=${page}&per_page=100" 2>/dev/null) \
      || FETCH_ALL_STATUS=000
    if [ "$FETCH_ALL_STATUS" != "200" ]; then
      mv -f "$tmp" "$out" 2>/dev/null || : > "$out"
      rm -f "$acc"
      return 1
    fi
    if ! jq -s '.[0] + (.[1] | if type == "array" then . else (.items // []) end)' \
        "$acc" "$tmp" > "${acc}.next" 2>/dev/null; then
      mv -f "$tmp" "$out"
      rm -f "$acc" "${acc}.next"
      return 1
    fi
    mv -f "${acc}.next" "$acc"
    total_pages=$(jq -r 'if type == "object" then (.pagination.total_pages // 1) else 1 end' "$tmp" 2>/dev/null) || total_pages=1
    [[ "$total_pages" =~ ^[0-9]+$ ]] || total_pages=1
    if [ "$page" -ge "$total_pages" ] || [ "$page" -ge "$max" ]; then
      break
    fi
    page=$(( page + 1 ))
  done
  jq '{items: .}' "$acc" > "$out"
  rm -f "$acc" "$tmp"
  return 0
}

# api_get_with_retry - GET an idempotent management-API endpoint with a bounded
# retry-with-backoff on TRANSIENT failures only. On success it echoes the
# response body on stdout and returns 0, so it is a drop-in replacement for
# `api_get` in `if resp=$(...); then`-style call sites.
#
# Why this exists (the test-sbt.sh "List artifacts" flake, ak-test):
#   The plain `api_get` uses `curl -sf`, which exits non-zero on ANY >=400 and
#   discards the response body. When ~25 format suites run in parallel in the
#   `format-tests (jvm)` gate job they saturate the backend's tokio runtime
#   (the known worker-starvation / availability issue: uncapped CPU work such
#   as bcrypt(cost=12) on basic-auth format calls bypasses the auth semaphore).
#   A GET that races peak saturation can transiently come back 503/502 (pool
#   exhausted / shed) or 000 (request exceeded its time budget) even though the
#   data is fine -- the very next attempt succeeds. With bare `api_get` that one
#   transient blip hard-fails the suite ("GET .../artifacts returned error"),
#   which is a retry-hope flake, not a real defect: the GET is idempotent and
#   SHOULD be retried, exactly as format_get_with_retry / create_repo / login_as
#   already do for their transient classes.
#
# Retry policy (deliberately narrow so we never mask a real bug):
#   - Retry ONLY on transient-class statuses: 000 (network/timeout) and the 5xx
#     range (500-599: 502/503/504 plus any residual 5xx).
#   - DO NOT retry on 2xx (success) or 4xx (real client/auth/not-found errors):
#     those are deterministic and a retry would just hide a genuine failure. A
#     404/403/wrong-content surfaces immediately.
#   - On a non-2xx final outcome, return 1 AND emit a precise diagnostic to
#     stderr (final HTTP status + body snippet) so the failure is never opaque
#     the way bare `curl -sf` made it.
#
# Knobs: API_GET_MAX_ATTEMPTS (default 4), API_GET_RETRY_DELAY (default 2s,
# applied with linear backoff: delay * attempt).
#
# Usage:
#   if resp=$(api_get_with_retry "/api/v1/repositories/${KEY}/artifacts"); then
#     assert_contains "$resp" "$MODULE_NAME" "..."
#   else
#     fail "GET .../artifacts returned error"
#   fi
api_get_with_retry() {
  local path="$1"; shift
  local _max="${API_GET_MAX_ATTEMPTS:-4}"
  local _delay="${API_GET_RETRY_DELAY:-2}"
  local _attempt _status="000" _body_file _body=""
  _body_file=$(mktemp)
  for _attempt in $(seq 1 "$_max"); do
    _status=$(curl -s $CURL_TIMEOUT -o "$_body_file" -w '%{http_code}' \
      -H "$(auth_header)" "$@" "${BASE_URL}${path}" 2>/dev/null) || _status="000"

    # Success: 2xx -> emit body, return 0.
    if [ "$_status" -ge 200 ] 2>/dev/null && [ "$_status" -lt 300 ] 2>/dev/null; then
      cat "$_body_file"
      rm -f "$_body_file"
      return 0
    fi

    # Transient class -> retry. Everything else (4xx, other non-5xx) is a real,
    # deterministic failure: stop immediately so we don't mask a bug.
    local _transient=false
    if [ "$_status" = "000" ] || \
       { [ "$_status" -ge 500 ] 2>/dev/null && [ "$_status" -le 599 ] 2>/dev/null; }; then
      _transient=true
    fi
    if [ "$_transient" != true ]; then
      break
    fi

    if [ "$_attempt" -lt "$_max" ]; then
      sleep "$(( _delay * _attempt ))"
    fi
  done

  _body=$(head -c 400 "$_body_file" 2>/dev/null || true)
  rm -f "$_body_file"
  # _attempt holds the loop index of the last attempt made. A deterministic
  # (non-transient) status breaks the loop early, so this reports the real
  # number of requests issued rather than the configured ceiling.
  echo "api_get_with_retry ${path} failed after ${_attempt} attempt(s) (max ${_max}): HTTP ${_status} body=${_body}" >&2
  return 1
}

# Create a test user (admin auth) and echo the new user's UUID on stdout.
# On failure, echoes empty string and the response body to stderr.
#
# Usage:
#   USER_ID=$(create_test_user "$USERNAME" "$PASSWORD" "$EMAIL")
create_test_user() {
  local username="$1"
  local password="$2"
  local email="$3"
  local resp
  resp=$(api_post "/api/v1/users" \
    "{\"username\":\"${username}\",\"password\":\"${password}\",\"email\":\"${email}\"}" 2>/dev/null) || true
  local uid
  uid=$(echo "$resp" | jq -r '.user.id // .id // empty')
  if [ -z "$uid" ] || [ "$uid" = "null" ]; then
    echo "create_test_user failed: ${resp:0:200}" >&2
    echo ""
    return 1
  fi
  echo "$uid"
}

# Create a test user (admin auth) with bounded retry-on-transient, echoing
# the new user's UUID on stdout. Returns 0 on success, 1 after retries.
#
# Why this exists (release-gate flake #1):
#   Several security suites create a throwaway user as a SETUP step
#   (token-revocation, lockout, force-password-change). User creation hashes
#   the password with bcrypt in spawn_blocking. Under fleet-concurrent load
#   the backend's blocking pool / worker runtime can be momentarily starved
#   (the known availability worker-starvation issue: uncapped CPU-bound auth
#   work on the tokio runtime), so an otherwise-valid admin POST
#   /api/v1/users can transiently return 5xx or drop the connection
#   (curl exit -> 000). The plain api_post helper uses `curl -sf`, which
#   collapses any non-2xx into a bare non-zero exit with no body and NO
#   retry, so a single transient blip fails the whole suite at setup time
#   ("could not create force-password-change test user").
#
#   This helper retries ONLY the transient class (HTTP 5xx and network 000).
#   Real client errors (400 invalid payload, 409 username taken, 401/403
#   auth) are returned immediately and NOT masked -- a duplicate-username or
#   a malformed request is a genuine test bug, not a flake.
#
# Accepts EITHER the 3-arg short form (username password email) or a 4th arg
# giving a full JSON body (so callers that also set display_name reuse the
# same retry logic). The body, if given, must be a complete JSON object.
#
# Tunables (shared budget feel with create_repo / login_as):
#   CREATE_USER_MAX_ATTEMPTS  default 4
#   CREATE_USER_RETRY_DELAY   default 1 (seconds; doubled each attempt)
#
# Usage:
#   USER_ID=$(create_test_user_with_retry "$USER" "$PASS" "$EMAIL") || fail ...
#   USER_ID=$(create_test_user_with_retry "$USER" "$PASS" "$EMAIL" "$JSON") || fail ...
create_test_user_with_retry() {
  local username="$1"
  local password="$2"
  local email="$3"
  local body="${4:-}"
  if [ -z "$body" ]; then
    body="{\"username\":\"${username}\",\"password\":\"${password}\",\"email\":\"${email}\"}"
  fi
  local _max="${CREATE_USER_MAX_ATTEMPTS:-4}"
  local _delay="${CREATE_USER_RETRY_DELAY:-1}"
  local _attempt _status _tmp _resp uid=""
  for _attempt in $(seq 1 "$_max"); do
    _tmp=$(mktemp)
    _status=$(curl -s $CURL_TIMEOUT -o "$_tmp" -w '%{http_code}' \
      -X POST -H "$(auth_header)" -H 'Content-Type: application/json' \
      -d "$body" "${BASE_URL}/api/v1/users" 2>/dev/null) || _status="000"
    _resp=$(cat "$_tmp" 2>/dev/null || true)
    rm -f "$_tmp"

    if [ "$_status" -ge 200 ] 2>/dev/null && [ "$_status" -lt 300 ] 2>/dev/null; then
      uid=$(echo "$_resp" | jq -r '.user.id // .id // .user_id // empty' 2>/dev/null) || uid=""
      if [ -n "$uid" ] && [ "$uid" != "null" ]; then
        echo "$uid"
        return 0
      fi
      # 2xx but no id: a contract break, not a transient blip. Don't retry.
      echo "create_test_user_with_retry: ${username} got HTTP ${_status} but no id: ${_resp:0:200}" >&2
      echo ""
      return 1
    fi

    # Retry ONLY transient class: network 000 or any 5xx. Everything else
    # (4xx) is a real failure surfaced immediately.
    if [ "$_status" != "000" ] && { [ "$_status" -lt 500 ] 2>/dev/null || [ "$_status" -ge 600 ] 2>/dev/null; }; then
      echo "create_test_user_with_retry: ${username} non-transient HTTP ${_status}: ${_resp:0:200}" >&2
      echo ""
      return 1
    fi

    if [ "$_attempt" -lt "$_max" ]; then
      echo "  create-user ${username} attempt ${_attempt}/${_max} transient HTTP ${_status}, retrying in ${_delay}s..." >&2
      sleep "$_delay"
      _delay=$(( _delay * 2 ))
    fi
  done
  echo "create_test_user_with_retry: ${username} failed after ${_max} attempts (last HTTP ${_status})" >&2
  echo ""
  return 1
}

# ---------------------------------------------------------------------------
# create_dedicated_admin / cleanup_dedicated_admin
#
# Release-gate flake fix (shared-admin credential poisoning):
#   The gate runs ~25 suites in parallel, ALL authenticating as the same
#   global admin (ADMIN_USER/ADMIN_PASS). Any suite that mutates the shared
#   admin's own auth state -- changes its password, flips its roles,
#   deactivates it, or revokes its tokens -- trips the backend's credential
#   invalidation (services/auth/credential_invalidations.rs). That
#   invalidates the admin's JWT process-wide, so EVERY other concurrently
#   running suite's ADMIN_TOKEN starts returning "401 Invalid or expired
#   token" -> non-deterministic 401 cascades across the whole gate.
#
#   A suite that needs to exercise admin-self mutations (password recovery,
#   role flip, self-deactivation) must do so on a THROWAWAY admin identity,
#   never on the shared one. create_dedicated_admin mints such a user using
#   the global admin token (which it does NOT mutate), and echoes the new
#   admin's UUID on stdout. The throwaway admin is created with
#   is_admin:true so it has the same admin authority as the shared admin and
#   can hit admin-only routes / be used wherever the shared admin was.
#
#   The caller's global ADMIN_TOKEN is unaffected throughout: we only POST
#   /users (create) and never touch /users/{global_admin_id}.
#
# Output / contract (mirrors create_test_user_with_retry):
#   - echoes the new admin's UUID on stdout, returns 0 on success
#   - echoes "" and a diagnostic to stderr, returns 1 on failure
#   - retries ONLY the transient class (network 000 / HTTP 5xx); real 4xx
#     (e.g. 409 duplicate, 403 authz) are surfaced immediately
#
# The username/password/email are derived from RUN_ID + $$ so they are
# unique per suite invocation and cannot collide across parallel suites.
#
# Usage:
#   ADMIN2_USER="e2e-dedadmin-${RUN_ID}-$$"
#   ADMIN2_PASS="DedAdmin_${RUN_ID:0:8}_Aa1!"
#   ADMIN2_ID=$(create_dedicated_admin "$ADMIN2_USER" "$ADMIN2_PASS") || fail ...
#   add_exit_handler "cleanup_dedicated_admin $ADMIN2_ID"
#
# Or let it generate the credentials for you and read them back via the
# convenience globals it exports (DEDICATED_ADMIN_USER / _PASS / _ID):
#   create_dedicated_admin >/dev/null || fail "could not create dedicated admin"
#   add_exit_handler "cleanup_dedicated_admin ${DEDICATED_ADMIN_ID}"
create_dedicated_admin() {
  # Generate unique, policy-compliant credentials when not supplied. The
  # backend password policy wants >=12 chars + mixed case + digit + symbol;
  # the suffix guarantees all four classes regardless of RUN_ID contents.
  local label="${3:-dedadmin}"
  local username="${1:-e2e-${label}-${RUN_ID}-$$}"
  local password="${2:-Ded_${RUN_ID:0:8}_$$_Aa1!}"
  local email="${username}@e2e.local"

  # Export the resolved identity so callers that did not pass explicit args
  # can still recover the credentials (and so the cleanup handler can be
  # registered without recomputing them).
  DEDICATED_ADMIN_USER="$username"
  DEDICATED_ADMIN_PASS="$password"
  export DEDICATED_ADMIN_USER DEDICATED_ADMIN_PASS

  local body
  body="{\"username\":\"${username}\",\"password\":\"${password}\",\"email\":\"${email}\",\"display_name\":\"E2E Dedicated Admin\",\"is_admin\":true}"

  local _max="${CREATE_USER_MAX_ATTEMPTS:-4}"
  local _delay="${CREATE_USER_RETRY_DELAY:-1}"
  local _attempt _status _tmp _resp uid=""
  for _attempt in $(seq 1 "$_max"); do
    _tmp=$(mktemp)
    # Uses the GLOBAL admin token via auth_header(); creating a user does not
    # mutate the global admin, so its JWT stays valid for concurrent suites.
    _status=$(curl -s $CURL_TIMEOUT -o "$_tmp" -w '%{http_code}' \
      -X POST -H "$(auth_header)" -H 'Content-Type: application/json' \
      -d "$body" "${BASE_URL}/api/v1/users" 2>/dev/null) || _status="000"
    _resp=$(cat "$_tmp" 2>/dev/null || true)
    rm -f "$_tmp"

    if [ "$_status" -ge 200 ] 2>/dev/null && [ "$_status" -lt 300 ] 2>/dev/null; then
      uid=$(echo "$_resp" | jq -r '.user.id // .id // .user_id // empty' 2>/dev/null) || uid=""
      if [ -n "$uid" ] && [ "$uid" != "null" ]; then
        DEDICATED_ADMIN_ID="$uid"
        export DEDICATED_ADMIN_ID
        echo "$uid"
        return 0
      fi
      echo "create_dedicated_admin: ${username} got HTTP ${_status} but no id: ${_resp:0:200}" >&2
      echo ""
      return 1
    fi

    # Retry ONLY transient class: network 000 or any 5xx.
    if [ "$_status" != "000" ] && { [ "$_status" -lt 500 ] 2>/dev/null || [ "$_status" -ge 600 ] 2>/dev/null; }; then
      echo "create_dedicated_admin: ${username} non-transient HTTP ${_status}: ${_resp:0:200}" >&2
      echo ""
      return 1
    fi

    if [ "$_attempt" -lt "$_max" ]; then
      echo "  create-dedicated-admin ${username} attempt ${_attempt}/${_max} transient HTTP ${_status}, retrying in ${_delay}s..." >&2
      sleep "$_delay"
      _delay=$(( _delay * 2 ))
    fi
  done
  echo "create_dedicated_admin: ${username} failed after ${_max} attempts (last HTTP ${_status})" >&2
  echo ""
  return 1
}

# Delete a throwaway admin created by create_dedicated_admin. Best-effort:
# re-authenticates as the global admin first (in case the suite rotated its
# own ADMIN_TOKEN while testing), then DELETEs the user. Safe to call with an
# empty/invalid id (no-op). Intended for use with add_exit_handler so an
# interrupted run leaves no dangling admin users.
#
# Usage:
#   add_exit_handler "cleanup_dedicated_admin $ADMIN2_ID"
cleanup_dedicated_admin() {
  local uid="${1:-${DEDICATED_ADMIN_ID:-}}"
  if [ -z "$uid" ] || [ "$uid" = "null" ]; then
    return 0
  fi
  auth_admin > /dev/null 2>&1 || true
  api_delete "/api/v1/users/${uid}" > /dev/null 2>&1 || true
}

# Log in as the named user and echo the access_token on stdout.
# On failure, echoes empty string and the response body to stderr.
#
# Retries on HTTP 429 (auth rate-limit) because non-admin users are not in
# RATE_LIMIT_EXEMPT_USERNAMES. When parallel suites burst-call /auth/login
# (e.g. test-idor creates two users + logs one in, all in <1s), the bucket
# can momentarily refuse the login that immediately follows. Same retry
# budget as auth_admin: 5x3s = 15s. 429s honor a doubled delay.
#
# Usage:
#   USER_TOKEN=$(login_as "$USERNAME" "$PASSWORD")
login_as() {
  local username="$1"
  local password="$2"
  local _max="${LOGIN_AS_MAX_ATTEMPTS:-5}"
  local _delay="${LOGIN_AS_RETRY_DELAY:-3}"
  local _attempt _http_status _body _tmp tok=""
  for _attempt in $(seq 1 "$_max"); do
    _tmp=$(mktemp)
    _http_status=$(curl -s $CURL_TIMEOUT -o "$_tmp" -w '%{http_code}' \
      -X POST -H "Content-Type: application/json" \
      -d "{\"username\":\"${username}\",\"password\":\"${password}\"}" \
      "${BASE_URL}/api/v1/auth/login" 2>/dev/null) || _http_status="000"
    _body=$(cat "$_tmp" 2>/dev/null || true)
    rm -f "$_tmp"

    if [ "$_http_status" = "200" ] && [ -n "$_body" ]; then
      tok=$(echo "$_body" | jq -r '.access_token // .token // empty')
      if [ -n "$tok" ] && [ "$tok" != "null" ]; then
        echo "$tok"
        return 0
      fi
    fi

    # Only retry on transient 429 / 503 / network. 401/400 are real failures.
    if [ "$_http_status" != "429" ] && [ "$_http_status" != "503" ] && [ "$_http_status" != "000" ]; then
      break
    fi
    if [ "$_attempt" -lt "$_max" ]; then
      if [ "$_http_status" = "429" ]; then
        sleep "$(( _delay * 2 ))"
      else
        sleep "$_delay"
      fi
    fi
  done
  echo "login_as failed for ${username} after ${_max} attempts (last HTTP ${_http_status}): ${_body:0:200}" >&2
  echo ""
  return 1
}

api_post() {
  local path="$1"
  local data="${2:-}"
  shift; shift 2>/dev/null || true
  if [ -n "$data" ]; then
    curl -sf $CURL_TIMEOUT -X POST \
      -H "$(auth_header)" \
      -H "Content-Type: application/json" \
      -d "$data" "$@" "${BASE_URL}${path}"
  else
    curl -sf $CURL_TIMEOUT -X POST \
      -H "$(auth_header)" "$@" "${BASE_URL}${path}"
  fi
}

# api_post_capture PATH [DATA] [EXTRA_CURL_ARGS...]
#
# Same request as api_post, but a non-2xx answer keeps its status and body.
# api_post uses `curl -sf`, which throws the body away on any >= 400, so a
# caller can only say "rejected" and has to guess why (artifact-keeper#5196:
# the webhook signing suites blamed the SSRF allow-list for what was really
# "webhook secret signing is not enabled on this deployment").
#
# Sets two globals instead of printing:
#   API_STATUS  HTTP status code, or "000" when no response arrived
#   API_BODY    response body (may be empty)
# Returns 0 on a 2xx status, 1 otherwise.
#
# Call it directly (`if api_post_capture ...; then`), never inside $(...): a
# command substitution runs in a subshell and the globals would be lost.
API_STATUS=""
API_BODY=""
api_post_capture() {
  local path="$1"
  local data="${2:-}"
  shift; shift 2>/dev/null || true
  local out
  if [ -n "$data" ]; then
    out=$(curl -s "${CURL_TIMEOUT_ARGS[@]}" -X POST -w '\n%{http_code}' \
      -H "$(auth_header)" \
      -H "Content-Type: application/json" \
      -d "$data" "$@" "${BASE_URL}${path}" 2>/dev/null) || true
  else
    out=$(curl -s "${CURL_TIMEOUT_ARGS[@]}" -X POST -w '\n%{http_code}' \
      -H "$(auth_header)" "$@" "${BASE_URL}${path}" 2>/dev/null) || true
  fi
  API_STATUS="${out##*$'\n'}"
  API_BODY="${out%$'\n'*}"
  # No newline at all means curl printed nothing, not even the -w status.
  if [ "$API_BODY" = "$out" ]; then
    API_BODY=""
  fi
  case "$API_STATUS" in
    2[0-9][0-9]) return 0 ;;
    [0-9][0-9][0-9]) return 1 ;;
    *) API_STATUS="000"; return 1 ;;
  esac
}

api_put() {
  local path="$1"
  local data="${2:-}"
  shift; shift 2>/dev/null || true
  if [ -n "$data" ]; then
    curl -sf $CURL_TIMEOUT -X PUT \
      -H "$(auth_header)" \
      -H "Content-Type: application/json" \
      -d "$data" "$@" "${BASE_URL}${path}"
  else
    curl -sf $CURL_TIMEOUT -X PUT \
      -H "$(auth_header)" "$@" "${BASE_URL}${path}"
  fi
}

api_delete() {
  local path="$1"; shift
  curl -sf $CURL_TIMEOUT -X DELETE -H "$(auth_header)" "$@" "${BASE_URL}${path}"
}

api_upload() {
  local path="$1"
  local file="$2"
  local content_type="${3:-application/octet-stream}"
  curl -sf $CURL_TIMEOUT -X PUT \
    -H "$(auth_header)" \
    -H "Content-Type: ${content_type}" \
    --data-binary "@${file}" \
    "${BASE_URL}${path}"
}

# ---------------------------------------------------------------------------
# Repository helpers
# ---------------------------------------------------------------------------

# create_repo KEY FORMAT [REPO_TYPE] [UPSTREAM_URL]
#
# Creates a repository via POST /api/v1/repositories. The previous version
# called `api_post ... > /dev/null` which used `curl -sf`: any non-2xx
# returned non-zero with the body discarded, so callers (`fail "could not
# create local OCI repo"`) had no signal about WHY the call failed.
#
# This rewrite adds two things:
#   1. Visibility: on failure, print "create_repo <key> (format=... type=...)
#      failed: HTTP <status> body=<body-snippet>" to stderr so the test
#      log shows what the server actually said.
#   2. Resilience: retry on the same transient class as
#      format_put_with_retry (HTTP 401, 429, 503, network 000). The
#      release/1.1.x admin path bcrypt-reauths every basic-auth call in
#      spawn_blocking and can transiently drop a verify task under burst
#      load. The 1.2.x backend grew RATE_LIMIT_EXEMPT_USERNAMES (#697) to
#      take the admin user off the auth bucket, but that exemption was
#      never backported to release/1.1.x. We saw this exact failure mode
#      on v1.1.9-rc.5's release-gate run #25466619896: an identical
#      create_local_repo "...." "docker" call PASSED in test-oci.sh and
#      then FAILED 4 seconds later in test-oci-remote.sh against the same
#      backend pod, with no distinguishing payload difference.
#
# Returns 0 on success, 1 on final failure (after retries exhausted).
create_repo() {
  local key="$1"
  local format="$2"
  local repo_type="${3:-local}"
  local upstream_url="${4:-}"

  local payload
  payload="{\"key\":\"${key}\",\"name\":\"${key}\",\"format\":\"${format}\",\"repo_type\":\"${repo_type}\",\"is_public\":true"
  if [ -n "$upstream_url" ]; then
    payload="${payload},\"upstream_url\":\"${upstream_url}\""
  fi
  payload="${payload}}"

  local _max="${CREATE_REPO_MAX_ATTEMPTS:-4}"
  local _delay="${CREATE_REPO_RETRY_DELAY:-2}"
  local _attempt _status="000" _body_file _body=""
  _body_file=$(mktemp)
  for _attempt in $(seq 1 "$_max"); do
    _status=$(curl -s -o "$_body_file" -w '%{http_code}' $CURL_TIMEOUT \
      -X POST \
      -H "$(auth_header)" \
      -H "Content-Type: application/json" \
      -d "$payload" \
      "${BASE_URL}/api/v1/repositories" 2>/dev/null) || _status="000"

    # Success: 2xx
    if [ "$_status" -ge 200 ] 2>/dev/null && [ "$_status" -lt 300 ] 2>/dev/null; then
      rm -f "$_body_file"
      return 0
    fi

    # Non-transient failure: stop retrying.
    if [ "$_status" != "401" ] && [ "$_status" != "429" ] && \
       [ "$_status" != "503" ] && [ "$_status" != "000" ]; then
      break
    fi

    if [ "$_attempt" -lt "$_max" ]; then
      sleep "$_delay"
    fi
  done

  _body=$(head -c 400 "$_body_file" 2>/dev/null || true)
  rm -f "$_body_file"
  echo "create_repo ${key} (format=${format} type=${repo_type}) failed: HTTP ${_status} body=${_body}" >&2
  return 1
}

create_local_repo() {
  create_repo "$1" "$2" "local"
}

# grant_repo_permission PRINCIPAL_TYPE PRINCIPAL_ID REPO_KEY ACTIONS_JSON
#
# Give a user or service account a permission on a repository, as the current
# admin ('["read","write"]'). A promotion takes a grant on its target even when
# the target is public (GHSA-gj2p-hv3v-g2cr): an admin that did not create the
# target, such as a four-eyes approver, or a service account token, needs one.
# Before that fix a public target passed without one, so granting is harmless
# on every line. Returns 0 on a 2xx.
grant_repo_permission() {
  local ptype="$1" pid="$2" key="$3" actions="$4" repo_id status
  repo_id=$(curl -s $CURL_TIMEOUT -H "$(auth_header)" "${BASE_URL}/api/v1/repositories/${key}" 2>/dev/null \
    | jq -r '.id // empty' 2>/dev/null) || repo_id=""
  if [ -z "$repo_id" ]; then
    echo "grant_repo_permission: repository ${key} not found" >&2
    return 1
  fi
  status=$(curl -s -o /dev/null -w '%{http_code}' $CURL_TIMEOUT -X POST \
    -H "$(auth_header)" -H "Content-Type: application/json" \
    -d "$(jq -cn --arg pt "$ptype" --arg p "$pid" --arg r "$repo_id" --argjson a "$actions" \
          '{principal_type:$pt,principal_id:$p,target_type:"repository",target_id:$r,actions:$a}')" \
    "${BASE_URL}/api/v1/permissions" 2>/dev/null) || status="000"
  if [ "${status:0:1}" != "2" ]; then
    echo "grant_repo_permission: ${ptype} ${pid} on ${key} failed: HTTP ${status}" >&2
    return 1
  fi
}

# ---------------------------------------------------------------------------
# User / group helpers
#
# The backend's group membership endpoints expect user UUIDs, not usernames:
#   POST   /api/v1/groups/{id}/members   { "user_ids": ["<uuid>", ...] }
#   DELETE /api/v1/groups/{id}/members   { "user_ids": ["<uuid>", ...] }
# Tests typically know the username (because they just created the user),
# so these helpers resolve the username to a UUID and send the correct shape.
# ---------------------------------------------------------------------------

# resolve_user_id_by_username USERNAME
# Looks up a user by exact username via /api/v1/users?search=<name> and prints
# the matching user's UUID on stdout. Returns 1 if no exact match is found.
resolve_user_id_by_username() {
  local username="$1"
  local resp
  if ! resp=$(api_get "/api/v1/users?search=${username}&per_page=100" 2>/dev/null); then
    return 1
  fi
  local id
  id=$(echo "$resp" | jq -r --arg u "$username" '.items[]? | select(.username == $u) | .id' | head -n1)
  if [ -z "$id" ] || [ "$id" = "null" ]; then
    return 1
  fi
  echo "$id"
}

# add_group_members GROUP_ID USERNAME [USERNAME ...]
# Resolves each username to a UUID and POSTs the user_ids array to the
# group's members endpoint. Returns non-zero if any username cannot be
# resolved or the API call fails.
add_group_members() {
  local group_id="$1"
  shift
  local ids=()
  local username
  for username in "$@"; do
    local uid
    if ! uid=$(resolve_user_id_by_username "$username"); then
      echo "  resolve_user_id_by_username: no user found for '${username}'"
      return 1
    fi
    ids+=("$uid")
  done
  local payload
  payload=$(printf '%s\n' "${ids[@]}" | jq -R . | jq -s '{user_ids: .}')
  api_post "/api/v1/groups/${group_id}/members" "$payload"
}

# remove_group_members GROUP_ID USERNAME [USERNAME ...]
# Resolves usernames to UUIDs and DELETEs the user_ids array from the
# group's members endpoint. The backend expects a JSON body on DELETE,
# which is why we cannot simply use api_delete with a path suffix.
remove_group_members() {
  local group_id="$1"
  shift
  local ids=()
  local username
  for username in "$@"; do
    local uid
    if ! uid=$(resolve_user_id_by_username "$username"); then
      echo "  resolve_user_id_by_username: no user found for '${username}'"
      return 1
    fi
    ids+=("$uid")
  done
  local payload
  payload=$(printf '%s\n' "${ids[@]}" | jq -R . | jq -s '{user_ids: .}')
  curl -sf $CURL_TIMEOUT -X DELETE \
    -H "$(auth_header)" \
    -H "Content-Type: application/json" \
    -d "$payload" \
    "${BASE_URL}/api/v1/groups/${group_id}/members"
}

# ---------------------------------------------------------------------------
# Test framework
#
# Usage pattern:
#   begin_suite "my-format"
#   begin_test "Upload package"
#   <do stuff, call pass or fail>
#   begin_test "Download package"
#   <do stuff, call pass or fail>
#   end_suite   # exits non-zero if any failures
#
# IMPORTANT: fail() does NOT exit. It records the failure and the suite
# continues. This lets a single suite run many tests even if some fail.
# If you run commands that might fail, guard them with `if` or `|| true`
# so set -euo pipefail does not abort the script before you call fail().
# ---------------------------------------------------------------------------

begin_suite() {
  _SUITE_NAME="$1"
  _SUITE_START=$(date +%s)
  _PASS_COUNT=0
  _FAIL_COUNT=0
  _SKIP_COUNT=0
  _NA_COUNT=0
  _INFRA_COUNT=0
  _OBSERVED_BACKEND_VERSION=""
  _JUNIT_CASES=""
  echo "========================================"
  echo "  Suite: ${_SUITE_NAME}"
  echo "  Run ID: ${RUN_ID}"
  echo "  Target: ${BASE_URL}"
  echo "========================================"
}

begin_test() {
  _TEST_NAME="$1"
  _TEST_START=$(date +%s)
  echo ""
  echo "--- ${_TEST_NAME} ---"
}

pass() {
  local duration=$(( $(date +%s) - _TEST_START ))
  _PASS_COUNT=$(( _PASS_COUNT + 1 ))
  local xml_name
  xml_name=$(_xml_escape "$_TEST_NAME")
  local xml_suite
  xml_suite=$(_xml_escape "$_SUITE_NAME")
  _JUNIT_CASES="${_JUNIT_CASES}  <testcase name=\"${xml_name}\" classname=\"${xml_suite}\" time=\"${duration}\"/>
"
  echo "  PASS (${duration}s)"
}

fail() {
  # Usage: fail <msg> [body]
  #
  # The optional <body> emits as a CDATA section inside the JUnit
  # <failure> element so dashboards (Jenkins, ReportPortal, GitHub
  # test reporter) render multi-line diagnostic context instead of
  # truncating the message attribute at ~120 chars. Use it for
  # response snippets, scan ids, kubectl commands, anything an
  # operator needs to triage without re-running the gate.
  local msg="${1:-assertion failed}"
  local body="${2:-}"
  local duration=$(( $(date +%s) - _TEST_START ))
  _FAIL_COUNT=$(( _FAIL_COUNT + 1 ))
  local xml_name
  xml_name=$(_xml_escape "$_TEST_NAME")
  local xml_suite
  xml_suite=$(_xml_escape "$_SUITE_NAME")
  local xml_msg
  xml_msg=$(_xml_escape "$msg")
  if [ -n "$body" ]; then
    # Defuse any embedded "]]>" so the CDATA terminator cannot be
    # injected via a response snippet that happens to contain it.
    local safe_body="${body//]]>/]]]]><![CDATA[>}"
    _JUNIT_CASES="${_JUNIT_CASES}  <testcase name=\"${xml_name}\" classname=\"${xml_suite}\" time=\"${duration}\">
    <failure message=\"${xml_msg}\"><![CDATA[${safe_body}]]></failure>
  </testcase>
"
  else
    _JUNIT_CASES="${_JUNIT_CASES}  <testcase name=\"${xml_name}\" classname=\"${xml_suite}\" time=\"${duration}\">
    <failure message=\"${xml_msg}\"/>
  </testcase>
"
  fi
  echo "  FAIL: ${msg} (${duration}s)"
  if [ -n "$body" ]; then
    echo "$body" | sed 's/^/    /'
  fi
  # NOTE: does NOT exit. end_suite handles the final exit code.
}

# fail_fatal - Record a failed PRECONDITION and abort the suite immediately.
#
# Usage: fail_fatal <msg> [body]     (same arguments as fail)
#
# Why this exists:
#   fail() deliberately does not exit, which is correct for independent
#   assertions: one bad assertion should not hide the twenty after it. It is
#   the wrong default for a step whose job is to ESTABLISH STATE that later
#   tests read -- a recorded baseline count, an artifact id, a captured token.
#   When such a step fails, the variable it was supposed to set is never
#   assigned, and under `set -u` the suite dies at whichever later line first
#   dereferences it. The operator then sees an opaque
#       "line 139: BEFORE_COUNT: unbound variable"
#   instead of the real failure, possibly minutes later and several tests
#   downstream, with no JUnit case for the step that actually broke.
#
#   Observed for real on the 1.7.2-rc.1 release candidate: crash-backend-kill
#   failed "Record artifact count before kill" at 14:47:47, then reported
#   itself four minutes later as `BEFORE_COUNT: unbound variable` on line 139.
#   The real cause was buried; triage started in the wrong place.
#
# Semantics:
#   Records the failure exactly like fail() -- same JUnit <failure> shape, so
#   the RED testcase in every dashboard is the step that genuinely broke and
#   carries its real duration and diagnostic body. Then calls end_suite, which
#   writes the XML and exits non-zero through the normal exit-code path
#   (including the _INFRA_COUNT / EXPECT_FAILURE branches), so exit-code
#   ownership stays in one place.
#
# Do NOT use this for ordinary assertions. Use it only where the following
# tests cannot be meaningfully evaluated without this step's result. If the
# missing state would merely make one later test noisy, prefer fail().
fail_fatal() {
  fail "$@"
  echo "  ABORTING SUITE: the failure above is a precondition for the remaining"
  echo "  tests in this suite, which cannot be evaluated without it."
  end_suite
}

infra_fail() {
  # Usage: infra_fail <msg> [body]
  #
  # Record an INFRA/SETUP failure: the harness could not evaluate this tier, so
  # nothing has been learned about the candidate. Same JUnit shape as fail()
  # (the case is RED in every dashboard) but the message is prefixed so the
  # report reads as a harness problem, and end_suite exits DTF_EXIT_INFRA
  # instead of the assertion-failure code. Like fail(), it does NOT exit —
  # callers keep the existing `begin_test; infra_fail "..."; end_suite` shape.
  local msg="${1:-setup failed}"
  local body="${2:-}"
  local duration=$(( $(date +%s) - _TEST_START ))
  _INFRA_COUNT=$(( _INFRA_COUNT + 1 ))
  _FAIL_COUNT=$(( _FAIL_COUNT + 1 ))
  local xml_name xml_suite xml_msg
  xml_name=$(_xml_escape "$_TEST_NAME")
  xml_suite=$(_xml_escape "$_SUITE_NAME")
  xml_msg=$(_xml_escape "INFRA/SETUP FAILURE (harness could not evaluate the tier — NOT a product verdict): ${msg}")
  if [ -n "$body" ]; then
    local safe_body="${body//]]>/]]]]><![CDATA[>}"
    _JUNIT_CASES="${_JUNIT_CASES}  <testcase name=\"${xml_name}\" classname=\"${xml_suite}\" time=\"${duration}\">
    <failure message=\"${xml_msg}\" type=\"infra\"><![CDATA[${safe_body}]]></failure>
  </testcase>
"
  else
    _JUNIT_CASES="${_JUNIT_CASES}  <testcase name=\"${xml_name}\" classname=\"${xml_suite}\" time=\"${duration}\">
    <failure message=\"${xml_msg}\" type=\"infra\"/>
  </testcase>
"
  fi
  echo "  INFRA/SETUP FAILURE: ${msg} (${duration}s)"
  echo "    (the harness could not evaluate this tier — NOT a product verdict)"
  if [ -n "$body" ]; then
    echo "$body" | sed 's/^/    /'
  fi
}

skip() {
  local reason="${1:-skipped}"
  local duration=$(( $(date +%s) - _TEST_START ))
  _SKIP_COUNT=$(( _SKIP_COUNT + 1 ))
  local xml_name
  xml_name=$(_xml_escape "$_TEST_NAME")
  local xml_suite
  xml_suite=$(_xml_escape "$_SUITE_NAME")
  local xml_reason
  xml_reason=$(_xml_escape "$reason")
  _JUNIT_CASES="${_JUNIT_CASES}  <testcase name=\"${xml_name}\" classname=\"${xml_suite}\" time=\"${duration}\">
    <skipped message=\"${xml_reason}\"/>
  </testcase>
"
  echo "  SKIP: ${reason} (${duration}s)"
}

## require_or_fail REASON [BODY]
##
## Stand down from the current test because a precondition the SUITE EXISTS TO
## EXERCISE could not be established: a skip outside the gate, a FAIL under
## RELEASE_GATE=1. BODY, if given, goes to fail()'s diagnostic block.
##
## Why (artifact-keeper#5196): skip_suite hardens under the gate, but a plain
## per-test `skip` does not. A suite that skips its central step and then
## cascades "no webhook id" skips through every later check still records the
## passes from its pre-flight steps, so end_suite's zero-pass floor never
## trips and the job goes green having certified nothing it is named for. The
## four webhook signing suites did exactly that on every release candidate
## because the gate deployed no AK_WEBHOOK_SECRET_KEY.
##
## Use it only at the step whose failure means the suite's own subject went
## unchecked (creating the signed webhook, firing the delivery, rotating the
## secret). Do NOT use it for environment-dependent optional sub-checks; those
## stay plain `skip`, and the downstream "nothing captured" cascades stay
## `skip` too, since the root cause is already a recorded failure.
require_or_fail() {
  local reason="${1:-required precondition not met}"
  local body="${2:-}"
  if [ "${RELEASE_GATE:-0}" = "1" ]; then
    fail "${reason} (RELEASE_GATE=1: this suite's subject cannot be checked, so this is a failure, not a skip)" "$body"
  else
    skip "$reason"
    if [ -n "$body" ]; then
      printf '    %s\n' "${body//$'\n'/$'\n'    }"
    fi
  fi
}

## skip_not_applicable REASON
##
## Record the current test as SKIPPED WITH A VERDICT: the behaviour it asserts
## does not exist in the candidate, because the candidate's version is below
## the floor the test declares. Nothing is missing from the environment and
## nothing is broken; there is simply nothing here to certify.
##
## Why this is a separate primitive (artifact-keeper-test#396)
## ----------------------------------------------------------
## `skip` covers every other reason a test stands down, and all of them share
## one property: the assertion COULD have run and did not. A credential is
## unset, a service is unreachable, a CLI is not installed, an emulator is not
## provisioned. Under RELEASE_GATE=1 an all-skipped suite of that kind has
## certified nothing while reporting green, which is the silent-success class
## end_suite's coverage floor exists to catch (#339).
##
## A version-gated skip is the opposite case. A release branch always lags the
## features main tests: the 1.9.1 security release could not have the PyPI
## legacy JSON API that landed after 1.9.0, so
## tests/formats/test-pypi-jupyterlab-extension-manager.sh has nothing to
## assert there. "This feature is not in this release" is a complete, correct
## answer about the candidate, not a gap in the harness, and the floor must not
## read it as one. This recurs on every maintenance line, so the distinction is
## recorded EXPLICITLY (the _NA_COUNT counter plus the _NOT_APPLICABLE_PREFIX
## marker in the reason and the type="not-applicable" JUnit attribute) rather
## than pattern-matched out of a reason string, which would drift the first
## time somebody rewords a skip.
##
## Use it ONLY for a genuine version shortfall against a declared floor. If the
## backend version cannot be determined, that is a probe failure, not a version
## shortfall: it goes through _feature_probe_unavailable and stays INFRA under
## the gate. If a capability is absent for any environmental reason, that is
## `skip` (or skip_suite plus a _CAPABILITY_EXEMPTIONS row), and it keeps
## failing the gate exactly as before.
skip_not_applicable() {
  local reason="${1:-feature not present at this version}"
  local duration=$(( $(date +%s) - _TEST_START ))
  _SKIP_COUNT=$(( _SKIP_COUNT + 1 ))
  _NA_COUNT=$(( _NA_COUNT + 1 ))
  local xml_name
  xml_name=$(_xml_escape "$_TEST_NAME")
  local xml_suite
  xml_suite=$(_xml_escape "$_SUITE_NAME")
  local xml_reason
  xml_reason=$(_xml_escape "${_NOT_APPLICABLE_PREFIX}: ${reason}")
  _JUNIT_CASES="${_JUNIT_CASES}  <testcase name=\"${xml_name}\" classname=\"${xml_suite}\" time=\"${duration}\">
    <skipped message=\"${xml_reason}\" type=\"not-applicable\"/>
  </testcase>
"
  echo "  SKIP (${_NOT_APPLICABLE_PREFIX}): ${reason} (${duration}s)"
}

## ---------------------------------------------------------------------------
## Capability-exemption allowlist (RELEASE_GATE only)
## ---------------------------------------------------------------------------
##
## `skip_suite` under RELEASE_GATE=1 is a HARD FAIL by design: a silently
## skipped suite is the silent-success class (#870/#871/#888) we want to
## catch loudly. That default stays in force for everything NOT listed here.
##
## A handful of suites, however, skip because a capability is genuinely NOT
## provisioned / NOT shipped in the gate deploy. That is an environment fact,
## not a backend defect, so hard-failing the gate on it is wrong. Each entry
## below is a capability that has been verified to be a not-provisioned /
## not-shipped condition (NOT a real bug), with the tracking issue that owns
## the provisioning (or shipping) work.
##
## Format of each row: "<capability_key>|<match_substring>|<tracking_issue>"
##   - capability_key:  stable identifier emitted in the EXEMPT line and logs
##   - match_substring: matched (substring, case-sensitive) against the exact
##                      skip_suite REASON the suite passes. Keep it distinctive
##                      enough that it cannot accidentally match an unrelated
##                      skip that might hide a real bug.
##   - tracking_issue:  the GitHub issue (this repo) tracking the exemption /
##                      provisioning. #211 owns the allowlist itself.
##
## CRITICAL: only add a row here for a capability that is genuinely
## not-provisioned or not-shipped. Never add a row to silence a skip that
## could mask a real backend bug. When in doubt, leave it hard-failing.
##
## Deliberately NOT exempted:
##   - formats/test-pypi-native-client.sh twine 401: the test already sends
##     valid Basic credentials (byte-identical to the curl -u upload that
##     PASSES in the same gate run). A 401 there is not a not-provisioned
##     capability, so it stays a hard failure pending backend triage.
_CAPABILITY_EXEMPTIONS=(
  # security: per-repo scan-config (auto-scan-on-upload) endpoint not shipped
  "scan_config_autoscan|scan-config endpoint not mounted (HTTP 404); auto-scan-on-upload feature not shipped|211"
  # security: scan-schedules (scheduled-scan) endpoint not shipped
  "scan_schedules|scan-schedules endpoint not mounted (HTTP 404); scheduled-scan feature not shipped|211"
  # security: Dependency-Track not deployed in gate namespace (see #200)
  "dependency_track|DEPENDENCY_TRACK_API_KEY and/or DEPENDENCY_TRACK_URL not set|200"
  "dependency_track|/api/v1/integrations/dependency-track not mounted (HTTP 404); backend pre-dates DTrack wiring|200"
  # security: OpenSCAP sidecar not provisioned in gate deploy
  "openscap|openscap service not configured|211"
  # platform: object-storage emulators for gcs and azure are not provisioned in
  # the gate deploy. The blocker is upstream in the backend, not the harness:
  # a gcs/azure backend cannot be registered against an emulator because there
  # is no endpoint override (artifact-keeper#2646). Once that ships and
  # helm/storage-emulators.yaml grows the emulator deployments plus the GCS_*/
  # AZURE_* env in values-test-full.yaml, both suites run unchanged and these
  # two rows should be DELETED.
  #
  # Keyed on the backend NAME, deliberately. A generic "not registered" row
  # would also match s3 -- which IS provisioned and passes 6/6 -- and would
  # then silently excuse a real regression if s3 ever stopped registering.
  # These rows are also only reachable after run_storage_backend_suite has
  # PROBED /api/v1/admin/storage-backends and confirmed the backend absent, so
  # they cannot hide a registered-but-broken backend. The sibling
  # "endpoint unavailable; cannot probe" reason is intentionally NOT listed:
  # a harness that cannot probe has certified nothing and must fail.
  # See test#347.
  "storage_backend_emulator|storage backend 'gcs' not registered on this deployment|347"
  "storage_backend_emulator|storage backend 'azure' not registered on this deployment|347"
  # pullthrough: live-internet egress to a public third-party registry is not
  # a property of the release candidate. Two pullthrough suites proxy a REAL
  # upstream (pypi.org, registry.npmjs.org) because that is the only way to
  # exercise the #1377 proxy paths end-to-end; when the gate deploy cannot
  # reach that host, the suite certifies nothing and the #339 coverage floor
  # correctly reds a blocking job over a third party's availability.
  #
  # Keyed on the upstream HOST NAME, deliberately. A generic "upstream
  # unreachable" row would also match the per-test skip string every gated
  # test in those suites emits, and would then excuse any suite that skipped
  # for an unrelated reason. Each host that is genuinely fetched over the
  # public internet gets its own row and nothing else does.
  #
  # These rows are only reachable after the suite has PROBED the upstream and
  # the probe has failed, so they cannot hide a broken proxy: if the upstream
  # is reachable the suite proceeds to its assertions and a regression in the
  # PyPI/npm Remote path fails the gate as before. That is the same property
  # that makes the storage-backend and rate-limiting rows safe.
  #
  # Unlike the #347 rows these do NOT expire: a public registry's uptime will
  # never become something the candidate controls. Delete a row only if its
  # suite stops fetching that host over the public internet.
  # See test#357.
  "pullthrough_upstream_unreachable|upstream pypi.org unreachable from the gate deploy|357"
  "pullthrough_upstream_unreachable|upstream registry.npmjs.org unreachable from the gate deploy|357"
  # platform: no WASM plugin fixture loaded against the gate backend
  "wasm_plugin_fixture|plugin list is empty; no plugin loaded against this backend deploy|211"
  "wasm_plugin_fixture|no plugin list endpoint responded; backend deploy may not include the plugin overlay|211"
  # formats: the agentplugins repository format (artifact-keeper#5251) is not
  # in this candidate. tests/formats/test-agentplugins*.sh create their
  # repository first and reach skip_suite only when the backend itself answers
  # `400 Invalid format: agentplugins`, which a backend that ships the format
  # cannot return, so this row cannot hide a broken Agent Plugins handler.
  # A version floor cannot gate these suites: main reports crate version
  # 1.11.3 while release/1.11.x reports 1.11.11. Delete this row once every
  # line the gate runs against ships the format.
  "agentplugins_format|repository format 'agentplugins' is not known to this backend (POST /api/v1/repositories: 400 Invalid format: agentplugins); Agent Plugins format not shipped|211"
  # formats/security/pullthrough: the MCP Registry (artifact-keeper#5253).
  # tests/lib/mcp-helpers.sh reaches these only after probing the backend:
  #   mcp_registry_format       repository creation answered
  #                             `400 Invalid format: mcp` (no MCP format);
  #   mcp_registry_proxy        a Remote/Virtual mcp repository was refused with
  #                             the Phase 1 "Local and Staging repositories in
  #                             this release" message;
  #   mcp_registry_later_phase  a Phase 2/3 route answered with the router
  #                             fallback (unknown route) or a Phase 2/3 setting
  #                             was ignored, on a backend that otherwise
  #                             serves the registry (mcp_skip_later_phase).
  # A backend that ships the capability cannot produce those answers, so the
  # rows cannot hide a broken handler. Delete each row once every line the
  # gate runs against ships its phase.
  "mcp_registry_format|repository format 'mcp' is not known to this backend (POST /api/v1/repositories: 400 Invalid format: mcp); MCP Registry format not shipped|211"
  "mcp_registry_proxy|MCP Remote/Virtual repositories are refused by this backend (POST /api/v1/repositories: 400 MCP registries support Local and Staging repositories in this release); MCP Registry proxy not shipped|211"
  "mcp_registry_later_phase|MCP Registry later-phase capability not shipped by this backend (probe:|211"
  # mesh: run-now sync trigger endpoint not shipped (sync worker, TODO #78.4)
  "mesh_run_now|sync run-now endpoint not shipped (HTTP 404)|211"
  # auth: the rate limiter is deliberately NOT provisioned in the gate deploy.
  # helm/values-test.yaml and helm/values-test-full.yaml both set
  # RATE_LIMIT_ENABLED: "false" because release-gate runs 20+ suites against a
  # single shared backend and the per-user/IP and global auth windows trip 429
  # across a full run. This is an environment fact, not a backend defect.
  #
  # This row is only reachable after tests/auth/test-zz-rate-limiting.sh has
  # VERIFIED the declaration (50 login attempts, no 429). If the limiter is
  # actually live the suite fails instead of reaching skip_suite, so this
  # exemption cannot hide an enabled-but-broken limiter. Remove this row if the
  # gate deploy ever turns the limiter back on. See test#343.
  "rate_limit_disabled_in_gate|rate limiting is disabled in this deployment (RATE_LIMIT_ENABLED=false in the gate chart values); verified inert|343"
)

## _match_capability_exemption REASON
##
## If REASON matches an allowlisted capability, echo "<key> <issue>" and
## return 0. Otherwise return 1. Matching is a plain substring test against
## the exact reason string, so the match_substring must appear verbatim.
_match_capability_exemption() {
  local reason="$1"
  local row key sub issue
  for row in "${_CAPABILITY_EXEMPTIONS[@]}"; do
    key="${row%%|*}"
    sub="${row#*|}"; sub="${sub%|*}"
    issue="${row##*|}"
    case "$reason" in
      *"$sub"*)
        echo "${key} ${issue}"
        return 0
        ;;
    esac
  done
  return 1
}

## skip_suite REASON
##
## Emit a JUnit testcase with <skipped/> for the SUITE itself, then exit
## the script. Use this for pre-flight skips that fire BEFORE any
## begin_test (e.g. "tool not installed"). Without this helper, a bare
## `exit 0` after a pre-flight check writes nothing to JUnit and the
## dashboard shows "no testcases" instead of an explicit skip reason.
##
## In release-gate context, if RELEASE_GATE=1 is set, skip_suite turns
## into a hard FAIL: a skipped gate is a silent-success class
## (#870/#871/#888) we want to catch loudly. Local-dev runs that don't
## set RELEASE_GATE keep the graceful skip.
##
## Exception: if the reason matches the documented capability-exemption
## allowlist (_CAPABILITY_EXEMPTIONS above), the suite is a known
## not-provisioned/not-shipped capability rather than a code defect. It is
## reported as EXEMPT (a JUnit <skipped/>, exit 0) instead of hard-failing.
## Any reason that does NOT match the allowlist still hard-fails, preserving
## the silent-success protection.
skip_suite() {
  local reason="${1:-suite skipped}"
  local duration=0
  if [ -n "${_SUITE_START:-}" ]; then
    duration=$(( $(date +%s) - _SUITE_START ))
  fi

  if [ "${RELEASE_GATE:-0}" = "1" ]; then
    local _exempt_match
    if _exempt_match=$(_match_capability_exemption "$reason"); then
      local cap="${_exempt_match%% *}"
      local issue="${_exempt_match##* }"
      echo "  EXEMPT: ${cap} (tracked by #${issue})"
      echo "          capability not provisioned/shipped in gate deploy; not a backend defect (reason: ${reason})"
      local xml_name
      xml_name=$(_xml_escape "preflight")
      local xml_suite
      xml_suite=$(_xml_escape "$_SUITE_NAME")
      local xml_reason
      xml_reason=$(_xml_escape "EXEMPT ${cap} (tracked by #${issue}): ${reason}")
      cat > "${JUNIT_OUTPUT_DIR}/${_SUITE_NAME}.xml" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<testsuite name="${xml_suite}" tests="1" failures="0" skipped="1" time="${duration}">
  <testcase name="${xml_name}" classname="${xml_suite}" time="${duration}">
    <skipped message="${xml_reason}"/>
  </testcase>
</testsuite>
EOF
      exit 0
    fi

    echo "  FAIL: skip_suite called with RELEASE_GATE=1 (reason: ${reason})"
    echo "        a skipped suite in release-gate is silent-success; failing the gate"
    local xml_name
    xml_name=$(_xml_escape "preflight")
    local xml_suite
    xml_suite=$(_xml_escape "$_SUITE_NAME")
    local xml_reason
    xml_reason=$(_xml_escape "skip in release-gate context: ${reason}")
    cat > "${JUNIT_OUTPUT_DIR}/${_SUITE_NAME}.xml" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<testsuite name="${xml_suite}" tests="1" failures="1" skipped="0" time="${duration}">
  <testcase name="${xml_name}" classname="${xml_suite}" time="${duration}">
    <failure message="${xml_reason}"/>
  </testcase>
</testsuite>
EOF
    exit 1
  fi

  echo "  SKIP_SUITE: ${reason} (${duration}s)"
  local xml_name
  xml_name=$(_xml_escape "preflight")
  local xml_suite
  xml_suite=$(_xml_escape "$_SUITE_NAME")
  local xml_reason
  xml_reason=$(_xml_escape "$reason")
  cat > "${JUNIT_OUTPUT_DIR}/${_SUITE_NAME}.xml" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<testsuite name="${xml_suite}" tests="1" failures="0" skipped="1" time="${duration}">
  <testcase name="${xml_name}" classname="${xml_suite}" time="${duration}">
    <skipped message="${xml_reason}"/>
  </testcase>
</testsuite>
EOF
  exit 0
}

## assert_http_2xx STATUS [MSG]
##
## Assert that STATUS is in the 200-299 range. Returns non-zero if not.
## Replaces the inlined `[ -ge 200 -lt 300 ] 2>/dev/null` pattern that
## was duplicated across native-client tests; the `2>/dev/null` masked
## arithmetic failures (e.g. when STATUS was the literal string "000")
## and made debugging painful.
assert_http_2xx() {
  local status="${1:-}"
  local msg="${2:-HTTP status not in 2xx}"
  if [[ "$status" =~ ^[0-9]+$ ]] && [ "$status" -ge 200 ] && [ "$status" -lt 300 ]; then
    return 0
  fi
  fail "$msg (got status='$status')"
  return 1
}

end_suite() {
  # -------------------------------------------------------------------------
  # RELEASE_GATE coverage floor (artifact-keeper-test#339)
  # -------------------------------------------------------------------------
  # A suite in which every test skipped certified NOTHING about the candidate,
  # yet it exited 0 and was byte-for-byte indistinguishable from an all-passing
  # suite. skip_suite has been hardened against exactly this for the SUITE-level
  # skip primitive — "a silently skipped suite is indistinguishable from a
  # passing one" — but the TEST-level primitive kept graceful-skip semantics, so
  # the same silent success was reachable one level down (require_feature being
  # the widest route to it).
  #
  # Only the unambiguous case is enforced: ZERO passes, at least one skip, and
  # nothing already failing. A suite with even one passing test still reports
  # normally, so a legitimate version-gated skip on a run against an older
  # backend_tag does not turn the gate red. The _FAIL_COUNT guard keeps a real
  # product verdict labelled as one — we never relabel an assertion failure as
  # infra.
  #
  # Recorded via infra_fail rather than fail: nothing was learned about the
  # candidate, so this is a harness/environment outcome, not a product verdict.
  # That also routes the exit through the existing _INFRA_COUNT branch below
  # (DTF_EXIT_INFRA), keeping exit-code ownership in one place, and puts a RED
  # testcase in the JUnit XML instead of only a non-zero exit.
  # NOT-APPLICABLE CARVE-OUT (artifact-keeper-test#396)
  # --------------------------------------------------
  # The floor above cannot see WHY a test skipped, and two reasons look
  # identical from here while meaning opposite things:
  #
  #   provisioning  the assertion could have run and did not (credential
  #                 unset, service unreachable, binary absent, emulator not
  #                 deployed). The suite certified nothing and the candidate
  #                 is unexamined. Stays an INFRA failure, unchanged.
  #
  #   not applicable  the candidate's version is below the floor the test
  #                 declares, so the behaviour under test does not exist in
  #                 this release. "This feature is not in this release" IS a
  #                 verdict on the candidate; there is nothing to certify and
  #                 nothing to fix. This is the normal state of a maintenance
  #                 line: the 1.9.1 security gate runs a main-branch test tree
  #                 that necessarily tests post-1.9.0 features.
  #
  # skip_not_applicable records the second kind explicitly (_NA_COUNT), so the
  # split below is a count, not a guess about the wording of a reason string.
  # A suite mixing the two still reds: the provisioning gap is real whatever
  # else stood down beside it.
  local _na_skips="${_NA_COUNT:-0}"
  local _env_skips=$(( ${_SKIP_COUNT:-0} - _na_skips ))
  if [ "${RELEASE_GATE:-0}" = "1" ] && \
     [ "${_PASS_COUNT:-0}" -eq 0 ] && \
     [ "${_FAIL_COUNT:-0}" -eq 0 ] && \
     [ "${_SKIP_COUNT:-0}" -gt 0 ]; then
    if [ "$_env_skips" -gt 0 ]; then
      _TEST_NAME="release-gate coverage floor"
      _TEST_START=$(date +%s)
      infra_fail \
        "suite certified nothing under RELEASE_GATE=1: 0 passed, ${_SKIP_COUNT} skipped (${_env_skips} for environment/provisioning reasons, ${_na_skips} not applicable to this version)" \
        "Every test in this suite skipped, so the run carries no verdict on the candidate while still reporting green. Either the skip condition is an environment/provisioning gap that must be fixed or exempted, or the assertions never ran. See artifact-keeper-test#339. (Version-gated skips recorded via skip_not_applicable are excluded from this floor by artifact-keeper-test#396; the ${_env_skips} counted above were not.)"
    else
      _TEST_NAME="release-gate applicability floor"
      _TEST_START=$(date +%s)
      skip_not_applicable \
        "suite certified nothing under RELEASE_GATE=1 because nothing in it applies to this version: 0 passed, ${_na_skips} skipped, every one of them version-gated above the candidate (backend reports ${_OBSERVED_BACKEND_VERSION:-unknown})"
      echo ""
      echo "  NOT APPLICABLE: this suite covers behaviour that does not exist in"
      echo "  the candidate, so there is nothing here to certify and no"
      echo "  environment gap to fix. This is the expected outcome on a"
      echo "  maintenance line, where the release branch lags the features the"
      echo "  main test tree covers. Exiting 0. See artifact-keeper-test#396."
    fi
  fi

  local total_duration=$(( $(date +%s) - _SUITE_START ))
  local total=$(( _PASS_COUNT + _FAIL_COUNT + _SKIP_COUNT ))

  echo ""
  echo "========================================"
  echo "  Results: ${_PASS_COUNT} passed, ${_FAIL_COUNT} failed, ${_SKIP_COUNT} skipped (${total} total, ${total_duration}s)"
  echo "========================================"

  # Write JUnit XML
  local xml_file="${JUNIT_OUTPUT_DIR}/${_SUITE_NAME}.xml"
  local xml_suite
  xml_suite=$(_xml_escape "$_SUITE_NAME")
  cat > "$xml_file" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<testsuite name="${xml_suite}" tests="${total}" failures="${_FAIL_COUNT}" skipped="${_SKIP_COUNT}" time="${total_duration}">
${_JUNIT_CASES}</testsuite>
EOF

  # INFRA/SETUP outcome (#323): if the harness could not evaluate ANY of the
  # suite's failed tests, the run carries no information about the candidate
  # — neither a regression verdict nor an EXPECT_FAILURE proof. Still non-zero
  # (fail-closed: a required tier that cannot run cannot certify), just
  # correctly labeled. Only when EVERY failure was INFRA, though: one real
  # assertion failure next to an INFRA one is a product FAIL, and falls
  # through to the normal exit below (a product verdict is never masked as
  # INFRA, the same rule run-tiers.sh applies across tiers, #378).
  if [ "${_INFRA_COUNT:-0}" -gt 0 ] && [ "${_FAIL_COUNT:-0}" -gt "${_INFRA_COUNT:-0}" ]; then
    echo "  ${_INFRA_COUNT} setup/environment failure(s), but $(( _FAIL_COUNT - _INFRA_COUNT )) real failure(s) too: a product FAIL, not INFRA"
  elif [ "${_INFRA_COUNT:-0}" -gt 0 ]; then
    echo "  INFRA/SETUP FAILURE (harness could not evaluate the tier — NOT a product verdict)"
    echo "  ${_INFRA_COUNT} setup/environment failure(s); exiting ${DTF_EXIT_INFRA}"
    exit "$DTF_EXIT_INFRA"
  fi

  # EXPECT_FAILURE self-test mode: inverts the exit code so an author can
  # point the suite at a known-broken backend (e.g. semaphore disabled) and
  # confirm the load-bearing assertion actually catches it. See the
  # "EXPECT_FAILURE self-test mode" block above for full semantics.
  if [ "${EXPECT_FAILURE:-0}" = "1" ]; then
    if [ "$_FAIL_COUNT" -gt 0 ]; then
      echo "EXPECT_FAILURE=1: at least one test failed as expected; exiting 0"
      exit 0
    fi
    echo "EXPECT_FAILURE=1: every test passed but a failure was expected; exiting 1"
    exit 1
  fi

  if [ "$_FAIL_COUNT" -gt 0 ]; then
    exit 1
  fi
}

# ---------------------------------------------------------------------------
# Assertions
#
# Each assertion calls fail() on mismatch and returns 1 so callers can use
# them in conditionals. On success they return 0 silently.
#
# HTTP Status Code Guide (use exact codes, never OR them together):
#   401 = Unauthenticated - no valid credentials provided (missing/expired/invalid token)
#   403 = Forbidden - authenticated but insufficient permissions (wrong role/scope)
#   404 = Not Found - resource does not exist (or hidden from this user)
#   409 = Conflict - resource already exists or state conflict
#   422 = Unprocessable - request valid but semantically wrong
# When writing assertions, pick the EXACT code for the scenario.
# Checking "401 or 403" masks whether auth or authz is broken.
# ---------------------------------------------------------------------------

assert_eq() {
  local actual="$1"
  local expected="$2"
  local msg="${3:-expected '${expected}' but got '${actual}'}"
  if [ "$actual" != "$expected" ]; then
    fail "$msg"
    return 1
  fi
  return 0
}

assert_contains() {
  local haystack="$1"
  local needle="$2"
  local msg="${3:-expected output to contain '${needle}'}"
  if [[ "$haystack" != *"$needle"* ]]; then
    fail "$msg"
    return 1
  fi
  return 0
}

assert_not_contains() {
  local haystack="$1"
  local needle="$2"
  local msg="${3:-expected output not to contain '${needle}'}"
  if [[ "$haystack" == *"$needle"* ]]; then
    fail "$msg"
    return 1
  fi
  return 0
}

assert_http_ok() {
  local path="$1"
  local status
  status=$(curl -s -o /dev/null -w '%{http_code}' -H "$(auth_header)" "${BASE_URL}${path}") || true
  if [ "$status" -lt 200 ] 2>/dev/null || [ "$status" -ge 300 ] 2>/dev/null; then
    fail "expected 2xx from ${path}, got ${status}"
    return 1
  fi
  return 0
}

assert_http_status() {
  local path="$1"
  local expected="$2"
  local status
  status=$(curl -s -o /dev/null -w '%{http_code}' -H "$(auth_header)" "${BASE_URL}${path}") || true
  if [ "$status" != "$expected" ]; then
    fail "expected HTTP ${expected} from ${path}, got ${status}"
    return 1
  fi
  return 0
}

# assert_count JSON EXPECTED
# Handles three common response shapes:
#   - JSON array:         counts array length
#   - Object with .items: counts items array length
#   - Object with .total: uses the total field
# Any other body (an error object, an HTML error page, nothing) has no count
# and fails, whatever EXPECTED is: an error must not read as "0 rows".
assert_count() {
  local json="$1"
  local expected="$2"
  local actual
  if ! actual=$(jq -e '
    if type == "array" then length
    elif type == "object" and (.items | type) == "array" then (.items | length)
    elif type == "object" and (.total | type) == "number" then .total
    else null
    end
  ' <<< "$json" 2>/dev/null); then
    fail "expected count ${expected}, got a body with no count: ${json:0:200}"
    return 1
  fi
  if [ "$actual" != "$expected" ]; then
    fail "expected count ${expected}, got ${actual}"
    return 1
  fi
  return 0
}

# Prints FILE's sha256, or nothing when it cannot be computed.
_file_sha256() {
  if command -v sha256sum > /dev/null 2>&1; then
    sha256sum < "$1" | awk '{print $1}'
  else
    shasum -a 256 < "$1" | awk '{print $1}'
  fi
}

# assert_same_bytes EXPECTED_FILE ACTUAL_FILE [LABEL]
# Succeeds when both files exist and their sha256 digests are equal. Use it
# after downloading an uploaded fixture: "non-empty" also accepts truncated,
# corrupted or wrong-version content.
assert_same_bytes() {
  local expected_file="$1"
  local actual_file="$2"
  local label="${3:-file content}"
  local file
  for file in "$expected_file" "$actual_file"; do
    if [ ! -f "$file" ]; then
      fail "${label}: cannot compare bytes, missing file '${file}'"
      return 1
    fi
  done
  local expected_sha actual_sha
  expected_sha=$(_file_sha256 "$expected_file") || true
  actual_sha=$(_file_sha256 "$actual_file") || true
  if [ -z "$expected_sha" ] || [ -z "$actual_sha" ]; then
    fail "${label}: could not compute sha256 of '${expected_file}' and '${actual_file}'"
    return 1
  fi
  if [ "$actual_sha" != "$expected_sha" ]; then
    local expected_size actual_size
    expected_size=$(wc -c < "$expected_file" | tr -d ' ')
    actual_size=$(wc -c < "$actual_file" | tr -d ' ')
    fail "${label}: expected sha256 ${expected_sha} (${expected_size} bytes) but got ${actual_sha} (${actual_size} bytes)"
    return 1
  fi
  return 0
}

# ---------------------------------------------------------------------------
# Prerequisite check
# ---------------------------------------------------------------------------

# require_cmd CMD
# Verifies CMD is on PATH. If it is missing this routes through skip_suite so
# it obeys the same RELEASE_GATE contract as every other pre-flight skip:
#   - RELEASE_GATE unset (local dev): graceful skip (JUnit <skipped/>, exit 0).
#   - RELEASE_GATE=1 (release gate): HARD FAIL (exit 1) unless the reason is on
#     the documented capability-exemption allowlist.
# A bare `exit 0` here was a silent-success hole (sibling of the skip() hole):
# a gate runner missing a required tool (e.g. npm) would go green without ever
# exercising the flow.
require_cmd() {
  local cmd="$1"
  if ! command -v "$cmd" &>/dev/null; then
    skip_suite "${cmd} not found on PATH; required command missing"
  fi
}

# ---------------------------------------------------------------------------
# Composable EXIT trap (LIFO)
# ---------------------------------------------------------------------------
#
# Bash only supports one EXIT trap per shell, so multiple `trap '...' EXIT`
# calls clobber each other. Tests that boot fixtures (mock upstreams, sidecar
# processes) need to chain cleanups onto whatever setup_workdir already
# registered.
#
# Usage:
#   add_exit_handler 'stop_mock_upstream'
#   add_exit_handler 'rm -rf "$STATE_DIR"'
# Handlers run in LIFO order (last-added first), each in a subshell-safe form
# so a failing handler does not block subsequent cleanups.

_EXIT_HANDLERS=()
_EXIT_HANDLERS_INSTALLED=0

_run_exit_handlers() {
  local rc=$?
  local i
  for (( i=${#_EXIT_HANDLERS[@]}-1; i>=0; i-- )); do
    eval "${_EXIT_HANDLERS[$i]}" || true
  done
  return $rc
}

add_exit_handler() {
  local cmd="$1"
  _EXIT_HANDLERS+=("$cmd")
  if [ "$_EXIT_HANDLERS_INSTALLED" -eq 0 ]; then
    trap _run_exit_handlers EXIT
    _EXIT_HANDLERS_INSTALLED=1
  fi
}

# ---------------------------------------------------------------------------
# TOTP helper
#
# Compute the current 6-digit TOTP code for a base32 secret using Python's
# stdlib (hmac/base64). Replaces oathtool so we do not have to extend the
# ARC runner image.
#
# Usage:
#   CODE=$(totp_code "$TOTP_SECRET")        # current window
#   CODE=$(totp_code "$TOTP_SECRET" wait)   # wait to next window if the
#                                           # last call returned the same
#                                           # code (avoids replay rejection
#                                           # when calling /enable then
#                                           # /disable back-to-back)
# ---------------------------------------------------------------------------

_totp_state_file() {
  # Shared state across $() subshells so 'wait' mode can detect a repeat
  # call. WORK_DIR is per-suite (set by setup_workdir), so this file is
  # naturally scoped to a single test script.
  echo "${WORK_DIR:-/tmp}/.totp_last_window_${PPID:-$$}"
}

_totp_compute() {
  python3 - "$1" <<'PY'
import base64, hmac, hashlib, struct, sys, time
secret = sys.argv[1].strip().upper().replace(" ", "")
pad = (-len(secret)) % 8
key = base64.b32decode(secret + ("=" * pad))
counter = int(time.time() // 30)
msg = struct.pack(">Q", counter)
digest = hmac.new(key, msg, hashlib.sha1).digest()
offset = digest[-1] & 0x0F
code = (struct.unpack(">I", digest[offset:offset+4])[0] & 0x7FFFFFFF) % 1000000
print(f"{code:06d} {counter}")
PY
}

totp_code() {
  local secret="$1"
  local mode="${2:-now}"
  if [ -z "$secret" ]; then
    echo "totp_code: empty secret" >&2
    return 1
  fi
  local out code window
  if [ "$mode" = "wait" ]; then
    local state_file last_window
    state_file=$(_totp_state_file)
    last_window=$(cat "$state_file" 2>/dev/null || echo 0)
    out=$(_totp_compute "$secret") || return 1
    code="${out%% *}"; window="${out##* }"
    if [ "$window" -le "$last_window" ]; then
      local now_sec sleep_for
      now_sec=$(date +%s)
      sleep_for=$(( 30 - (now_sec % 30) + 1 ))
      sleep "$sleep_for"
      out=$(_totp_compute "$secret") || return 1
      code="${out%% *}"; window="${out##* }"
    fi
    echo "$window" > "$state_file" 2>/dev/null || true
  else
    out=$(_totp_compute "$secret") || return 1
    code="${out%% *}"; window="${out##* }"
    local state_file
    state_file=$(_totp_state_file)
    echo "$window" > "$state_file" 2>/dev/null || true
  fi
  echo "$code"
}

# ---------------------------------------------------------------------------
# Temp directory with automatic cleanup
# ---------------------------------------------------------------------------
#
# Work directories default under a parent the DOCKER DAEMON can see, not just
# this shell (artifact-keeper-test#732). On the gate's dind runner pool
# (ak-docker-runners) the daemon runs in a sidecar that shares only the
# runner's work volume (/home/runner/_work, which holds RUNNER_TEMP and the
# checkout), not the runner's /tmp. A bind mount of a /tmp/... path therefore
# shows up EMPTY inside the container, and the tier fails or reads as INFRA
# instead of giving its verdict, while passing on every non-dind host
# (1.12.0 candidate run 42767020927: secrets-file-env, #729, and
# repo-delete-reclaims-storage-job, #731).
#
# Parent, first set wins:
#   DTF_WORK_PARENT   explicit override (any shared directory)
#   RUNNER_TEMP       set by the GitHub Actions runner on every job
#   TMPDIR, /tmp      local runs
#
# Any work dir (or subdirectory of one) that is passed to `docker run -v`,
# `--mount` or a compose `volumes:` entry must come from setup_workdir or
# dtf_mktemp_dir, never from a bare `mktemp -d`. Pure-local temp files are fine
# anywhere.

WORK_DIR=""

_workdir_cleanup() {
  if [ -n "$WORK_DIR" ] && [ -d "$WORK_DIR" ]; then
    rm -rf "$WORK_DIR"
  fi
}

# dtf_work_parent: print the directory work dirs are created under.
dtf_work_parent() {
  printf '%s\n' "${DTF_WORK_PARENT:-${RUNNER_TEMP:-${TMPDIR:-/tmp}}}"
}

# dtf_mktemp_dir VAR [PREFIX] [PARENT]
#   Create a fresh directory under PARENT (default: dtf_work_parent), store
#   its path in the caller's variable VAR, and register an EXIT handler that
#   removes it. It sets a variable instead of printing because the cleanup has
#   to be registered in the caller's shell, which a $(...) subshell cannot do.
#   An empty PARENT means the default, so a tier-local knob can be passed
#   through as "${KNOB:-}". If the parent is not writable it falls back to
#   ${TMPDIR:-/tmp} with a warning on stderr (the dir then may not be visible
#   to a dind daemon; a bind_mount_visible preflight reports that as INFRA).
dtf_mktemp_dir() {
  local _dmd_var="${1:?dtf_mktemp_dir: variable name required}"
  local _dmd_prefix="${2:-dtf-work}"
  local _dmd_parent="${3:-}"
  local _dmd_dir=""
  [ -n "$_dmd_parent" ] || _dmd_parent="$(dtf_work_parent)"
  mkdir -p "$_dmd_parent" 2>/dev/null || true
  _dmd_dir="$(mktemp -d "${_dmd_parent%/}/${_dmd_prefix}.XXXXXX" 2>/dev/null)" || _dmd_dir=""
  if [ -z "$_dmd_dir" ]; then
    echo "dtf_mktemp_dir: cannot create a directory under ${_dmd_parent}; falling back to ${TMPDIR:-/tmp} (may be invisible to a dind daemon)" >&2
    _dmd_dir="$(mktemp -d "${TMPDIR:-/tmp}/${_dmd_prefix}.XXXXXX")" || return 1
  fi
  printf -v "$_dmd_var" '%s' "$_dmd_dir"
  add_exit_handler "rm -rf $(printf '%q' "$_dmd_dir")"
}

setup_workdir() {
  dtf_mktemp_dir WORK_DIR dtf-work
}

# dtf_bind_mount_visible DIR IMAGE
#   Prove the docker daemon sees DIR as a bind-mount source: write a sentinel
#   into DIR and `test -s` it from a throwaway IMAGE container (needs sh).
#   Returns 0 when the container sees it, 1 when the container ran and the
#   sentinel was MISSING (an unshared path), and 2 when the probe itself could
#   not run (no image, docker error), so the caller can let the tier judge.
dtf_bind_mount_visible() {
  local dir="${1:?dtf_bind_mount_visible: dir required}" img="${2:-}"
  local sentinel=".dtf-bind-mount-probe.$$" out=""
  [ -n "$img" ] || return 2
  printf 'dtf\n' > "${dir}/${sentinel}" 2>/dev/null || return 2
  out="$(docker run --rm --security-opt label=disable --entrypoint sh \
    -v "${dir}:/dtf-bind-probe:ro" "$img" \
    -c "if test -s /dtf-bind-probe/${sentinel}; then echo SEEN; else echo MISSING; fi" 2>/dev/null)" || true
  rm -f "${dir}/${sentinel}" 2>/dev/null || true
  case "$out" in
    *SEEN*) return 0 ;;
    *MISSING*) return 1 ;;
    *) return 2 ;;
  esac
}

# assert_bind_mount_visible DIR IMAGE [HINT]
#   Suite-level preflight (call after begin_suite): when a container provably
#   does not see DIR, record an INFRA case and end the suite with
#   DTF_EXIT_INFRA (11), never a product verdict. A probe that cannot run
#   returns 0 and leaves the judgement to the tier's own assertions.
assert_bind_mount_visible() {
  local dir="$1" img="${2:-}" hint="${3:-set DTF_WORK_PARENT to a directory the docker daemon shares}"
  local rc=0
  dtf_bind_mount_visible "$dir" "$img" || rc=$?
  [ "$rc" -eq 1 ] || return 0
  begin_test "setup: the docker daemon can see ${dir} as a bind-mount source"
  infra_fail "a container mounting ${dir} does not see a file the harness wrote there; the daemon does not share this path (${hint}). Not a product verdict."
  end_suite
}

# enable_expect_failure_trap: deprecated no-op shim.
#
# Earlier auth tests (PR #98) called this helper expecting it to install an
# EXIT trap that inverts the exit code under EXPECT_FAILURE=1. That logic now
# lives centrally in end_suite() (see "EXPECT_FAILURE self-test mode" above).
# Calling both would double-invert and break the self-test signal, so this
# shim is intentionally empty -- it preserves the test interface during
# rebase without altering behavior.
enable_expect_failure_trap() {
  : # no-op; end_suite handles EXPECT_FAILURE inversion centrally
}

# ---------------------------------------------------------------------------
# Webhook mock receiver host
# ---------------------------------------------------------------------------
#
# webhook_receiver_host
# Prints the address the *backend* should POST webhook deliveries to. The
# webhook suites start tests/lib/mock-webhook-receiver.py on the runner,
# bound to 0.0.0.0, and register http://<this host>:<port>/hook as the
# webhook URL.
#
#   1. WEBHOOK_RECEIVER_HOST, when set. The release gate sets it to the ARC
#      runner pod IP. Set it explicitly whenever the runner has several
#      addresses and the auto-detected one is not reachable from the backend.
#   2. Otherwise the runner's primary non-loopback IPv4 address (the source
#      address of its default route), so a run from a cluster node or a dev
#      host against an in-cluster backend works without extra setup.
#   3. Otherwise 127.0.0.1, with a warning. Loopback is hard-blocked by the
#      backend's SSRF check (and unreachable from a backend pod), so webhook
#      create will fail with "Webhook URL IP '127.0.0.1' is not allowed".
#
# Whatever address is used must also pass the backend's private-IP policy:
# with AK_SSRF_ALLOW_PRIVATE_CIDRS set on the backend, the receiver address
# must be inside one of those CIDRs (WEBHOOK_ALLOW_PRIVATE_IPS is ignored
# while the CIDR list is set); without it, WEBHOOK_ALLOW_PRIVATE_IPS=1 is
# needed for an RFC1918 receiver. See README "Environment requirements".
webhook_receiver_host() {
  if [ -n "${WEBHOOK_RECEIVER_HOST:-}" ]; then
    echo "$WEBHOOK_RECEIVER_HOST"
    return 0
  fi
  local addr=""
  if command -v ip >/dev/null 2>&1; then
    addr=$(ip -4 route get 1.1.1.1 2>/dev/null \
      | awk '{for (i = 1; i < NF; i++) if ($i == "src") { print $(i + 1); exit }}') || addr=""
  fi
  if [ -z "$addr" ] && command -v hostname >/dev/null 2>&1; then
    addr=$( { hostname -I 2>/dev/null || hostname -i 2>/dev/null; } \
      | tr ' ' '\n' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | grep -v '^127\.' | head -n1) || addr=""
  fi
  if [ -n "$addr" ]; then
    echo "webhook_receiver_host: WEBHOOK_RECEIVER_HOST unset, using detected ${addr}" >&2
    echo "$addr"
  else
    echo "webhook_receiver_host: WARNING: WEBHOOK_RECEIVER_HOST unset and no non-loopback IPv4 found; falling back to 127.0.0.1, which the backend rejects" >&2
    echo "127.0.0.1"
  fi
}

# ---------------------------------------------------------------------------
# Mock HTTP upstream fixture
# ---------------------------------------------------------------------------
#
# Boots tests/lib/mock-upstream.py as a controllable HTTP upstream the backend
# can dial. Used by proxy/cache tests (cache-poisoning, cache-stampede, ETag,
# stale-on-error, etc.) to seed bytes, swap content mid-flight, and read
# per-request counters.
#
# Globals set on success:
#   MOCK_PID            background server PID
#   MOCK_PORT           bound port (random by default; honors MOCK_PORT env)
#   MOCK_STATE_DIR      state directory the mock reads from / writes to
#   MOCK_BASE_URL       URL the *backend pod* should use (uses MOCK_UPSTREAM_HOSTNAME)
#   MOCK_LOCAL_URL      URL the test runner should use (127.0.0.1)
#
# Auto-cleanup is registered via add_exit_handler so callers don't have to
# manage trap stacks. Honors skip_teardown (env: SKIP_TEARDOWN=1) for debugging.
#
# Usage:
#   setup_workdir
#   start_mock_upstream "${WORK_DIR}/mock-state" || skip_suite "mock did not boot"
#   echo "payload" > "${MOCK_STATE_DIR}/files/pkg/v1/payload.bin"

# shellcheck disable=SC2034 # consumed by tests that source this file
MOCK_PID=""
# shellcheck disable=SC2034
MOCK_PORT=""
# shellcheck disable=SC2034
MOCK_STATE_DIR=""
# shellcheck disable=SC2034
MOCK_BASE_URL=""
# shellcheck disable=SC2034
MOCK_LOCAL_URL=""

# Pick an unused TCP port. Honors MOCK_PORT env (CI can pin); otherwise asks
# the kernel for a free port via getsockname(). Avoids the 18080 collision
# class when multiple suites run on the same runner pod.
_pick_mock_port() {
  if [ -n "${MOCK_PORT_OVERRIDE:-}" ]; then
    echo "$MOCK_PORT_OVERRIDE"
    return 0
  fi
  python3 -c '
import socket
s = socket.socket()
s.bind(("0.0.0.0", 0))
print(s.getsockname()[1])
s.close()
'
}

# start_mock_upstream STATE_DIR
# Boots the mock, waits up to 10s for /__readyz, registers an EXIT handler.
# Returns 0 on success; non-zero (and prints diagnostics) on failure.
start_mock_upstream() {
  local state_dir="$1"
  MOCK_STATE_DIR="$state_dir"
  mkdir -p "${MOCK_STATE_DIR}/files"
  MOCK_PORT="$(_pick_mock_port)"

  local mock_script
  mock_script="${_AK_TEST_LIB_DIR}/mock-upstream.py"
  if [ ! -f "$mock_script" ]; then
    echo "start_mock_upstream: mock-upstream.py not found at $mock_script" >&2
    return 1
  fi

  MOCK_STATE_DIR="$MOCK_STATE_DIR" MOCK_PORT="$MOCK_PORT" \
    python3 "$mock_script" \
    > "${WORK_DIR:-/tmp}/mock.out" 2> "${WORK_DIR:-/tmp}/mock.err" &
  MOCK_PID=$!
  # Disown so a bare `wait` in the caller (e.g. fan-out concurrency loops)
  # does not block on the long-lived mock process. Cleanup is still handled
  # via add_exit_handler -> stop_mock_upstream.
  disown "$MOCK_PID" 2>/dev/null || true

  MOCK_LOCAL_URL="http://127.0.0.1:${MOCK_PORT}"
  if [ -n "${MOCK_UPSTREAM_HOSTNAME:-}" ]; then
    MOCK_BASE_URL="http://${MOCK_UPSTREAM_HOSTNAME}:${MOCK_PORT}"
  else
    # shellcheck disable=SC2034 # consumed by sourcing test scripts
    MOCK_BASE_URL="$MOCK_LOCAL_URL"
  fi

  add_exit_handler "stop_mock_upstream"

  # Readiness probe: __readyz bypasses logging/counters/delay so the wait
  # itself doesn't pollute mock state.
  local code
  for _ in $(seq 1 20); do
    if ! kill -0 "$MOCK_PID" 2>/dev/null; then
      echo "start_mock_upstream: mock died during boot" >&2
      [ -f "${WORK_DIR:-/tmp}/mock.err" ] && cat "${WORK_DIR:-/tmp}/mock.err" >&2 || true
      return 1
    fi
    code=$(curl -s --max-time 2 -o /dev/null -w '%{http_code}' "${MOCK_LOCAL_URL}/__readyz" 2>/dev/null) || code="000"
    if [ "$code" = "200" ]; then
      return 0
    fi
    sleep 0.5
  done
  echo "start_mock_upstream: not ready on ${MOCK_LOCAL_URL} after 10s" >&2
  return 1
}

stop_mock_upstream() {
  if [ -n "${MOCK_PID:-}" ] && kill -0 "$MOCK_PID" 2>/dev/null; then
    kill "$MOCK_PID" 2>/dev/null || true
    # SIGTERM, then escalate after 2s if the handler is mid-sleep (stampede
    # tests can have requests blocked in time.sleep at shutdown).
    local i
    for i in 1 2 3 4; do
      kill -0 "$MOCK_PID" 2>/dev/null || break
      sleep 0.5
    done
    if kill -0 "$MOCK_PID" 2>/dev/null; then
      kill -9 "$MOCK_PID" 2>/dev/null || true
    fi
    wait "$MOCK_PID" 2>/dev/null || true
  fi
  MOCK_PID=""
}

# wait_for_file_value FILE EXPECTED_REGEX TIMEOUT_SECS
# Polls FILE every 0.2s until its content matches EXPECTED_REGEX or the
# timeout fires. Replaces ad-hoc `sleep N` waits for fixture state changes.
# Returns 0 on match, 1 on timeout.
# ---------------------------------------------------------------------------
# wait_until DESCRIPTION TIMEOUT_SECONDS COMMAND [ARGS...]
#
# Polls COMMAND until it exits 0, or TIMEOUT_SECONDS elapses. Returns 0 on
# success, 1 on timeout. COMMAND's own output is discarded; it is used purely
# as a predicate, so pass something that exits non-zero while the precondition
# is unmet.
#
# This exists because the dominant failure mode in this suite is
# `sleep N; assert ...` -- a fixed sleep standing in for an async precondition.
# That is slow when it works and a false red when the box is loaded, which is
# exactly when a release is being cut. Prefer:
#
#   wait_until "artifact indexed" 30 artifact_exists "$REPO" "$PATH" || \
#     fail "artifact never appeared"
#
# over `sleep 5`. Poll interval defaults to 1s; override with
# WAIT_UNTIL_INTERVAL for a tighter or looser loop.
#
# On timeout it prints the description and elapsed time to stderr, so a failing
# suite says what it was waiting for rather than just which assertion tripped.
wait_until() {
  local desc="$1"
  local timeout="$2"
  shift 2
  local interval="${WAIT_UNTIL_INTERVAL:-1}"
  local start deadline now attempts=0
  start=$(date +%s)
  deadline=$(( start + timeout ))

  while :; do
    attempts=$(( attempts + 1 ))
    if "$@" >/dev/null 2>&1; then
      if [ "$attempts" -gt 1 ]; then
        now=$(date +%s)
        echo "  waited $(( now - start ))s for: ${desc}" >&2
      fi
      return 0
    fi
    now=$(date +%s)
    if [ "$now" -ge "$deadline" ]; then
      echo "  TIMEOUT after $(( now - start ))s (${attempts} attempts) waiting for: ${desc}" >&2
      return 1
    fi
    sleep "$interval"
  done
}

# assert_eventually DESCRIPTION TIMEOUT_SECONDS COMMAND [ARGS...]
#
# wait_until, but calls fail() on timeout instead of returning 1. Use when the
# precondition not arriving IS the test failure.
assert_eventually() {
  local desc="$1"
  local timeout="$2"
  shift 2
  if ! wait_until "$desc" "$timeout" "$@"; then
    fail "timed out after ${timeout}s waiting for: ${desc}"
    return 1
  fi
  return 0
}

# require_wait_budget SECONDS [WHAT]
#
# Declare the longest time this script can spend in its own bounded waits
# (polling loops plus fixed sleeps, summed over every step), once, after
# begin_suite. scripts/run-suite.sh kills each script at TEST_TIMEOUT with
# `timeout` (exit 124): a script whose waits do not fit inside that cap is
# killed mid-poll, never reaches its own verdict (pass, fail, or documented
# skip), and its red reads as "the harness killed it" rather than as a result.
# That is how test-replication-schedule.sh (180 s wait) died under the mesh
# job's default 120 s cap (artifact-keeper-test#832).
#
# If SECONDS plus WAIT_BUDGET_MARGIN (default 30 s, for setup, curl calls and
# cleanup) exceeds the cap, this fails the suite loudly, naming both numbers,
# instead of letting `timeout` kill it later. Raise the job's TEST_TIMEOUT or
# lower the script's wait; never let the two drift apart. Prints nothing when
# the budget fits.
#
# The cap is RUN_SUITE_TIMEOUT, which run-suite.sh exports as the value it
# enforces. A script run by hand (bash tests/mesh/test-x.sh) has no killer and
# no RUN_SUITE_TIMEOUT, so nothing is checked: common.sh's TEST_TIMEOUT
# fallback of 120 s is not a limit anyone enforces there.
require_wait_budget() {
  local secs="$1" what="${2:-bounded waits}"
  local margin="${WAIT_BUDGET_MARGIN:-30}"
  local cap="${RUN_SUITE_TIMEOUT:-}"
  [ -n "$cap" ] || return 0
  if ! [[ "$secs" =~ ^[0-9]+$ ]] || ! [[ "$margin" =~ ^[0-9]+$ ]] || ! [[ "$cap" =~ ^[0-9]+$ ]]; then
    begin_test "Wait budget fits TEST_TIMEOUT"
    fail_fatal "require_wait_budget: non-integer budget '${secs}', margin '${margin}' or run-suite.sh TEST_TIMEOUT '${cap}'"
    return 1
  fi
  if [ $(( secs + margin )) -gt "$cap" ]; then
    begin_test "Wait budget fits TEST_TIMEOUT"
    fail_fatal "this script's ${what} can take ${secs}s (+${margin}s setup margin = $(( secs + margin ))s), more than TEST_TIMEOUT=${cap}s: run-suite.sh would kill it (exit 124) before its verdict. Raise the job's TEST_TIMEOUT or lower the wait."
    return 1
  fi
  return 0
}

# repo_lists_artifact REPO_KEY NEEDLE
#
# A wait_until predicate: true when GET /api/v1/repositories/REPO_KEY/artifacts
# answers 2xx and its body contains NEEDLE (an artifact path or file name).
# Use it in place of `sleep N` between a write that lands an artifact row
# (PUT upload, promotion copy) and the step that reads it back by listing, so
# the wait ends the moment the row is listable and a row that never lands is a
# named timeout, not an empty-listing assertion a step later:
#
#   wait_until "app.jar listed in ${KEY}" 20 repo_lists_artifact "$KEY" app.jar \
#     || fail "app.jar never appeared in ${KEY} within 20s"
repo_lists_artifact() {
  local body
  body=$(api_get "/api/v1/repositories/${1}/artifacts" 2>/dev/null) || return 1
  case "$body" in
    *"$2"*) return 0 ;;
  esac
  return 1
}

wait_for_file_value() {
  local file="$1"
  local pattern="$2"
  local timeout="${3:-5}"
  local elapsed=0
  local step=0.2
  local steps
  steps=$(awk -v t="$timeout" -v s="$step" 'BEGIN{print int(t/s)}')
  for _ in $(seq 1 "$steps"); do
    if [ -f "$file" ] && grep -qE "$pattern" "$file" 2>/dev/null; then
      return 0
    fi
    sleep "$step"
    elapsed=$((elapsed + 1))
  done
  return 1
}

# mock_counter_key PATH
# Filename component the mock upstream uses for its per-path GET counter
# (request-count.<key>): slashes become underscores, anything outside
# [A-Za-z0-9_.-] is dropped, truncated to 128 chars. Mirrors
# tests/lib/mock-upstream.py's _safe_counter_key.
mock_counter_key() {
  echo "$1" | tr '/' '_' | tr -dc 'A-Za-z0-9_.-' | cut -c1-128
}

# wait_for_proxy_cache_warm URL COUNTER_FILE [ATTEMPTS]
#
# Blocks until the proxy cache demonstrably serves URL WITHOUT contacting the
# mock upstream -- i.e. until a fetch leaves the mock's per-path GET counter
# unchanged. Returns 0 once warm, 1 on timeout.
#
# Why a fetch returning the right bytes is NOT proof the bytes are cached:
# the backend publishes a proxy-cache entry from a writer task that outlives
# the client response. The response completes as soon as the last body byte is
# teed to the client; the entry only becomes readable afterwards, once that
# task has finished writing the body to its private staging key, copied it onto
# the live key, discarded the staging object, pinned the storage ETag and
# written the __cache_meta__.json sidecar. Freshness is evaluated from that
# sidecar, so a request landing inside the window sees no entry, classifies a
# miss, and goes back to the upstream.
#
# Any assertion phrased as "... for a PREVIOUSLY-CACHED artifact" must
# therefore establish that the artifact really is cached before it perturbs the
# upstream, or it is asserting against that race rather than against the
# behaviour it names. test-cache-stampede.sh already leans on the same
# property via wait_for_counter_stable before its post-stampede cache-hit
# assertion; this is the explicit, positively-confirmed form.
#
# The probe fetches are harmless: callers invoke this BEFORE tampering with the
# upstream, so a probe that misses simply re-primes with the same known-good
# bytes and the next probe confirms.
#
# Callers MUST treat a non-zero return as a FAILURE, never a skip: a proxy
# cache that never becomes readable is a real backend defect and has to turn
# the gate red.
wait_for_proxy_cache_warm() {
  local url="$1"
  local counter_file="$2"
  local attempts="${3:-40}"
  local before after
  local _i
  for _i in $(seq 1 "$attempts"); do
    before=$(cat "$counter_file" 2>/dev/null || echo 0)
    curl -s -o /dev/null $CURL_TIMEOUT -H "$(auth_header)" "$url" >/dev/null 2>&1 || true
    after=$(cat "$counter_file" 2>/dev/null || echo 0)
    if [ "$before" = "$after" ]; then
      return 0
    fi
    sleep 0.25
  done
  return 1
}

# wait_for_incus_upload_finalized REPO_KEY SESSION_ID [ATTEMPTS]
#
# Blocks until an Incus upload session reaches its terminal `completed` state.
# Returns 0 on completed, 1 on `failed` (echoing finalize_error to stderr) or
# on timeout. Default budget is 60 x 0.25s = ~15s.
#
# Why a 2xx from the image PUT is NOT proof the image is in the catalog:
# PUT /incus/{repo}/images/{product}/{version}/{file} streams the body to a
# scratch file, inserts an `incus_upload_sessions` row in `finalizing`, spawns
# the backend push on a background task and returns 202 Accepted (#1471/#1494 —
# the multi-GiB push would otherwise outlive an L7 gateway timeout). The
# `artifacts` row is written by that background task, AFTER it has pushed the
# bytes through the repo's StorageBackend. Every catalog and download surface
# reads `artifacts`:
#
#   GET /streams/v1/images.json  -> SELECT ... FROM artifacts WHERE ...
#   GET /streams/v1/index.json   -> SELECT DISTINCT a.name FROM artifacts ...
#   GET /images/{p}/{v}/{file}   -> SELECT ... FROM artifacts ... else 404
#
# so a request landing inside that window sees an EMPTY catalog: images.json
# still returns a well-formed `products:1.0` document, just with `products: {}`.
# The format assertion passes and the product assertion fails, which reads like
# a catalog-generation bug rather than a missed race.
#
# Any assertion phrased as "... the uploaded image appears in the catalog" must
# therefore establish that finalize is DONE before it asserts, or it is racing
# the background task rather than testing catalog generation. The upload
# session is the product's own documented completion signal (the 202 carries
# `session_id` plus a `Location` header pointing at it), and it is INDEPENDENT
# of the catalog — so waiting on it keeps the catalog assertion meaningful
# instead of making it self-fulfilling. Do not substitute a blanket `sleep`:
# it is simultaneously too short on a loaded namespace and pure dead time on an
# idle one.
#
# Callers MUST treat a non-zero return as a FAILURE, never a skip: a finalize
# that never completes, or that lands in `failed`, is a real backend defect and
# has to turn the gate red under its own name.
wait_for_incus_upload_finalized() {
  local repo_key="$1"
  local session_id="$2"
  local attempts="${3:-60}"
  local _i _resp _status
  for _i in $(seq 1 "$attempts"); do
    _resp=$(curl -sf $CURL_TIMEOUT -H "$(format_auth_header)" \
      "${BASE_URL}/incus/${repo_key}/uploads/${session_id}" 2>/dev/null) || _resp=""
    _status=$(echo "$_resp" | jq -r '.status // empty' 2>/dev/null) || _status=""
    case "$_status" in
      completed)
        return 0
        ;;
      failed)
        echo "incus finalize failed for session ${session_id}: $(echo "$_resp" | jq -r '.finalize_error // "unknown"' 2>/dev/null)" >&2
        return 1
        ;;
    esac
    sleep 0.25
  done
  echo "incus upload session ${session_id} never reached 'completed' (last status: ${_status:-<unreachable>})" >&2
  return 1
}

# artifact_listed REPO_KEY NEEDLE [VERSION]
#
# True when the repository's management listing
# (GET /api/v1/repositories/{key}/artifacts?q=NEEDLE) holds a live `artifacts`
# row whose name or path contains NEEDLE (case-insensitive) and, when VERSION
# is given, whose version equals VERSION or whose path contains it. One short
# request (10 s cap) so it can be polled.
#
# This is the row every hosted-format index, packument, catalog and download
# handler reads, observed through a surface that is NOT the format's own
# index, so waiting on it does not make an index assertion self-fulfilling.
artifact_listed() {
  local repo_key="$1" needle="$2" version="${3:-}" body
  body=$(curl -sf --max-time 10 --connect-timeout 5 -H "$(auth_header)" -G \
    --data-urlencode "q=${needle}" --data-urlencode "per_page=100" \
    "${BASE_URL}/api/v1/repositories/${repo_key}/artifacts" 2>/dev/null) || return 1
  jq -e --arg n "$needle" --arg v "$version" '
    ($n | ascii_downcase) as $n
    | [ (.items // [])[]
        | select(((.name // "") | ascii_downcase | contains($n))
                 or ((.path // "") | ascii_downcase | contains($n)))
        | select($v == "" or (.version // "") == $v or ((.path // "") | contains($v))) ]
    | length > 0' <<<"$body" >/dev/null 2>&1
}

# await_artifact_listed REPO_KEY NEEDLE [VERSION] [TIMEOUT_SECS]
#
# The replacement for the `upload; sleep 1; assert the index` shape
# (artifact-keeper-test#364): blocks until artifact_listed is true, bounded at
# TIMEOUT_SECS (default 30). On success it records nothing, so the suite's
# test count is unchanged and the next assertion runs as before. On timeout it
# records a FAIL case of its own, named after the precondition, and then
# restores the current test's context, so the red case in JUnit says "the
# upload never landed" instead of blaming whichever index check came next.
#
# Returns 0 either way (the suite runs under set -e and the failure is already
# recorded); a caller that must branch on it uses
# `wait_until ... artifact_listed ...` directly. A row that never appears is a
# product failure (a 2xx upload that did not persist), never a skip.
# After the first precondition timeout in a script, later waits get a short
# budget: an upload path that regressed across the whole suite must not spend
# 30 s per call site and run past run-suite.sh's TEST_TIMEOUT (exit 124, no
# JUnit), which would lose the very Precondition cases that name the failure.
_AWAIT_LISTED_TIMED_OUT=0
await_artifact_listed() {
  local repo_key="$1" needle="$2" version="${3:-}" timeout="${4:-30}"
  if [ "$_AWAIT_LISTED_TIMED_OUT" -gt 0 ] && [ "$timeout" -gt 3 ]; then
    timeout=3
  fi
  local what="'${needle}'${version:+ version ${version}} listed in ${repo_key}"
  if wait_until "$what" "$timeout" artifact_listed "$repo_key" "$needle" "$version"; then
    return 0
  fi
  _AWAIT_LISTED_TIMED_OUT=$(( _AWAIT_LISTED_TIMED_OUT + 1 ))
  local saved_name="${_TEST_NAME:-}" saved_start="${_TEST_START:-$(date +%s)}"
  _TEST_NAME="Precondition: ${what}"
  _TEST_START=$(( $(date +%s) - timeout ))
  fail "no artifacts row for ${needle}${version:+ ${version}} appeared in GET /api/v1/repositories/${repo_key}/artifacts within ${timeout}s after the upload"
  _TEST_NAME="$saved_name"
  _TEST_START="$saved_start"
  return 0
}

# wait_for_counter_stable FILE TIMEOUT_SECS [STABLE_WINDOW_SECS]
# Polls a numeric counter file (e.g. mock peak-inflight) until its value has
# not changed for STABLE_WINDOW_SECS (default 0.6s) or TIMEOUT_SECS fires.
# Use this in place of `sleep 1` when reading mock-upstream peak counters.
# Echoes the final value on stdout. Returns 0 if stable; 1 on timeout.
wait_for_counter_stable() {
  local file="$1"
  local timeout="${2:-5}"
  local stable_window="${3:-0.6}"
  local last="" cur=""
  local stable_for=0
  local elapsed=0
  local steps
  steps=$(awk -v t="$timeout" 'BEGIN{print int(t/0.2)}')
  local stable_steps
  stable_steps=$(awk -v t="$stable_window" 'BEGIN{print int(t/0.2)}')
  for _ in $(seq 1 "$steps"); do
    cur=$(cat "$file" 2>/dev/null || echo "")
    if [ -n "$cur" ] && [ "$cur" = "$last" ]; then
      stable_for=$((stable_for + 1))
      if [ "$stable_for" -ge "$stable_steps" ]; then
        echo "$cur"
        return 0
      fi
    else
      stable_for=0
      last="$cur"
    fi
    sleep 0.2
    elapsed=$((elapsed + 1))
  done
  echo "$last"
  return 1
}

# ---------------------------------------------------------------------------
# EXPECT_FAILURE self-test mode
# ---------------------------------------------------------------------------
#
# When EXPECT_FAILURE=1 is set, the *suite-level* exit code is inverted at
# end_suite: a passing suite returns non-zero and a failing suite returns 0.
# Use this to verify that a load-bearing assertion actually catches a known
# breakage (e.g. point the test at a backend image with the semaphore
# disabled and confirm EXIT=0 with the inversion). Without this, "the test
# passed" is indistinguishable from "the test could never fail".
#
# This only inverts the exit code; it does NOT silence per-test failure
# output, so logs still tell you which assertion fired.

# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

# Escape special XML characters in attribute values.
_xml_escape() {
  # The backslashes before each & are load-bearing. bash 5.2 adopted ksh93's
  # patsub_replacement (on by default), under which an unquoted & in the
  # REPLACEMENT of ${var//pat/repl} expands to the text the pattern matched.
  # Unescaped, `${s//>/&gt;}` therefore produced ">gt;" and `${s//\'/&apos;}`
  # produced "'apos;" on every runner with bash >= 5.2, silently mangling every
  # JUnit message, skip reason and failure body the gate publishes. `\&` is a
  # literal ampersand on both sides of that change, so this is correct on 5.1
  # and 5.2 alike. The &amp; line survived only by coincidence (the matched
  # text there IS "&"); it is escaped too, so the rule is uniform.
  local s="$1"
  s="${s//&/\&amp;}"
  s="${s//</\&lt;}"
  s="${s//>/\&gt;}"
  s="${s//\"/\&quot;}"
  s="${s//\'/\&apos;}"
  echo "$s"
}

# ---------------------------------------------------------------------------
# Remote / Virtual repository helpers
# ---------------------------------------------------------------------------

# create_remote_repo KEY FORMAT UPSTREAM_URL [DESCRIPTION]
# Creates a remote (proxy) repository that caches artifacts from an upstream.
create_remote_repo() {
  local key="$1"
  local format="$2"
  local upstream_url="$3"
  local description="${4:-Remote proxy for ${format}}"

  local payload
  payload=$(jq -n \
    --arg key "$key" \
    --arg name "$key" \
    --arg format "$format" \
    --arg upstream_url "$upstream_url" \
    --arg description "$description" \
    '{key: $key, name: $name, format: $format, repo_type: "remote", upstream_url: $upstream_url, description: $description, is_public: true}')

  api_post "/api/v1/repositories" "$payload" > /dev/null
}

# create_virtual_repo KEY FORMAT [MEMBER_KEYS] [DESCRIPTION]
# Creates a virtual repository that aggregates multiple backing repos.
# MEMBER_KEYS is a comma-separated list of repository keys (e.g. "local-npm,remote-npm").
# If omitted, the virtual repo is created with no members (add them later via the API).
create_virtual_repo() {
  local key="$1"
  local format="$2"
  local member_keys="${3:-}"
  local description="${4:-Virtual repo for ${format}}"

  local payload
  payload=$(jq -n \
    --arg key "$key" \
    --arg name "$key" \
    --arg format "$format" \
    --arg description "$description" \
    '{key: $key, name: $name, format: $format, repo_type: "virtual", description: $description, is_public: true}')

  api_post "/api/v1/repositories" "$payload" > /dev/null

  # Add each member repository (if any specified). Use a subshell tr to split
  # on commas so we don't leak `IFS=','` into downstream `api_post` calls -- the
  # earlier in-place `local IFS=','` form caused `$CURL_TIMEOUT` to splat as a
  # single arg rather than multiple flags, producing
  # `curl: option --max-time 60 --connect-timeout 10: is unknown`.
  if [ -n "$member_keys" ]; then
    local member
    for member in $(printf '%s\n' "$member_keys" | tr ',' '\n'); do
      local member_payload
      member_payload=$(jq -n --arg key "$member" '{member_key: $key}')
      api_post "/api/v1/repositories/${key}/members" "$member_payload" > /dev/null
    done
  fi
}

# ---------------------------------------------------------------------------
# Scan helpers
# ---------------------------------------------------------------------------

# wait_for_scan REPO_KEY ARTIFACT_PATH [TIMEOUT_SECS]
# Polls the scan endpoint until the status is no longer "pending" or "scanning".
# Returns the final scan status on stdout.
wait_for_scan() {
  local repo_key="$1"
  local artifact_path="$2"
  local timeout="${3:-60}"

  local elapsed=0
  local status=""
  while [ "$elapsed" -lt "$timeout" ]; do
    local resp
    resp=$(api_get "/api/v1/repositories/${repo_key}/artifacts/${artifact_path}/security/scan" 2>/dev/null) || true
    if [ -n "$resp" ]; then
      status=$(echo "$resp" | jq -r '.scan_status // .status // "unknown"')
      if [ "$status" != "pending" ] && [ "$status" != "scanning" ]; then
        echo "$status"
        return 0
      fi
    fi
    sleep 3
    elapsed=$(( elapsed + 3 ))
  done

  echo "${status:-timeout}"
  return 1
}

# assert_scan_completed REPO_KEY ARTIFACT_PATH
# Waits for the scan to finish and asserts the status is "completed" or "clean".
assert_scan_completed() {
  local repo_key="$1"
  local artifact_path="$2"

  local status
  if ! status=$(wait_for_scan "$repo_key" "$artifact_path" 60); then
    fail "scan did not complete within 60s for ${repo_key}/${artifact_path} (status: ${status})"
    return 1
  fi

  if [ "$status" != "completed" ] && [ "$status" != "clean" ]; then
    fail "expected scan status 'completed' or 'clean', got '${status}' for ${repo_key}/${artifact_path}"
    return 1
  fi
  return 0
}

# assert_scan_has_findings REPO_KEY ARTIFACT_PATH
# Waits for the scan and verifies the findings array is non-empty.
assert_scan_has_findings() {
  local repo_key="$1"
  local artifact_path="$2"

  wait_for_scan "$repo_key" "$artifact_path" 60 > /dev/null || true

  local resp
  resp=$(api_get "/api/v1/repositories/${repo_key}/artifacts/${artifact_path}/security/scan") || {
    fail "failed to fetch scan results for ${repo_key}/${artifact_path}"
    return 1
  }

  local count
  count=$(echo "$resp" | jq '.findings | length // 0')
  if [ "$count" -eq 0 ]; then
    fail "expected scan findings for ${repo_key}/${artifact_path}, got none"
    return 1
  fi
  return 0
}

# trigger_and_wait_scan ARTIFACT_ID [TIMEOUT_SECS] [SCAN_TYPE]
#
# Triggers POST /api/v1/security/scan for the given artifact_id and polls
# GET /api/v1/security/scans?artifact_id=X until the most-recent matching row
# (optionally filtered by scan_type=SCAN_TYPE) reaches a terminal state, then
# echoes its scan_id on stdout.
#
# Return codes:
#   0 -- scan reached a terminal state (completed|failed|error|cancelled);
#        scan_id echoed on stdout
#   2 -- scanner not available: HTTP 501/502/503/504 from trigger, or HTTP 500
#        with body matching /scanner.*not.*configured/. Caller should skip.
#   3 -- trigger succeeded but the scan did not reach a terminal state within
#        timeout (stuck running/pending). Caller should fail with a timeout
#        message rather than skip — this is the exact bug class the suite
#        exists to catch.
#   1 -- any other non-2xx trigger response. Caller should fail.
#
# WORK_DIR must be set (callers should invoke setup_workdir first); response
# bodies are written under WORK_DIR/ for diagnostic capture. artifact_id is
# sanitized into the filename so a backend-returned id containing path
# separators cannot escape WORK_DIR.
trigger_and_wait_scan() {
  local artifact_id="$1"
  local timeout="${2:-180}"
  local scan_type="${3:-}"
  local trigger_status final_status="" scan_id="" elapsed=0
  local safe_id="${artifact_id//[^a-zA-Z0-9._-]/_}"
  local trig_body="${WORK_DIR}/trig-${safe_id}.json"

  trigger_status=$(curl -s -o "$trig_body" -w '%{http_code}' \
    -X POST -H "$(auth_header)" -H "Content-Type: application/json" \
    -d "{\"artifact_id\":\"${artifact_id}\"}" \
    "${BASE_URL}/api/v1/security/scan") || trigger_status="000"

  case "$trigger_status" in
    501|502|503|504) return 2 ;;
    500)
      if grep -qi "scanner.*not.*configured" "$trig_body" 2>/dev/null; then
        return 2
      fi
      echo "POST /security/scan returned HTTP 500" >&2
      return 1
      ;;
  esac
  if [[ ! "$trigger_status" =~ ^2[0-9][0-9]$ ]]; then
    echo "POST /security/scan returned HTTP ${trigger_status}" >&2
    return 1
  fi

  # jq selector: optionally filter items by scan_type before picking the first row.
  # Accept both envelope shapes ({items:[...]} and bare array) since the
  # backend's response shape differs between the per-artifact and the global
  # scans endpoint.
  local jq_pick
  if [ -n "$scan_type" ]; then
    jq_pick="[(.items // .)[]? | select(.scan_type==\"${scan_type}\")] | .[0]"
  else
    jq_pick="(.items // .)[0]"
  fi

  while [ "$elapsed" -lt "$timeout" ]; do
    local scans_resp
    scans_resp=$(api_get "/api/v1/security/scans?artifact_id=${artifact_id}&per_page=20" 2>/dev/null) || true
    if [ -n "$scans_resp" ]; then
      scan_id=$(echo "$scans_resp" | jq -r "${jq_pick}.id // empty" 2>/dev/null || echo "")
      final_status=$(echo "$scans_resp" | jq -r "${jq_pick}.status // empty" 2>/dev/null || echo "")
      case "$final_status" in
        completed|failed|error|cancelled) break ;;
      esac
    fi
    sleep 5
    elapsed=$((elapsed + 5))
  done

  echo "$scan_id"
  case "$final_status" in
    completed|failed|error|cancelled) return 0 ;;
  esac
  # Did not reach a terminal state. Distinguish "no row at all" (likely skip-
  # worthy; backend never accepted the scan) from "stuck running" (must fail).
  if [ -z "$scan_id" ]; then return 2; fi
  return 3
}

# ---------------------------------------------------------------------------
# SBOM helpers
# ---------------------------------------------------------------------------

# get_sbom REPO_KEY ARTIFACT_NAME ARTIFACT_VERSION
# Fetches the SBOM for a specific artifact version. Outputs the JSON response.
get_sbom() {
  local repo_key="$1"
  local artifact_name="$2"
  local artifact_version="$3"

  api_get "/api/v1/repositories/${repo_key}/artifacts/${artifact_name}/${artifact_version}/sbom"
}

# assert_sbom_has_components REPO_KEY ARTIFACT_NAME ARTIFACT_VERSION [MIN_COUNT]
# Fetches the SBOM and asserts the components array has at least MIN_COUNT entries.
assert_sbom_has_components() {
  local repo_key="$1"
  local artifact_name="$2"
  local artifact_version="$3"
  local min_count="${4:-1}"

  local resp
  resp=$(get_sbom "$repo_key" "$artifact_name" "$artifact_version") || {
    fail "failed to fetch SBOM for ${repo_key}/${artifact_name}@${artifact_version}"
    return 1
  }

  local count
  count=$(echo "$resp" | jq '.components | length // 0')
  if [ "$count" -lt "$min_count" ]; then
    fail "expected >= ${min_count} SBOM components for ${repo_key}/${artifact_name}@${artifact_version}, got ${count}"
    return 1
  fi
  return 0
}

# ---------------------------------------------------------------------------
# Cache helpers
# ---------------------------------------------------------------------------

# assert_artifact_cached REPO_KEY ARTIFACT_PATH
# Verifies that an artifact exists in the repository's artifact list.
assert_artifact_cached() {
  local repo_key="$1"
  local artifact_path="$2"

  local resp
  resp=$(api_get "/api/v1/repositories/${repo_key}/artifacts") || {
    fail "failed to list artifacts for ${repo_key}"
    return 1
  }

  local found
  found=$(echo "$resp" | jq --arg path "$artifact_path" '
    if type == "array" then map(select(.path == $path or .name == $path)) | length
    elif .items then [.items[] | select(.path == $path or .name == $path)] | length
    else 0
    end
  ')
  if [ "$found" -eq 0 ]; then
    fail "artifact '${artifact_path}' not found in cached artifacts for ${repo_key}"
    return 1
  fi
  return 0
}

# ---------------------------------------------------------------------------
# Proxy helpers
# ---------------------------------------------------------------------------

# proxy_and_verify REPO_KEY FORMAT PACKAGE_NAME PACKAGE_VERSION
# Pulls an artifact through the remote proxy using the format-native endpoint,
# then verifies it was cached locally.
#
# Format handlers are mounted at the top level (`/npm/<key>`, `/pypi/<key>`,
# `/cargo/<key>`, ...), not under `/api/v1`. Earlier paths here used
# `/api/v1/pypi/...`, `/api/v1/crates/...`, `/api/v1/nuget/...` (never routes;
# since artifact-keeper/artifact-keeper PR 6301 they answer a JSON 404) and
# `/<key>/...` without the format prefix (never routed at all).
proxy_and_verify() {
  local repo_key="$1"
  local format="$2"
  local package_name="$3"
  local package_version="$4"

  local pull_path=""
  case "$format" in
    npm)
      # Scoped names keep the scope in the path but not in the tarball name.
      pull_path="/npm/${repo_key}/${package_name}/-/${package_name##*/}-${package_version}.tgz"
      ;;
    pypi)
      pull_path="/pypi/${repo_key}/simple/${package_name}/${package_name}-${package_version}.tar.gz"
      ;;
    maven)
      # Expects package_name as "group/artifact" (e.g. "org/example/mylib")
      pull_path="/maven/${repo_key}/${package_name}/${package_version}/${package_name##*/}-${package_version}.jar"
      ;;
    cargo)
      pull_path="/cargo/${repo_key}/api/v1/crates/${package_name}/${package_version}/download"
      ;;
    nuget)
      # NuGet v3 flat container: lowercased id and version.
      local nuget_id nuget_ver
      nuget_id=$(printf '%s' "$package_name" | tr '[:upper:]' '[:lower:]')
      nuget_ver=$(printf '%s' "$package_version" | tr '[:upper:]' '[:lower:]')
      pull_path="/nuget/${repo_key}/v3/flatcontainer/${nuget_id}/${nuget_ver}/${nuget_id}.${nuget_ver}.nupkg"
      ;;
    go)
      pull_path="/go/${repo_key}/${package_name}/@v/${package_version}.zip"
      ;;
    docker|oci)
      # For OCI/Docker, pull the manifest to trigger caching
      pull_path="/v2/${repo_key}/${package_name}/manifests/${package_version}"
      ;;
    *)
      pull_path="/api/v1/repositories/${repo_key}/artifacts/${package_name}/${package_version}"
      ;;
  esac

  local http_status
  http_status=$(curl -s -o /dev/null -w '%{http_code}' $CURL_TIMEOUT \
    -H "$(format_auth_header)" \
    "${BASE_URL}${pull_path}") || true

  if [ "$http_status" -lt 200 ] 2>/dev/null || [ "$http_status" -ge 300 ] 2>/dev/null; then
    fail "proxy pull failed for ${format}/${package_name}@${package_version}: HTTP ${http_status}"
    return 1
  fi

  # Verify the artifact was cached
  assert_artifact_cached "$repo_key" "${package_name}" || return 1
  return 0
}
