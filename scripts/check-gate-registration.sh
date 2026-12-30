#!/usr/bin/env bash
# check-gate-registration.sh - fail when a DTF tier or a test script is run by
# no release-gate job.
#
# run-tiers.sh takes tier names from a hand-written matrix and the suite jobs
# each run one directory, so a new tier or a script in the wrong place runs
# nowhere and nothing turns red. This lists every tier and script with the job
# that runs it, and fails on one that has none unless
# scripts/ci/gate-unwired-allowlist.txt names it with a reason.
#
# Only release-gate.yml is read. It is the workflow the artifact-keeper release
# calls; the other workflow_call files here (mesh-tests, format-tests,
# resilience-tests, stress-tests) are called by nothing, so being named in one
# of them does not count.
#
# Items:
#   tier    a directory with a manifest under deploy-test/harness/tiers/
#   script  tests/**/test-*.sh, plus every tests/release-gate/*.sh (each of
#           those is a gate entry point whatever its name); tests/lib is not
#           test scripts
# A tier is run by the dtf-gate (blocking) or dtf-advisory (advisory) matrix
# row that names it. A script is run by a job that
#   - calls scripts/run-suite.sh on its suite, less --exclude / --filter
#   - loops over tests/<dir>/test-*.sh (not recursive), the resilience legs
#   - names it in a format-tests batch (read by scripts/ci/gate-format-batches.sh)
#   - runs it by path
# and is advisory when that job, or that step, is continue-on-error.
#
# Prints kind<TAB>name<TAB>class<TAB>where per item, class being blocking,
# advisory or unwired. This runs no test and touches no cluster.
#
# Usage: scripts/check-gate-registration.sh [--root DIR]
#
# Exits 1 when an item is unwired and not in the allowlist, or an allowlist
# entry is malformed or names an item that is wired or does not exist; 2 when
# the tree or a job cannot be read; 0 otherwise.

set -uo pipefail
export LC_ALL=C

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
while [ $# -gt 0 ]; do
  case "$1" in
    --root) ROOT="${2:?--root needs a directory}"; shift 2 ;;
    -h|--help) sed -n '2,36p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
cd "$ROOT" || exit 2

GATE=.github/workflows/release-gate.yml
TIERS_DIR=deploy-test/harness/tiers
ALLOWLIST=scripts/ci/gate-unwired-allowlist.txt

die() { echo "ERROR: $*" >&2; exit 2; }
[ -f "$GATE" ] || die "no gate workflow at $ROOT/$GATE"
[ -d "$TIERS_DIR" ] || die "no tiers directory at $ROOT/$TIERS_DIR"

# ---------------------------------------------------------------------------
# What the gate runs: one record per tier, suite call, folder loop, batch loop
# or script path, as type|class|where|value|filter|exclude.
# ---------------------------------------------------------------------------
records="$(awk '
  function emit(type, class, where, value, filter, exclude) {
    if (!disabled) print type "|" class "|" where "|" value "|" filter "|" exclude
  }
  # The value after an option of run-suite.sh, or "".
  function opt(cmd, name,   v) {
    if (!match(cmd, name "[ =]+[^ ]+")) return ""
    v = substr(cmd, RSTART, RLENGTH); sub(name "[ =]+", "", v)
    return v
  }
  function class_of(value) {
    if (job_soft || step_soft == "all") return "advisory"
    if (step_soft != "" && value == step_soft) return "advisory"
    return "blocking"
  }
  function command(cmd,   dir, i, n, vals, p) {
    sub(/^[ \t]+/, "", cmd)
    if (cmd ~ /scripts\/run-suite\.sh .*--suite/) {
      emit("suite", class_of(""), job, opt(cmd, "--suite"), opt(cmd, "--filter"), opt(cmd, "--exclude"))
      return
    }
    if (cmd ~ /^for [a-z_]+ in \$\{\{ matrix\.batch\.scripts \}\}/) {
      emit("batches", class_of(""), job); return
    }
    if (match(cmd, /^for [a-z_]+ in tests\/.*\/test-\*\.sh/)) {
      dir = substr(cmd, 1, RLENGTH); sub(/^for [a-z_]+ in /, "", dir); sub(/\/test-\*\.sh$/, "", dir)
      if (!match(dir, /\$\{\{ matrix\.[a-z_]+ \}\}/)) { emit("folder", class_of(""), job, dir); return }
      p = substr(dir, RSTART + 11, RLENGTH - 14)
      n = split(axis[p], vals, /[, ]+/)
      for (i = 1; i <= n; i++) if (vals[i] != "")
        emit("folder", class_of(vals[i]), job, substr(dir, 1, RSTART - 1) vals[i] substr(dir, RSTART + RLENGTH))
      return
    }
    # A script run by path, or put in a variable the step then runs. The path
    # must be the command itself: chmod, cp and echo lines name scripts too.
    sub(/^(if +)?(! +)?/, "", cmd)
    while (match(cmd, /^[A-Za-z_]+=("[^"]*"|[^ "]*) +/)) cmd = substr(cmd, RLENGTH + 1)
    if (match(cmd, /^([a-z_]+=|bash +)?(\.\/)?tests\/[A-Za-z0-9_.\/-]+\.sh/)) {
      p = substr(cmd, 1, RLENGTH); p = substr(p, index(p, "tests/"))
      emit("path", class_of(""), job, p)
    }
  }
  /^[ \t]*(#|$)/ { next }
  /^jobs:/ { in_jobs = 1; next }
  !in_jobs { next }
  { match($0, /^ */); indent = RLENGTH }
  in_run && indent <= run_indent { in_run = 0; pending = "" }
  in_run {
    line = pending $0; pending = ""
    if (line ~ /\\$/) { sub(/\\$/, " ", line); pending = line; next }
    command(line); next
  }
  /^  [A-Za-z0-9_-]+:[ \t]*$/ {
    job = $1; sub(/:$/, "", job)
    job_soft = 0; step_soft = ""; disabled = 0; split("", axis); next
  }
  /^    continue-on-error:[ ]*true/ { job_soft = 1; next }
  /^    if:[ ]*(false|\$\{\{ *false *\}\})[ ]*$/ { disabled = 1; next }
  /^        [a-z_]+: *\[.*\]/ {
    name = $1; sub(/:$/, "", name)
    v = $0; sub(/^[^[]*\[/, "", v); sub(/\].*$/, "", v); axis[name] = v; next
  }
  (job == "dtf-gate" || job == "dtf-advisory") && /^ +- group:/ { group = $3; next }
  (job == "dtf-gate" || job == "dtf-advisory") && $1 == "tiers:" {
    for (i = 2; i <= NF && $i !~ /^#/; i++) {
      t = $i; gsub(/["\047]/, "", t)
      emit("tier", job == "dtf-gate" ? "blocking" : "advisory", job "/" group, t)
    }
    next
  }
  /^      - / { step_soft = "" }
  # A step that is soft for one matrix value only is written
  # ${{ matrix.<axis> == \047<value>\047 }}; any other expression counts as soft.
  /^ +continue-on-error:/ {
    v = $0; sub(/^ +continue-on-error: */, "", v)
    if (v ~ /^false/) step_soft = ""
    else if (v ~ /^\$\{\{ *matrix\.[a-z_]+ == \047[^\047]+\047 *\}\}/) { split(v, q, "\047"); step_soft = q[2] }
    else step_soft = "all"
    next
  }
  /^ +(- )?run: *[|>]/ { in_run = 1; run_indent = indent; pending = ""; next }
  /^ +(- )?run: */ { sub(/^ +(- )?run: */, ""); command($0) }
' "$GATE")" || die "cannot parse $GATE"

# ---------------------------------------------------------------------------
# Items, then the best class any record gives each: blocking over advisory.
# ---------------------------------------------------------------------------
mapfile -t TIERS < <(find "$TIERS_DIR" -mindepth 2 -maxdepth 2 -name manifest | sed 's#/manifest$##; s#.*/##' | sort)
mapfile -t SCRIPTS < <(find tests \( -name 'test-*.sh' -o -path 'tests/release-gate/*.sh' \) -type f \
  ! -path 'tests/lib/*' | sort)
[ "${#TIERS[@]}" -gt 0 ] || die "no tiers found under $TIERS_DIR"
[ "${#SCRIPTS[@]}" -gt 0 ] || die "no test scripts found under tests/"

declare -A CLASS WHERE
for t in "${TIERS[@]}"; do CLASS["tier $t"]=unwired; WHERE["tier $t"]=-; done
for s in "${SCRIPTS[@]}"; do CLASS["script $s"]=unwired; WHERE["script $s"]=-; done

mark() { # mark <kind> <name> <class> <where>; a name that is no item is ignored
  local key="$1 $2"
  case "${CLASS[$key]:-blocking}/$3" in
    unwired/*|advisory/blocking) CLASS[$key]="$3"; WHERE[$key]="$4" ;;
  esac
}

# The format-tests batches as "script batch" lines, from the script the nightly
# S3 lane already reads them with.
format_batches() {
  local reader="$SCRIPT_DIR/ci/gate-format-batches.sh" names b s
  names="$(GATE_WORKFLOW="$GATE" bash "$reader" list)" || return 1
  for b in $(tr -d '[]"' <<<"$names" | tr ',' ' '); do
    for s in $(GATE_WORKFLOW="$GATE" bash "$reader" scripts "$b"); do echo "$s $b"; done
  done
}
BATCHES=""
if grep -q '^batches|' <<<"$records"; then
  BATCHES="$(format_batches)" || die "cannot read the format-tests batches"
fi

while IFS='|' read -r type class where value filter exclude; do
  case "$type" in
    tier) mark tier "$value" "$class" "$where" ;;
    path) mark script "$value" "$class" "$where" ;;
    batches)
      while read -r s batch; do
        [ -n "$s" ] && mark script "tests/formats/$s" "$class" "$where/$batch"
      done <<<"$BATCHES" ;;
    folder)
      for s in "${SCRIPTS[@]}"; do
        [ "${s%/*}" = "$value" ] && mark script "$s" "$class" "$where"
      done ;;
    suite)
      # The same directory and substring rules as run-suite.sh.
      dir="tests/${value/#scenarios-/scenarios/}/"
      if [ "$value" = formats ] && [ "$exclude" = '"$EXCLUDE_ARG"' ]; then
        # The audit lane computes its list: the batches plus audit-excluded.txt.
        exclude="$({ cut -d' ' -f1 <<<"$BATCHES"
          [ -f tests/formats/audit-excluded.txt ] && grep -vE '^[[:space:]]*(#|$)' tests/formats/audit-excluded.txt
        } | paste -sd, -)"
      fi
      case "$value$filter$exclude" in
        *'$'*) die "job $where passes run-suite.sh a value this check cannot resolve" ;;
      esac
      IFS=',' read -r -a excluded <<<"$exclude"
      for s in "${SCRIPTS[@]}"; do
        [[ "$s" == "$dir"*test-*.sh && "$s" == *"$filter"* ]] || continue
        for pat in "${excluded[@]}"; do
          [ -n "$pat" ] && [[ "$s" == *"$pat"* ]] && continue 2
        done
        mark script "$s" "$class" "$where"
      done ;;
  esac
done <<<"$records"

# ---------------------------------------------------------------------------
# Allowlist, report, verdict
# ---------------------------------------------------------------------------
problems=0
problem() { echo "FAIL: $*" >&2; problems=$((problems + 1)); }

declare -A ALLOWED=()
if [ -f "$ALLOWLIST" ]; then
  n=0
  while IFS= read -r line || [ -n "$line" ]; do
    n=$((n + 1))
    [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
    if ! [[ "$line" =~ ^(tier|script)\|([^|]+)\|[^|]+\|#[0-9]+$ ]]; then
      problem "allowlist line $n is malformed: want kind|name|reason|#issue"
      continue
    fi
    kind="${BASH_REMATCH[1]}" name="${BASH_REMATCH[2]}"
    ALLOWED["$kind $name"]=1
    case "${CLASS["$kind $name"]:-gone}" in
      unwired) ;;
      gone) problem "allowlist entry $kind $name does not exist: remove the entry" ;;
      *) problem "allowlist entry $kind $name is wired (${CLASS["$kind $name"]}): remove the entry" ;;
    esac
  done < "$ALLOWLIST"
fi

declare -A COUNT=([blocking]=0 [advisory]=0 [unwired]=0)
report() { # report <kind> <name>
  local key="$1 $2"
  printf '%s\t%s\t%s\t%s\n' "$1" "$2" "${CLASS[$key]}" "${WHERE[$key]}"
  COUNT[${CLASS[$key]}]=$((COUNT[${CLASS[$key]}] + 1))
  if [ "${CLASS[$key]}" = unwired ] && [ -z "${ALLOWED[$key]:-}" ]; then
    problem "$key is run by no release-gate job and is not in $ALLOWLIST"
  fi
}
for t in "${TIERS[@]}"; do report tier "$t"; done
for s in "${SCRIPTS[@]}"; do report script "$s"; done

echo "check-gate-registration: ${#TIERS[@]} tiers and ${#SCRIPTS[@]} scripts:" \
  "${COUNT[blocking]} blocking, ${COUNT[advisory]} advisory, ${COUNT[unwired]} unwired" >&2
if [ "$problems" -gt 0 ]; then
  echo "check-gate-registration: $problems problem(s). Name a new tier in a dtf-gate or dtf-advisory row," \
    "put a script in a directory a job runs, or add kind|name|reason|#issue to $ALLOWLIST." >&2
  exit 1
fi
