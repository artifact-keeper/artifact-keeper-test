#!/usr/bin/env bash
# =============================================================================
# scripts/conda-scale-report.sh: render the conda scale release-gate table
# (artifact-keeper#4172, #4188, #4189) from conda-fleet-3k run summaries
# =============================================================================
# Usage: conda-scale-report.sh DIR
#   DIR holds one <run>/summary.json per fleet run (the conda-fleet-3k tier
#   writes them under results/conda-fleet-3k/conda-fleet/). Prints Markdown:
#   one table per run with each gate row's measured value and PASS/FAIL, ready
#   for $GITHUB_STEP_SUMMARY or the release PR. INFO rows are reported, not
#   judged (pixi's connection count: it opens one per package against any
#   server). Exits 1 when any judged row of any run fails (F7, the nofile
#   1024 control, is reported only), and 2
#   when DIR holds no summary at all: a gate that never ran is red.
# =============================================================================
set -euo pipefail
DIR="${1:?usage: conda-scale-report.sh DIR}"
command -v jq >/dev/null 2>&1 || { echo "conda-scale-report.sh: needs jq" >&2; exit 3; }

shopt -s nullglob
summaries=("${DIR%/}"/*/summary.json)
if [ "${#summaries[@]}" -eq 0 ]; then
  echo "### conda fleet release gate: NOT RUN"
  echo
  echo "No run summary under \`${DIR}\`. A gate that did not run is red."
  exit 2
fi

rc=0
for s in "${summaries[@]}"; do
  out="$(jq -r '
    def row($name; $value; $ok): "| \($name) | \($value) | \(if $ok == null then "INFO" elif $ok then "PASS" else "FAIL" end) |";
    . as $s
    | ($s.run.run == "F7") as $control
    | [
        "### \($s.run.run): \($s.run.installers) x \($s.run.lock) (\($s.run.packages) packages), \($s.run.client) via \($s.run.via)\(if $control then " (control, reported only)" else "" end)",
        "",
        "| Gate | Measured | Result |",
        "|---|---|---|",
        row("Installs succeed (100 %)"; "\($s.succeeded)/\($s.installers); wall p50 \($s.wall_s.p50) s, max \($s.wall_s.max) s"; $s.succeeded == $s.run.installers and $s.installers == $s.run.installers),
        row("No 5xx except a counted load-shed 503"; "5xx \($s.http_5xx) (503 \($s.http_503); counted sheds: database gate \($s.db_requests_shed), package gate \($s.conda_package_shed), backstop \($s.backstop_shed // 0))"; $s.http_5xx == $s.http_503 and $s.http_503 <= ($s.db_requests_shed + $s.conda_package_shed + ($s.backstop_shed // 0))),
        row("No Too many open files"; "\($s.emfile)"; $s.emfile == 0),
        row("No DB pool acquire timeout (#4182)"; "\($s.db_pool_acquire_failures)"; $s.db_pool_acquire_failures == 0),
        row("Pool and Postgres within budget (#4182)"; "pool active peak \($s.pool_active_peak)/\($s.pool_max); Postgres \($s.pg_connections_peak)/\($s.pg_max_connections) (active \($s.pg_active_peak))"; ($s.pool_active_peak // 0) <= ($s.pool_max // 0) and ($s.pg_connections_peak // 1e9) < ($s.pg_max_connections // 0)),
        row("p99 package GET <= 500 ms"; "p50 \($s.package_get_p50_ms) / p95 \($s.package_get_p95_ms) / p99 ~\($s.package_get_p99_ms) ms over \($s.package_gets) GETs"; $s.package_gets > 0 and $s.package_gets_within_500ms >= 0.99 * $s.package_gets),
        row("Backend RSS +<= 256 MiB"; "idle \($s.rss_idle_mib) MiB, peak \($s.rss_peak_mib) MiB (+\($s.rss_increase_mib))"; ($s.rss_increase_mib // 1e9) <= 256),
        row("Keep-alive: connects per installer <= 2 x concurrency (#4183)"; "\($s.installer_active_opens.min)..\($s.installer_active_opens.max) for \($s.run.packages) packages at concurrency \($s.run.concurrency); backend accepted \($s.backend_passive_opens)"; if $s.run.client == "pixi" then null else ($s.installer_active_opens.max // 1e9) <= 2 * $s.run.concurrency end)
      ]
    + (if $s.mutation then [row("Mutation under load visible after the run"; "withdraw \($s.mutation.withdraw_status), upload \($s.mutation.upload_status) at T+\($s.mutation.at_s) s; new listed \($s.mutation.new_listed), withdrawn listed \($s.mutation.old_listed)"; $s.mutation.withdraw_status < 300 and $s.mutation.upload_status < 300 and $s.mutation.new_listed and ($s.mutation.old_listed | not))] else [] end)
    + [""]
    | .[]' "$s")"
  printf '%s\n' "$out"
  case "$(jq -r .run.run "$s")" in F7) ;; *) printf '%s' "$out" | grep -q '| FAIL |$' && rc=1 ;; esac
done
exit "$rc"
