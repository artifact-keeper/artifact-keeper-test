# Contributing to artifact-keeper-test

## GitHub Actions pinning convention

Every action reference in `.github/workflows/` must be pinned to a full
40-character commit SHA, with the human-readable version tag as a trailing
comment. Floating tags (`@v4`, `@main`, etc.) are not accepted in this repo
even when the upstream publishes signed releases.

Required form:

```yaml
- uses: actions/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5 # v4
```

Not accepted:

```yaml
- uses: actions/checkout@v4              # floating tag
- uses: actions/checkout@main            # mutable branch
- uses: actions/checkout@34e114876b0b   # short SHA
```

### Why

The release-gate workflow is the load-bearing supply-chain boundary for
Artifact Keeper releases. A compromised action tag silently substituting
malicious code at action-resolution time would forge the gate's signal.
SHA pins make the published tag opaque to the resolver: a tag rewrite by
the action author or a compromised release line has no effect, because
the workflow only fetches the pinned commit.

The version comment is required so reviewers can see at a glance which
release the SHA refers to without resolving the commit on the action's
repo. The comment is not load-bearing; the SHA is.

### Updating pins

Dependabot opens weekly PRs against `main` that bump each action's SHA to
the latest commit pointed to by its tracked tag (see
`.github/dependabot.yml`). Merge the dependabot PR after CI is green;
no human edit is required to keep the pins fresh.

If you need to manually bump a pin (for example, to adopt a new major
version not yet picked up by the configured tracker), find the SHA on the
action's release page or via `gh api repos/<owner>/<repo>/git/refs/tags/<tag>`,
update both the SHA and the version comment in the same edit, and run
`grep -nE 'uses:.*@' .github/workflows/*.yml` to confirm no floating tags
slipped in.

## Test script contract

See `CLAUDE.md` for the test script contract (sourcing `tests/lib/common.sh`,
RUN_ID hygiene, JUnit output, exit code semantics). This file documents the
workflow-level conventions; that one documents the test-level ones.

## Where a test goes and what makes it block

The facts below come from `.github/workflows/release-gate.yml`. A blocking job fails the release; an advisory job is reported and never does.

| You add | When it runs | Blocks |
|---|---|---|
| `test-*.sh` under `tests/admin`, `auth`, `compatibility`, `lifecycle`, `platform`, `promotion`, `pullthrough`, `rbac`, `repos`, `search`, `security` or `webhooks` | As soon as it is merged: `scripts/run-suite.sh` discovers it | Yes |
| `test-*.sh` under `tests/stress` | As soon as it is merged | No |
| `test-*.sh` directly inside `tests/resilience/crash`, `restart`, `network`, `storage` or `data` | As soon as it is merged | Yes |
| `tests/formats/test-*.sh` named in a `format-tests` batch | In `format-tests` | Yes |
| `tests/formats/test-*.sh` not named in a batch | In `format-tests-audit`, unless listed in `tests/formats/audit-excluded.txt` | No |
| A script in `tests/release-gate` | Only when a job step names it | As that job does |
| A DTF tier named in a `tiers:` group of `dtf-gate` | In `dtf-gate` | Yes |
| A DTF tier named in a `tiers:` group of `dtf-advisory` | In `dtf-advisory` | No |
| A DTF tier named in neither | In no release gate run | No |
| Anything in `tests/api`, `tests/mesh` or `tests/scenarios` | No job runs it | No |

A script placed directly in `tests/resilience/`, or in a new category directory, is run by no job. A new suite directory under `tests/` needs a job. The mesh DTF tiers are listed in `nightly-mesh.yml`, which no schedule or caller runs.

Check where a script or tier is registered:

```bash
grep -n 'test-npm.sh' .github/workflows/release-gate.yml   # a format script
grep -nE '^ +tiers:.* smoke( |$)' .github/workflows/release-gate.yml   # a tier
```

### Waivers have an expiry date

A waiver that keeps a gate job or tier advisory carries a comment with `owner:`, `expires: YYYY-MM-DD` and an exit condition. `scripts/check-waiver-expiry.sh` reads every `expires:` value in `.github/workflows/*.yml` and `tests/lib/common.sh`, and fails from the day after the date, or at once if the value is not a date; a waiver without an `expires:` line is not seen. The Waiver Expiry workflow runs it on every pull request, weekly and on demand. To clear a failure, meet the exit condition (make the job or tier blocking, or remove it) and delete the entry, or set a later date in a reviewed PR with a reason that is true on that day.

### Which test tree a gate run uses

Each job that runs tests checks out this repository and then runs `scripts/switch-tests-ref.sh`, which reads the candidate's version. If a `release/X.Y.x` branch matching that version exists here, the job runs the tests from that branch. Otherwise it runs them from `main`. A `tests_sha` input pins the tree to one commit on the chosen branch.

The exception is `format-tests-registration-check`, which blocks and never switches: it reads `main`, even for a maintenance candidate or a run with `tests_sha`.

Only the working tree switches. The workflow file, including its format batches and tier groups, stays the one that was called. A script or tier it names that the release branch lacks is reported as NOT ON THIS LINE and skipped. A test that a maintenance release needs must be on that release branch.

The version is read from `Cargo.toml` at the candidate's commit in `artifact-keeper`. While that repo's `main` carries the version of a line that has a `release/X.Y.x` branch here, the gate jobs of candidates and nightlies cut from its `main` run that branch's tests too. A test change merged only to `main` here then reaches none of those gate jobs, apart from `format-tests-registration-check` and the scripts a job takes from its first checkout (listed in the next section), and has to be cherry-picked to that branch to take effect there. The nightly S3 lane is outside the gate and runs the format tests that a batch names from the tip of `main` here, so a change to them does run there. To check, compare the version with the branches:

```bash
curl -fsSL https://raw.githubusercontent.com/artifact-keeper/artifact-keeper/main/Cargo.toml | grep -m1 '^version = '
git ls-remote --heads https://github.com/artifact-keeper/artifact-keeper-test 'release/*'
```

### When a change takes effect

The `uses:` line on the `main` branch of the `artifact-keeper` repo decides which commit of `release-gate.yml` runs, for every release line. `release-candidate.yml` is started by hand and refuses any ref but `main`, so a candidate for a maintenance line runs `main`'s copy too. The scheduled `nightly-release-gate.yml` also runs from `main` and calls the gate at the same commit for each line it tests.

A release branch's own copy of the workflows can name another ref. That ref is used only by a run started from the branch or from a tag on it: `release.yml` on a prerelease tag (a stable tag has to be certified already, and then skips the gate), or `release-gate-rehearsal.yml` or `nightly-release-gate.yml` dispatched by hand there. The jobs check out the test tree separately.

- An edit to an existing test script or DTF tier takes effect on the next run that checks out the branch holding it (a run with `tests_sha` stays on that commit).
- An edit to `release-gate.yml` merged to `main` here changes the gate jobs of a candidate or a scheduled nightly, on any line, only once the pin on `artifact-keeper`'s `main` moves. This includes naming a format script in a batch and naming a tier in a group.
- The nightly S3 lane (`nightly-s3-formats.yml`) is called at the same pin, but its jobs check out the tip of `main` here, never switch, and read the format batches from that tree's `release-gate.yml`. A format script newly named in a batch, or a changed format test that a batch names, therefore runs in the next scheduled nightly that runs the lane, without a pin bump. The lane tests the image of `artifact-keeper`'s `main` and is advisory.
- An edit on `main` to a script that a job takes from its first checkout reaches every line whose gate calls that script as soon as it is merged, without a pin bump. When `artifact-keeper` calls the gate, that checkout is the tip of `main`, not the pinned commit and not the release line's branch. The scripts are listed below.
- The audit lane reads the batch list after `scripts/switch-tests-ref.sh`, from the `release-gate.yml` of the tree the job switched to. In a run that stays on the tip of `main`, a format script newly named in a batch there is dropped from the audit lane at once, and runs in neither job until the pin moves. A run that switched to a release branch reads that branch's list, so a batch edit on `main` does not change what it audits.
- `format-tests-registration-check` also reads `release-gate.yml` from `main`, and it blocks. A batch entry on `main` that names a missing script, or one that is also in `tests/formats/audit-excluded.txt`, fails the next gate run before any pin bump.

These scripts run, or are copied aside to run later, before their job moves its tree with `scripts/switch-tests-ref.sh`:

| Script | Job |
|---|---|
| `scripts/switch-tests-ref.sh` | Every job that switches |
| `scripts/validate-gate-inputs.sh` | `version-set-integrity`, `build-dtf-probes`, `teardown` |
| `scripts/gate-selection.sh` | `version-set-integrity` |
| `scripts/ci/wait-component-ready.sh`, with the files it sources from `tests/lib/` | `admin-tests` |
| `scripts/resilience-fault-injector-detach.sh`, with `tests/lib/k8s.sh` | `resilience-tests` |
| `scripts/ci/dtf-advisory-outcome.sh`, `scripts/conda-scale-report.sh` | `dtf-advisory` |

Two jobs never switch, so their scripts come from the same checkout: `scripts/check-formats-registration.sh` in `format-tests-registration-check`, and `scripts/gate-subset-verdict.sh` in `collect-results` (runs with `only_jobs` set).
