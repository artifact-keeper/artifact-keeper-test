# artifact-keeper-test

Release gate test infrastructure for [Artifact Keeper](https://github.com/artifact-keeper/artifact-keeper). A release is blocked when a blocking job in `release-gate.yml` fails. Some jobs are advisory: they run and report but never block (see [What blocks a release](#what-blocks-a-release)).

## How It Works

A release workflow in any Artifact Keeper repo calls into this repository's `release-gate.yml` workflow. That workflow deploys the candidate build into an isolated Kubernetes namespace on the self-hosted rocky cluster, runs the test suites against it, runs the Deployment Test Framework tiers ([`deploy-test/`](deploy-test/README.md)) on separate runners, collects results, and tears everything down.

```
artifact-keeper release workflow
        │
        ▼
┌─────────────────────────────────────────────┐
│         release-gate.yml (this repo)        │
│                                             │
│  1. Deploy candidate build to test-<run-id> │
│  2. Run test suites and DTF tiers           │
│  3. Collect JUnit XML results               │
│  4. Teardown namespace                      │
│                                             │
│  Blocking jobs pass  ──► Release proceeds   │
│  A blocking job fails ──► Release blocked   │
└─────────────────────────────────────────────┘
```

## Test Pipeline

Jobs run in a dependency chain. A candidate that fails the clean-install smoke test is not deployed, so no suite that needs the deployment runs.

```
version-set-integrity
    │
    ├── clean-install-smoke
    │       ├── chart-upgrade-smoke
    │       └── deploy
    │             ├── format, security, release-gate and other suites (in parallel)
    │             ▼ (runs even if a suite failed)
    │           stress-tests
    │             ▼
    │           resilience-tests (one category at a time)
    │
    └── dtf-gate, dtf-advisory (own Docker Compose stacks)
    │
    ▼
collect-results ──► teardown
```

## What blocks a release

This describes a full run (`test_suite: all`, `only_jobs` empty). The authority is the `Gate check` step of `collect-results` and the `continue-on-error` settings in `release-gate.yml`.

| Blocking jobs | What they run |
|---|---|
| `version-set-integrity`, `clean-install-smoke`, `chart-upgrade-smoke`, `deploy` | Image set, fresh install, chart upgrade, test deployment |
| `clean-install-smoke-with-deps` | Only when the `run_smoke_with_deps` input is true (default false) |
| `real-flow-smoke`, `scan-completion-gate`, `sbom-correctness-gate`, `pinned-cve-gate`, `pinned-cve-image-gate` | Scripts in `tests/release-gate/` |
| `format-tests` | The format scripts named in a batch |
| `format-tests-registration-check` | `scripts/check-formats-registration.sh`, a static check of the batch and audit-exclusion lists. It runs no tests |
| `security-tests` | `tests/security/`, except `test-scan-completes.sh` |
| `compatibility-tests`, `repo-tests`, `promotion-tests`, `rbac-tests`, `lifecycle-tests`, `webhook-tests`, `search-tests`, `platform-tests`, `auth-tests`, `admin-tests`, `pullthrough-tests` | The matching `tests/` directory |
| `resilience-tests` | The `crash`, `restart`, `network` and `data` categories |
| `build-dtf-probes`, `dtf-gate` | The DTF tiers named in a `dtf-gate` group |

`chart-upgrade-smoke` is a blocking job, but its upgrade checks cannot fail it yet: once `tests/release-gate/chart-upgrade-smoke.sh` starts its port-forward to the previous release, a later failure of the script ends with exit code 0 ([#1097](https://github.com/artifact-keeper/artifact-keeper-test/issues/1097)). Only a failure before that point, such as the install of the previous release, turns the job red.

| Advisory (never blocks) | What it runs |
|---|---|
| `format-tests-audit` | Format scripts not named in a batch |
| `dtf-advisory` | The DTF tiers named in a `dtf-advisory` group |
| `stress-tests` | `tests/stress/` |
| `resilience-tests`, `storage` category | `tests/resilience/storage/` |
| `security-grype-scan-completes` | `tests/security/test-scan-completes.sh` |
| `cli-smoke` | The released `ak` CLI against the candidate |
| `scan-completion-gate-scaffolds-pending` | A scan completion scaffold that does not assert on the candidate |

`teardown` is cleanup and never blocks. The mesh scripts in `tests/mesh/` and the nightly mesh lane (`nightly-mesh.yml`) are not run by any schedule or caller. Where a new test has to be registered is in [`docs/CONTRIBUTING.md`](docs/CONTRIBUTING.md#where-a-test-goes-and-what-makes-it-block).

## Test Suites

### Format Tests

A format test creates a repository, publishes a package using the native protocol, consumes it, and verifies metadata through the REST API.

```bash
# How many format scripts there are
ls tests/formats/test-*.sh | wc -l

# The blocking batches and the scripts each one names
grep -B1 -E '^ +scripts: "' .github/workflows/release-gate.yml
```

### Resilience Tests

These tests verify that Artifact Keeper handles infrastructure failures gracefully: no data loss, no corruption, clean error messages, and recovery within 30 seconds. The `storage` category does not block. Count the scripts with `find tests/resilience -name 'test-*.sh' | wc -l`.

```
resilience/
├── crash/          SIGKILL, OOM kill, graceful shutdown
├── restart/        Rolling restart, pod reschedule, full reboot, DB restart
├── network/        Latency injection, packet loss, upstream timeout,
│                   DNS failure, partition + heal
├── storage/        Disk full, read-only mount, PVC remount
└── data/           Concurrent writes, large artifacts (100MB), corrupt uploads
```

### Stress Tests

Advisory: a failure does not block a release.

- **Concurrent uploads**: 20 parallel uploads, assert 95%+ success rate
- **Throughput**: Sequential upload/download of 10MB files, assert > 1 MB/s

### Security Tests

Blocking, except `test-scan-completes.sh`. The suite includes Trivy scanning and quality gate enforcement among its checks. Count the scripts with `find tests/security -name 'test-*.sh' | wc -l`.

### Mesh Tests

`mesh-tests.yml` deploys 4 separate instances (main + 3 peers), each with its own backend, database, and search engine, and runs `tests/mesh/` to validate the mesh replication protocol.

Not part of the release gate: the gate's `mesh-tests` job was removed (artifact-keeper/artifact-keeper#6135) because it never exercised real replication. `mesh-tests.yml` is a reusable workflow that nothing calls. The nightly mesh lane (`nightly-mesh.yml`, artifact-keeper/artifact-keeper#6120) has no schedule and no caller either. No release run or schedule executes `tests/mesh/` or the five `mesh-*` DTF tiers. Peer replication is still exercised by `dtf-gate` tiers that run a second instance, such as `push-sync-native-formats`, `push-sync-partition-retry` and `promotion-peer-delivery`, and those block a release.

```
┌──────────┐     sync      ┌──────────┐
│   main   │◄────────────►│  peer-1  │
└────┬─────┘               └──────────┘
     │
     │  sync
     │
┌────▼─────┐               ┌──────────┐
│  peer-2  │               │  peer-3  │
└──────────┘               └──────────┘

Tests: peer registration, sync policies, artifact replication,
       retroactive sync, heartbeat signaling
```

## Namespace Lifecycle

Each test run gets a fully isolated Kubernetes namespace. No shared state between runs.

```
create-test-namespace.sh
    │
    ├── kubectl create namespace test-<run-id>
    ├── Create image pull secret (ghcr-creds)
    ├── helm install with candidate image tags
    └── wait-for-ready.sh (poll /health, 3-min timeout)
    │
    ▼
    ... tests run ...
    │
    ▼
teardown-test-namespace.sh
    │
    ├── Collect pod logs (saved as workflow artifacts)
    ├── helm uninstall
    └── kubectl delete namespace (cascading)
```

Per-pod resource requests/limits are set in the `helm/values-test*.yaml`
overlays. The test namespace itself is **not** currently constrained by a
Kubernetes `ResourceQuota`, so a pod may use up to its own configured limit.

> NOTE: the `TEST_NAMESPACE_*` / `TEST_MAX_*` repository variables below are
> **not currently wired into a ResourceQuota** — `create-test-namespace.sh`
> does not create one and the release-gate workflow does not consume them.
> They are retained as the intended knobs for a future quota implementation;
> changing them today has no effect on running gates. To actually cap a
> namespace, `create-test-namespace.sh` must be extended to `kubectl apply` a
> `ResourceQuota` (and every pod/Job in the chart must declare
> requests+limits, or the quota will reject admission).

| Variable | Default | Intended purpose (not yet enforced) |
|---|---|---|
| `TEST_MAX_CPU` | 8000m | Total CPU cap across all test namespaces |
| `TEST_MAX_MEMORY` | 16Gi | Total memory cap |
| `TEST_MAX_NAMESPACES` | 2 | Max concurrent test runs |
| `TEST_NAMESPACE_CPU` | 4000m | ResourceQuota CPU per namespace |
| `TEST_NAMESPACE_MEMORY` | 8Gi | ResourceQuota memory per namespace |

### Storage

Every helm install of the chart into a test namespace (`create-test-namespace.sh`,
`clean-install-smoke.sh`, the with-deps and chart-upgrade smokes, the nightly S3
deploy) puts all of its PVCs on the StorageClass in `AK_TEST_STORAGE_CLASS`
(`tests/lib/storage-class.sh`). The chart has no working global storage class,
so the helper sets each component's storage class key (the list is in
`tests/lib/storage-class.sh`).

- Unset: `local-path-home`. On rocky that is the local-path provisioner with
  its volumes under `/home/local-path-provisioner` (1.8T). The default class
  `local-path` writes to `/opt/local-path-provisioner` on the 70G root
  filesystem that production also uses, so test volumes stay off it. The class
  is defined in artifact-keeper-arc-runners (`cluster/storageclass-local-path-home.yaml`).
- Set to a name: that class.
- Set to empty (`AK_TEST_STORAGE_CLASS=`): nothing is set, so the cluster's
  default class is used. Use this on kind, microk8s or any cluster without
  `local-path-home`.

If kubectl can read StorageClasses and the class does not exist, the deploy
stops before `helm install` with an error. Where the runner's role cannot read
StorageClasses, the helper only warns and a missing class shows up as Pending
PVCs.

## Running Tests Locally

Tests can run against any Artifact Keeper instance. Set these environment variables and run any script directly:

```bash
export BASE_URL="http://localhost:8080"
export ADMIN_USER="admin"
export ADMIN_PASS="admin123"
export RUN_ID="local-$(date +%s)"

# Single format test
bash tests/formats/test-npm.sh

# Full format suite
./scripts/run-suite.sh --suite formats --run-id "$RUN_ID"
```

For resilience and mesh tests, you also need `kubectl` access and the appropriate environment variables (`NAMESPACE`, `MAIN_URL`, `PEER1_URL`, etc.).

### Environment requirements: private networks and SSRF

The backend refuses outbound URLs to private addresses (SSRF protection). Some suites need the backend to reach a private address on purpose, so the deploy and the runner have to agree on what is allowed. The backend rule (`validation.rs` `private_ip_allowed`): loopback, link-local and cloud metadata are always refused. If `AK_SSRF_ALLOW_PRIVATE_CIDRS` is set, only RFC1918 addresses inside that list are allowed, for webhooks and remote upstreams alike, and `WEBHOOK_ALLOW_PRIVATE_IPS` / `UPSTREAM_ALLOW_PRIVATE_IPS` are ignored. Otherwise those two toggles decide.

**Webhook suite (`tests/webhooks/`).** Each delivery test starts `tests/lib/mock-webhook-receiver.py` on the runner (bound to `0.0.0.0`) and registers `http://<receiver host>:<port>/hook` with the backend.

- Set `WEBHOOK_RECEIVER_HOST` to an address of the runner that the backend can reach. The release gate sets it to the runner pod IP. When it is unset, `webhook_receiver_host` in `tests/lib/common.sh` uses the runner's primary non-loopback IPv4 address and logs which one it picked. `127.0.0.1` never works: the backend rejects loopback (`Webhook URL IP '127.0.0.1' is not allowed`), and a backend pod could not reach the runner's loopback anyway.
- That address must pass the backend's private-IP policy. With `AK_SSRF_ALLOW_PRIVATE_CIDRS` set (as in `helm/values-test-full.yaml`), the address has to be inside one of the CIDRs. For a run from a cluster node, add the node's `/32`. With no CIDR list, the backend needs `WEBHOOK_ALLOW_PRIVATE_IPS=1` (as in `helm/values-test.yaml`).
- The receiver ports (18000-19000) must be reachable from the backend pod, so open them in any host firewall.
- `test-webhook-ssrf-prevention.sh` expects the RFC1918 probes 10.0.0.1, 172.16.0.1 and 192.168.1.1 to be rejected, which holds under a CIDR list that does not cover them. On a deploy that uses the blanket `WEBHOOK_ALLOW_PRIVATE_IPS=1` with no CIDR list, export `WEBHOOK_ALLOW_PRIVATE_IPS=1` in the runner environment as well (and leave `AK_SSRF_ALLOW_PRIVATE_CIDRS` unset there). Those three rows then skip when the URL is accepted, instead of failing. The hard-blocked rows still run.

**Repos and pull-through suites.** Tests whose remote repository points at the backend's own Service resolve to a ClusterIP, so that Service CIDR must be in `AK_SSRF_ALLOW_PRIVATE_CIDRS`. `helm/values-test-full.yaml` defaults to the kubeadm/kind ranges `10.96.0.0/12,10.244.0.0/16`. On other distributions, override them per deploy instead of editing the default:

```bash
# microk8s: Service CIDR 10.152.183.0/24, Pod CIDR 10.1.0.0/16
AK_TEST_SSRF_ALLOW_PRIVATE_CIDRS=10.152.183.0/24,10.1.0.0/16 \
  ./scripts/create-test-namespace.sh --run-id "$RUN_ID" --full-stack
```

On an existing release, pass `--set-string backend.env.AK_SSRF_ALLOW_PRIVATE_CIDRS=10.152.183.0/24\,10.1.0.0/16` to `helm upgrade`. Add the webhook receiver's address to the same list if you also run the webhook suite.

## Calling from a Release Workflow

Add this to your release workflow in any Artifact Keeper repo:

```yaml
jobs:
  release-gate:
    # The gate's jobs request contents: read, and packages: read for ghcr
    # pulls. A called workflow cannot hold more than its calling job grants,
    # so grant both here.
    permissions:
      contents: read
      packages: read
    uses: artifact-keeper/artifact-keeper-test/.github/workflows/release-gate.yml@main
    with:
      backend_tag: ${{ github.ref_name }}
    # Pass only the one secret the gate declares; `secrets: inherit` would
    # hand it every secret the calling repository holds.
    secrets:
      GHCR_DOCKER_CONFIG: ${{ secrets.GHCR_DOCKER_CONFIG }}
```

The release gate blocks the release when a blocking job fails (see [What blocks a release](#what-blocks-a-release)). Candidates and scheduled nightly runs of every `artifact-keeper` release line call `release-gate.yml` at the commit pinned on that repo's `main` branch. A workflow edit merged to `main` here therefore changes their gate jobs only once that pin moves. The advisory S3 lane of the nightly does not wait for the pin: it reads the format batches and runs the format tests that a batch names from the tip of `main` here. [When a change takes effect](docs/CONTRIBUTING.md#when-a-change-takes-effect) has the details. Inputs must be plain names (`^[A-Za-z0-9._/-]{1,128}$`, no leading `-`) and `backend_digest` a `sha256:` digest; anything else fails `scripts/validate-gate-inputs.sh` before the gate starts.

## Repository Structure

```
artifact-keeper-test/
├── .github/workflows/
│   ├── release-gate.yml           Unified release coordinator
│   ├── nightly-mesh.yml           Mesh tier lane (no schedule, no caller)
│   ├── nightly-s3-formats.yml     Format suites with S3 as default storage
│   ├── format-tests.yml           Reusable format suite (no caller)
│   ├── stress-tests.yml           Reusable stress suite (no caller)
│   ├── resilience-tests.yml       Reusable resilience suite (no caller)
│   └── mesh-tests.yml             Reusable mesh suite (no caller)
├── deploy-test/                   Deployment Test Framework (DTF): tiers, profiles, harness
├── helm/                          Test values overlays
├── tests/
│   ├── lib/                       Shared shell helpers and harness self-tests
│   ├── fixtures/                  Test fixtures
│   ├── admin/                     Admin features
│   ├── api/                       API error contracts (no gate job)
│   ├── auth/                      Authentication
│   ├── compatibility/             API version compatibility
│   ├── formats/                   Package format tests
│   ├── lifecycle/                 Lifecycle policies
│   ├── mesh/                      Peer registration and sync (no gate job)
│   ├── platform/                  Platform features
│   ├── promotion/                 Promotion
│   ├── proto/                     Protobuf definitions
│   ├── pullthrough/               Pull-through proxying
│   ├── rbac/                      Role-based access control
│   ├── release-gate/              Smoke and gate scripts
│   ├── repos/                     Repository management
│   ├── resilience/                crash, restart, network, storage, data
│   ├── scenarios/                 Multi-role scenarios (no gate job)
│   ├── search/                    Search
│   ├── security/                  Security
│   ├── stress/                    Load tests
│   └── webhooks/                  Webhook delivery
├── scripts/                       Namespace lifecycle, suite runner, gate helpers
└── docs/                          Contributor guide and audits
```
