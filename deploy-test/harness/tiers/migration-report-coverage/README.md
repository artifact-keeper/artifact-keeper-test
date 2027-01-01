# Migration report coverage

The advisory tier migrates a single Maven POM twice from the disposable Artifactory catalog mock. Both transfers use fresh, uniquely named repositories. One requests users, groups, and permissions. The other disables all three. The oracle checks live job and report responses for successful artifact transfer, distinct identity phase outcomes, and unknown pre-cutover history. The source fixture uses dummy credentials and serves no identity or history endpoints.

## Run against a local backend

Start the backend against a disposable test database and enable `ALLOW_HTTP_INTEGRATIONS=1`. Serve the mock on a private address reachable by the backend and allowlist that address with `AK_SSRF_ALLOW_PRIVATE_CIDRS=<mock-private-IP>/32`. The backend API can listen on loopback. Migration source URLs must use the allowlisted private address because source validation blocks loopback.

From the test repository root, start the existing mock in one terminal with a fresh catalog directory.

```bash
MOCK_CATALOG_DIR="$(mktemp -d -t dtf-report-catalog-XXXXXX)"
printf 'Mock catalog: %s\n' "$MOCK_CATALOG_DIR"
MOCK_CATALOG_DIR="$MOCK_CATALOG_DIR" MOCK_PORT=9080 MOCK_REPOS=dtfcat-mvn:maven \
  python3 deploy-test/harness/tiers/migration-package-catalog/fixtures/mock_artifactory.py
```

In another terminal, with the same catalog path, the mock host's private IP in `MOCK_PRIVATE_IP`, and the local backend's `ADMIN_USER` and `ADMIN_PASS` exported, run the oracle.

```bash
BASE_URL=http://127.0.0.1:8080 \
MIGRATION_MOCK_URL="http://$MOCK_PRIVATE_IP:9080" \
MIGRATION_MOCK_CATALOG_DIR="$MOCK_CATALOG_DIR" \
  bash deploy-test/harness/tiers/migration-report-coverage/oracle.sh
```

The oracle stages and removes its POM, connection, jobs, and destination repositories. It uses the same HTTP APIs in local mode as in the advisory tier. Run it against each backend with a fresh mock catalog and database to compare results.
