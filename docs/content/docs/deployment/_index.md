---
title: "Deployment"
linkTitle: "Deployment"
type: docs
weight: 3
description: >
  Kubernetes deployment guide — S3 ingestion, Helm configuration, license governance, theming, and operations.
---

{{% pageinfo %}}
This guide covers deploying BOMHort to a Kubernetes cluster using Helm.
{{% /pageinfo %}}

## Prerequisites

- Kubernetes cluster (1.27+)
- [ClickHouse Operator](https://github.com/Altinity/clickhouse-operator) installed
- Helm 3.x
- Container images pushed to a registry (e.g. `ghcr.io/seebom-labs/bomhort/*`)

### Supported ClickHouse versions {#clickhouse-versions}

The supported floor is the **ClickHouse 24.8 LTS** line (#392). The chart installs `clickhouse/clickhouse-server:24.8.14.39`, pinned by digest so a re-pushed tag cannot change what gets installed. LTS because production should run a release that keeps receiving fixes.

CI runs the migrations and every API query against that exact image and against 24.12, the version `docker-compose.yml` uses for local development. A query that only works on the newer version fails CI instead of production. `deploy/helm/tests/test_clickhouse_version.py` fails if the chart, the CI matrix and docker-compose drift apart.

Running a newer ClickHouse via `clickhouse.installation.podTemplate.containerImage` works, but only 24.8 and 24.12 are tested. Older than 24.8 is unsupported.

### ClickHouse TLS and client certificates

Set TLS on the **client connection** with `clickhouse.tls.enabled`. Configure the host and native secure port exposed by your ClickHouse service (commonly `9440`). The chart mounts certificate material from an existing Kubernetes Secret into the API gateway, ingestion watcher, parsing worker, CVE refresher, and migration jobs. The private key is never stored in Helm values.

Create a Secret with the server CA and, when the server requires mutual TLS, both client files:

```sh
kubectl -n bomhort create secret generic bomhort-clickhouse-tls \
  --from-file=ca.crt=./ca.crt \
  --from-file=client.crt=./client.crt \
  --from-file=client.key=./client.key
```

Configure the chart:

```yaml
clickhouse:
  host: clickhouse.example.com
  port: 9440
  tls:
    enabled: true
    skipVerify: false
    existingSecret: bomhort-clickhouse-tls
    caKey: ca.crt
    clientCertKey: client.crt # omit for server-authenticated TLS only
    clientKeyKey: client.key  # set together with clientCertKey
```

For a public CA, omit `existingSecret` and `caKey`; the clients use their system trust store. `skipVerify: true` disables server identity checks and is intended only for isolated development. The schema migration job and the target-side ClickHouse client in the data migration hook use the same TLS settings. This configures BOMHort's clients; enabling TLS on a ClickHouse Operator managed server remains a separate server-side ClickHouse configuration. `CLICKHOUSE_SECURE` and `CLICKHOUSE_SKIP_VERIFY` must be valid booleans, and certificate/key settings without TLS or an incomplete mTLS pair make the application fail at startup.

Docker Compose accepts the same environment settings. Put the files under `CLICKHOUSE_TLS_DIR` (default `./certs/clickhouse`) and use container paths for file variables:

```dotenv
CLICKHOUSE_HOST=clickhouse.example.com
CLICKHOUSE_PORT=9440
CLICKHOUSE_SECURE=true
CLICKHOUSE_SKIP_VERIFY=false
CLICKHOUSE_TLS_DIR=./certs/clickhouse
CLICKHOUSE_CA_FILE=/run/secrets/clickhouse-tls/ca.crt
CLICKHOUSE_CERT_FILE=/run/secrets/clickhouse-tls/client.crt
CLICKHOUSE_KEY_FILE=/run/secrets/clickhouse-tls/client.key
```

The Compose certificate directory is mounted read-only into every backend service. Leave all TLS variables at their defaults for the local plaintext ClickHouse service.

### Chart source: published release or working tree

The examples on this page install from the working tree (`deploy/helm/bomhort/`). For a published release, use the OCI chart instead — it deploys the images of exactly that release:

```bash
# Final release (recommended)
helm install bomhort oci://ghcr.io/seebom-labs/bomhort/charts/bomhort --version 0.8.0 \
  -n bomhort -f my-values.yaml

# Release candidate — for testing an upcoming release; Helm only installs it when asked for the exact version
helm install bomhort oci://ghcr.io/seebom-labs/bomhort/charts/bomhort --version 0.8.0-rc.1 \
  -n bomhort -f my-values.yaml
```

Leave `image.tag` unset: the chart then uses its own `appVersion`, so chart and images always match. RCs never move the `latest` image tag. See [Release → Installing a Release Candidate](../release/#installing-a-release-candidate).

---

## 1. SBOMs – Getting Data Into the Cluster

BOMHort supports multiple SBOM ingestion methods. **S3 bucket ingestion** is the default and recommended approach — it requires no PVCs, no volume scheduling, and scales to any number of SBOMs.

CycloneDX JSON files can include CBOM cryptographic assets alongside software
components. Newly ingested documents expose those assets through the
[crypto document endpoint](/docs/api-reference/#get-apiv1sbomsidcrypto).
Existing documents are not automatically reprocessed: an uninspected document
is not evidence that cryptography is absent. Original document storage preserves
the input bytes, including any key material the producer included; protect that
storage accordingly.

### Cryptographic library catalogue

The API gateway includes an explicit catalogue of known PURL identities; it
matches SBOM packages without needing a CBOM. To replace it, set
`CRYPTO_LIBRARIES_FILE` to a JSON file or set Helm
`cryptoLibraries.existingConfigMap` to a ConfigMap with a
`crypto-libraries.json` key. The gateway loads this file at startup; restart
the gateway after changing it. An explicitly configured missing or invalid
file prevents startup rather than silently reverting to defaults.
Docker Compose does not pass this variable or mount a catalogue by default;
use the override below to provide both.
The default catalogue includes `pkg:golang/stdlib`, but a Go standard-library
version alone does not establish post-quantum capability, configuration or
runtime use, so it remains `unknown` without separate evidence.

The file is an array of entries, for example:

```json
[
  {"match":"pkg:cargo/example", "name":"Example library",
   "provides":["cryptography"], "pqc_from":"2.0.0",
   "pqc_source":"operator-reviewed vendor documentation"}
]
```

`match` is an exact, lowercase, versionless PURL identity, not a wildcard or
substring. Add separate entries for distribution-specific package names and
namespaces. A PQC threshold must have a reviewed source. The shipped
`pkg:conan/openssl` entry uses 3.5.0 because the
[OpenSSL 3.5 release](https://mirror.openssl-library.org/post/2025-04-08-openssl-35-final-release/)
announces ML-KEM, ML-DSA and SLH-DSA support. The Bouncy Castle
`bcprov-jdk18on` and `bcprov-jdk15to18` entries use version 1.79; see the
[catalogue details](/docs/api-reference/#get-apiv1cryptolibraries). Other entries
have no threshold.
Thresholds are compared conservatively against
matching package and PURL versions; missing, different or unparseable versions,
and distribution packages with possible backports, remain unknown. A threshold
is evidence about upstream release features, not that a specific build has
enabled them or that an application actually uses PQC. Results and scoped VEX-aware vulnerability counts are available via
the library endpoint and project/fleet UI.

### Crypto policy

Two **review-only examples**, not complete compliance profiles, are available
under `examples/crypto-policy/`. They are not enabled automatically:

- `nist-131a-review.json` warns on an asset named exactly `RSA` with a numeric
  parameter-set identifier below 2048. [NIST SP 800-131A Rev. 2](https://nvlpubs.nist.gov/nistpubs/specialpublications/nist.sp.800-131ar2.pdf)
  specifies a 2048-bit RSA modulus minimum for signature generation, while
  legacy verification has different treatment. A CBOM parameter identifier
  is not necessarily a modulus size and the rule does not establish usage.
- `bsi-tls-review.json` warns on declarations of TLS 1.0 or 1.1. The
  [BSI TR-02102-2 guideline](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Publikationen/TechnischeRichtlinien/TR02102/BSI-TR-02102-2.pdf?__blob=publicationFile&v=8)
  does not recommend those protocol versions.

These are narrow illustrations, not NIST or BSI compliance assessments.
Names and versions are matched exactly, missing metadata remains unknown,
and declarations alone do not prove configuration or runtime use. Review
the current standards and your own requirements before deploying a policy.

The API gateway can evaluate operator-owned rules against declared assets.
There is no default approval policy. Supply a JSON document at
`CRYPTO_POLICY_FILE` (default `/data/config/crypto-policy.json`) or set
`CRYPTO_POLICY_SOURCE` to an HTTPS URL or an `s3://bucket/key` object. HTTPS
bearer credentials can be supplied through `CRYPTO_POLICY_SOURCE_TOKEN`;
the S3 bucket must be configured in `S3_BUCKETS`. The gateway re-reads the
document every `CRYPTO_POLICY_REFRESH_INTERVAL` (default `60s`, `0` disables
polling). A transient source error keeps the last good policy; an invalid
update is reported rather than silently evaluated as the old policy.
Missing local policy means no policy, not approval.
HTTPS rule sources cannot redirect to HTTP, and bearer credentials are
stripped from cross-origin redirects.

Docker Compose forwards the `CRYPTO_POLICY_*` and `CRYPTO_LIBRARIES_FILE`
variables from `.env` and mounts `./crypto-config` read-only at `/data/crypto`.
Place optional `crypto-policy.json` there; `CRYPTO_LIBRARIES_FILE` is empty by default,
which uses the built-in catalogue, and can point to `/data/crypto/crypto-libraries.json`.
For a remote policy, set `CRYPTO_POLICY_SOURCE` and, if needed,
`CRYPTO_POLICY_SOURCE_TOKEN` and `CRYPTO_POLICY_REFRESH_INTERVAL` in `.env`.
Avoid committing bearer tokens; use Compose environment interpolation or a
secret-management mechanism.
Mounting the directory lets local policy updates be observed; catalogue changes
still require a gateway restart.

With Helm, enable `cryptoPolicy` and specify exactly one of
`existingConfigMap` (whose `crypto-policy.json` key is mounted as a directory
for live updates) or `source`. For HTTPS authentication set
`tokenSecretName` and optionally `tokenSecretKey`. Do not put bearer tokens in
the policy or source URL. Policy and exception reasons appear in the public
read-only API, so they must not contain secrets.

Example format only, **not a recommended cryptographic profile**:

```json
{
  "rules": [
    {"id": "retire-rsa", "asset_type": "algorithm", "name": "RSA-2048", "action": "allow", "sunset": "2030-01-01T00:00:00Z"},
    {"id": "block-example-mode", "asset_type": "algorithm", "mode": "example-mode", "action": "deny"},
    {"id": "old-protocol", "asset_type": "protocol", "protocol_type": "tls", "version": "1.0", "action": "deny"}
  ],
  "exceptions": [
    {"rule_id": "retire-rsa", "project": "example", "cluster": "", "namespace": "", "sbom_id": "example-document-id",
     "reason": "planned migration", "expires": "2030-03-01T00:00:00Z"}
  ]
}
```

Each rule requires a unique `id`, `asset_type`, `action` (`allow`, `deny`,
`warning` or `deprecated`)
and at least one exact, case-sensitive selector. The selectors are `name`,
`primitive`, `parameter_set`, `curve`, `mode`, `protocol_type`, `version`,
`parameter_set_below`, `version_below`, `material_type`, `min_size`, `max_size` and
`expires_within_days`, `signature_algorithm`; algorithm, protocol, certificate and material
selectors apply only to their corresponding types. Size bounds are inclusive
and apply to declared material size in bits; missing size does not match.
`parameter_set_below` compares a positive decimal numeric identifier strictly
below the given threshold; it does not interpret named parameter sets or infer
key sizes. `expires_within_days` matches certificates expiring at or before
that many days from evaluation (including expired ones); invalid or absent
expiry cannot match and is reported as unknown separately.
`signature_algorithm` matches the exact name of the uniquely referenced
algorithm asset in the same document, not a parsed or verified certificate.
Missing or ambiguous references cannot match; older snapshots need reinspection
before this selector can use resolved names.
`version_below` compares dot-separated numeric protocol versions, treating
trailing zero components as equal; missing, named or otherwise nonnumeric
versions do not match.
The optional RFC 3339 `sunset` makes an `allow` or `deprecated` rule a violation
from that instant; deprecation without a sunset remains deprecated. Exceptions
can apply to violations, warnings and deprecated findings. An exception requires
a rule ID, exact project, non-empty reason and
RFC 3339 expiry, and exact `cluster` and `namespace` fields (use `""` to match
an empty dimension); optional `sbom_id` narrows it to a document. It applies only
to that rule and stops at expiry. Multiple matching rules remain separate;
an exception or allow does not erase another rule's violation. Certificate
expiry is evaluated separately and cannot be exempted by these rules. An
unmatched asset is unknown, not compliant.

### Backfilling crypto assets

After applying the crypto migration, stop all parsing workers and run exactly
one worker with `parsing-worker -crypto-backfill` and the same ClickHouse,
source and original-store configuration and mounts. In Docker Compose, use
`docker compose stop parsing-worker` followed by
`docker compose run --rm --no-deps parsing-worker -crypto-backfill`; restart
the workers afterwards. Do not run multiple backfills or workers concurrently.

The command scans previously uninspected CycloneDX documents in batches. It
verifies captured originals by SHA-256; if necessary, it reads the source only
when its saved SHA-256 matches or its S3 ETag still matches a conditional read.
It logs progress and failed document IDs, continues after individual failures,
and exits unsuccessfully if any failed. Fix the source access or integrity
problem and rerun: completed documents are skipped. It does not modify
vulnerabilities, licenses, or existing package rows. Consequently, older package
rows may still contain assets that an older parser incorrectly counted as
software. For each document with assets, the command compares asset references
with current package identifiers and logs candidate matches and missing asset
references, or reports a missing package row. Matches are not proof: duplicate
or ambiguous references can identify software too, and assets without references
cannot be checked this way. Even zero matches does not prove the row is clean.
For matching references, it also compares the current package snapshot with a
fresh parse of the verified source, checks affected license aggregates against
stored decisions, and reports inconsistencies. A preliminary match does not
repair findings or establish that a database mutation would be safe.
The audit neither corrects package counts nor changes license or CVE findings.

To re-extract previously inspected documents after an extractor update, run the
same command with `-crypto-backfill -crypto-reinspect` while workers remain
stopped. This checks every CycloneDX document again and writes a new snapshot
only after source verification and successful extraction; a failed document
keeps its previous snapshot. A retry in this mode scans all documents again.
It still does not repair historical package, vulnerability or license rows.
Run reinspection to populate newly added per-suite algorithm indicators on
older crypto snapshots. Indicators show only references that resolve uniquely
within that document; they do not prove negotiated runtime algorithms.
Suite indicators are stored at extraction time and can be stale after an
algorithm classification change; reinspection recomputes them. TLS probe
classes, in contrast, are computed on read. Reinspection also populates the
endpoint dependency completeness status; older snapshots without it are
unknown, not evidence that no dependencies were reported.
Reinspection also captures valid, uniquely reported X.509 serial numbers and
SHA-256 fingerprints on certificate assets; older snapshots cannot recover
these claims without the original source.
Reinspection also populates newly supported TLS endpoint probe properties and
document provenance. Existing snapshots without this metadata remain readable;
absence of endpoint evidence is not a negative TLS finding. Apply pending
database migrations before deploying the updated API and workers. Original
scan JSON and PDF reports can disclose internal endpoint names; restrict
access to their storage and to the API accordingly.

### Repairing historical crypto assets counted as packages

The separate `-crypto-repair` maintenance command repairs documents only when
their source can be verified and their saved package identities, license
decisions and dependency graph can be reconciled unambiguously. It preserves
stored license decisions rather than applying today's policy, removes only
findings for PURLs no longer belonging to software, updates dependency depths
for retained software PURLs, and recalculates document quality from the source.
Duplicate references, changed referenced software identities, ambiguous
unreferenced package identities, ambiguous license decisions and unavailable
originals are reported for manual review. Software components without a
`bom-ref` are repairable when their name, version and PURL uniquely reconcile
with the stored package row. Dangling dependency edges are ignored by the
parser, as they are for new ingests; depths remain unknown where the available
graph cannot establish a path.
It does not create crypto snapshots; run the crypto backfill separately.

**This is offline maintenance.** First take and verify a restorable ClickHouse
backup. Stop the API gateway and every process or external client reading or
writing these tables, including all workers, watchers, refreshers and other
maintenance jobs; wait for outstanding ClickHouse mutations to finish. Keep them
stopped for the entire repair and recovery. Start exactly one maintenance
worker with the same source, original-store and database configuration and a
private, durable, writable journal directory that survives process/container
restarts. Use the same directory for all retries, and never run another repair
against the database with a different journal directory.

```sh
parsing-worker -crypto-repair \
  -crypto-repair-journal=/persistent/private/crypto-repair \
  -crypto-repair-confirm=BACKUP_VERIFIED_AND_SERVICES_STOPPED
```

The confirmation is an operator assertion, not an automatic check of the
backup or service state. The journal contains package and finding metadata;
restrict access to it and retain the same database and directory. Before
changing a document, the command synchronizes its checksummed recovery record.
Each database mutation is repeatable and waits for replica completion. Large
package and license arrays are staged in ClickHouse in batch inserts rather
than embedded in mutation SQL. Staging rows are cleared after the document
completes and are replayed from the journal after interruption. If the command
fails or is interrupted, **do not restart the services**: rerun the
same command against the same database and journal until the pending record
has been replayed. A foreign or damaged journal is rejected; restore the
backup or investigate before proceeding. A nonzero exit also lists documents
that require investigation; those documents were not repaired. After the
pending journal is cleared, address those errors and retry, or explicitly
accept their remaining contamination before bringing services back.

**Kubernetes:** pause GitOps/Helm reconciliation for the release and record the
desired replica counts and CronJob suspend states. Scale the API gateway and
parsing-worker deployments to zero, suspend the ingestion-watcher and
cve-refresher CronJobs, and stop any other client or maintenance job that can
read or write the affected tables. Wait for pods to terminate and ClickHouse
mutations to finish. Create a one-off Kubernetes `Job` from the rendered
parsing-worker pod template so it uses the same image, service account,
environment, secrets, database and original-store mounts; set its args to the
repair command above and mount a private persistent volume at the journal
directory. Do not mount that journal from an ephemeral `emptyDir`. Wait for the
Job to finish and inspect its logs and exit status; if it fails, leave services
stopped and rerun the same Job configuration with the same database and
persistent journal. Once repair and any required investigation are complete,
remove the maintenance Job, restore the saved Helm values and CronJob states,
and resume reconciliation.

The legacy `dashboard_stats_mv` is an insert-time aggregate and ClickHouse
mutations do not update it. It is not used by the BOMHort dashboard queries,
but external consumers of that materialized view must not treat it as a
corrected historical package count after repair.

### Option A: S3 Buckets (default, recommended)

Ingest SBOMs directly from S3-compatible buckets (AWS S3, MinIO, GCS). The Ingestion Watcher streams object listings with pagination and the Parsing Workers fetch objects on-demand.

**Single public bucket:**

```yaml
s3:
  buckets: '[{"name":"my-org-sboms","region":"us-east-1"}]'
```

**Multiple buckets:**

```yaml
s3:
  buckets: '[{"name":"my-org-sboms","region":"us-east-1"},{"name":"platform-sboms","region":"us-east-1"}]'
```

**Private buckets with credentials:**

```yaml
s3:
  buckets: '[{"name":"my-private-bucket","region":"eu-west-1"}]'
  accessKey: ""   # pass via --set or K8s Secret
  secretKey: ""   # pass via --set or K8s Secret
```

```bash
helm install bomhort deploy/helm/bomhort/ -n bomhort -f my-values.yaml \
  --set s3.accessKey="AKIA..." \
  --set s3.secretKey="..."
```

**Private buckets with an existing Kubernetes Secret (recommended for production):**

Instead of passing credentials as plain Helm values, you can reference a pre-existing Kubernetes Secret — the same pattern used for ClickHouse and GitHub credentials:

```yaml
s3:
  buckets: '[{"name":"my-private-bucket","region":"eu-west-1"}]'
  credentialsSecret:
    enabled: true
    secretName: "my-s3-credentials"
    accessKeyKey: "S3_ACCESS_KEY"   # key inside the Secret
    secretKeyKey: "S3_SECRET_KEY"   # key inside the Secret
```

Create the Secret first:

```bash
kubectl create secret generic my-s3-credentials \
  --from-literal=S3_ACCESS_KEY="AKIA..." \
  --from-literal=S3_SECRET_KEY="..." \
  -n bomhort
```

This avoids storing credentials in Helm values files or command history.

**MinIO (local S3-compatible):**

```yaml
s3:
  buckets: '[{"name":"sboms","endpoint":"minio.minio.svc:9000","usePathStyle":true,"useSSL":false}]'
  accessKey: "minioadmin"
  secretKey: "minioadmin"
```

**S3 only: run without the `sbom-data` volume.** With `gitSync.enabled: false` the chart still creates the `sbomSource` PVC and mounts it into the ingestion watcher, the parsing workers and the API gateway, so that local files can be ingested next to S3. That PVC is `ReadWriteOnce`, so the chart also adds a required pod affinity that places all of those pods on one node. If every SBOM comes from S3, switch the volume off:

```yaml
gitSync:
  enabled: false

sbomSource:
  enabled: false   # no PVC, no sbom-data mount, no pod affinity
```

- `s3.buckets` must hold at least one bucket. The render fails otherwise, because nothing could be ingested: on an empty value, on an empty list (`'[]'` included), and on anything that is not a JSON array of bucket objects with a `name`.
- Push uploads need a `"skipScan"` bucket ([Option E](#option-e-push-model-uploads-cicd)), and `sbomSource.writable: true` is refused. The chart sets `SBOM_DIR_DISABLED=true` for the pods, which switches the `SBOM_DIR/pushed/` fallback off: without a `skipScan` bucket the upload endpoint answers `503`. It does not depend on whether `sbomSource.mountPath` happens to be writable inside the gateway container, where an upload would be stored out of reach of every parsing worker. The ingestion watcher skips its local scan for the same reason.
- The pod affinity stays while `originalStore.fs.enabled` is `true`, because the workers and the gateway share that PVC the same way. With originals in S3, which is the default once `s3.buckets` is set, it goes too.
- A `license-exceptions.json` kept on the volume is no longer read. Provide exceptions through `licenseExceptions` instead.
- **On an existing release, Helm deletes the PVC** when you switch this off, and with the usual `Delete` reclaim policy its data. Check that it holds nothing you ingest from (files copied in, or push uploads stored with `sbomSource.writable`) before upgrading. SBOMs already ingested from the volume stay in the database, but their source files are gone with it.

**Advantages:**
- No PVC, no volume scheduling, no pod affinity constraints (with `sbomSource.enabled: false`, see above)
- Streams object listings — handles 100k+ SBOMs without memory issues
- Works with any S3-compatible storage (AWS, GCS, MinIO, Ceph, DigitalOcean Spaces)

### Multi-Cluster Ingestion

BOMHort supports tagging data by **cluster** for multi-cluster visibility from a single instance. This is fully optional — omit all cluster config for single-instance mode.

{{% alert title="Changed in v0.7.0" color="warning" %}}
Earlier versions of this page showed `ingestionWatcher.env.CLUSTER_NAME`. That
key was **never read by the chart** — the watcher template has no `env`
passthrough, so the setting silently did nothing and all data stayed untagged.
Use the `ownership` block below, which is wired into the ConfigMap that every
workload consumes. If you were relying on the old snippet, re-ingest after
switching so existing rows pick up the label.
{{% /alert %}}

**Option 1: Global cluster name (one instance per cluster)**

```yaml
# values-prod-eu.yaml
ownership:
  cluster: "prod-eu"
```

Deploy one BOMHort instance per cluster, each with its own `cluster` value.

**Option 2: Per-bucket cluster assignment (one instance, multiple clusters)**

```yaml
# values.yaml — single watcher, multiple clusters
ownership:
  cluster: "default"   # fallback for buckets without explicit cluster

s3:
  buckets: |
    [
      {"name": "prod-eu-sboms", "region": "eu-west-1", "cluster": "prod-eu"},
      {"name": "prod-us-sboms", "region": "us-east-1", "cluster": "prod-us"},
      {"name": "staging-sboms", "cluster": "staging"},
      {"name": "shared-sboms"}
    ]
```

In this example:
- `prod-eu-sboms` → all SBOMs tagged as `prod-eu`
- `prod-us-sboms` → tagged as `prod-us`
- `staging-sboms` → tagged as `staging`
- `shared-sboms` → inherits `ownership.cluster` = `default`

**Priority:** per-bucket `cluster` > global `ownership.cluster` > empty (untagged)

Cluster is only one of the ownership dimensions — see
[Ownership](#2-ownership--labelling-sboms-by-cluster-namespace-project-and-tags)
for `namespace`, `project`, `tags` and deriving the triple from the ingestion
path.

### Option B: Seed Job (removed in 0.8.0)

Charts up to 0.7.x rendered a seed job whenever git-sync was disabled. Its
`git clone` had been commented out since March 2026, so it cloned nothing and
waited forever for a file nothing created — blocking `helm install --wait` for
S3 users too. It was removed in 0.8.0
([#391](https://github.com/seebom-labs/BOMHort/issues/391)).

Values that still contain a `seedJob` block now **fail the render** with a
message pointing here. Remove the block and pick one of the other options: S3
(Option A) for any size, git-sync (Option C) for small repos, or a PVC you
populate yourself (Option D) for large Git repos without S3.

### Option C: git-sync (small repos < 1 GB)

```yaml
s3:
  buckets: ""

gitSync:
  enabled: true
  repo: "https://github.com/your-org/sbom-repo.git"
  branch: main
```

> **⚠️** git-sync struggles with large repos (multi-GB). Use S3 or a pre-populated PVC instead.

### Option D: Pre-populated PVC

```yaml
s3:
  buckets: ""
gitSync:
  enabled: false

sbomSource:
  pvcName: my-preloaded-sbom-pvc
```

### Option E: Push-Model Uploads (CI/CD)

In addition to the pull-based methods above, CI/CD pipelines can push SBOM/VEX content directly via `POST /api/v1/sboms/upload` (see the [API Reference](/docs/api-reference/#post-apiv1sbomsupload)). This endpoint always requires `apiGateway.auth.enabled: true` — it self-enforces this independent of the global auth default, since a write endpoint open by default is a materially different risk than the read-only default.

**Recommended: dedicated S3 bucket.** Mark one bucket `"skipScan": true` — it becomes the upload target and is excluded from the ingestion watcher's periodic scan, so pushed objects are never rediscovered and double-enqueued:

```yaml
apiGateway:
  auth:
    enabled: true

s3:
  buckets: '[{"name":"my-org-sboms","region":"us-east-1"},{"name":"bomhort-pushed","region":"us-east-1","skipScan":true}]'
```

**Fallback: local filesystem.** If no `skipScan` bucket is configured, uploads fall back to `SBOM_DIR/pushed/` — this needs the API Gateway's `sbom-data` volume mounted read-write:

```yaml
apiGateway:
  auth:
    enabled: true

gitSync:
  enabled: false   # PVC mode required for a writable mount

sbomSource:
  writable: true
  # Only if apiGateway.replicas > 1 — ReadWriteOnce lets just one pod mount
  # read-write at a time, so every replica but one would fail to persist
  # uploads. Requires a storage class that supports ReadWriteMany (EFS,
  # Azure Files, most NFS-backed provisioners).
  accessMode: ReadWriteMany
```

If neither a `skipScan` bucket nor a writable `SBOM_DIR` is configured, the API Gateway logs a startup warning and `POST /api/v1/sboms/upload` returns `503 Service Unavailable` for every request rather than failing with a confusing storage error. With `sbomSource.enabled: false` there is no shared `SBOM_DIR` at all (`SBOM_DIR_DISABLED=true`), so only a `skipScan` bucket enables uploads.

**Sizing the write budget.** The gateway's rate limit is request-based (100 requests / 10s per IP), not byte-based, so the effective per-IP write budget is `100 × MAX_UPLOAD_SIZE_MB` per 10 seconds — 5 GB at the 50 MB default. Set `apiGateway.maxUploadSizeMB` to the smallest value that fits your largest SBOM, especially if the endpoint is reachable from untrusted networks:

```yaml
apiGateway:
  maxUploadSizeMB: 25
```

**Document size limit.** The parsing worker refuses any SBOM or VEX document larger than `MAX_DOCUMENT_SIZE_MB` (Helm `parsingWorker.maxDocumentSizeMB`, default 50, `0` = unlimited) and fails the job instead of reading it into memory. The upload endpoint is capped by the lower of the two limits, so an oversized upload gets `413` immediately rather than `202` followed by a failed job. **Upgrade note:** documents above 50 MB used to be parsed and now fail unless you raise the limit; negative or absurdly large values fall back to 50.
**Concurrent upload budget.** `MAX_CONCURRENT_UPLOADS` defaults to `10` per
API Gateway process. It bounds simultaneous upload requests on each replica;
with multiple replicas, the deployment-wide maximum is the per-replica value
multiplied by the replica count. Set `apiGateway.maxConcurrentUploads` in Helm
or `MAX_CONCURRENT_UPLOADS` in the Compose `.env` file. Set it to `0` to disable
the semaphore. When all slots are occupied, new uploads receive `429 Too Many
Requests` with `Retry-After: 5`; clients should retry after that delay.

The gateway also enforces a two-minute **idle body-read** timeout while an
upload is arriving. Each body read resets it, so a large upload can take longer
than two minutes as long as data continues to arrive. A stalled body releases
its upload slot when the read times out.

Image-digest deduplication is opt-in. Set `apiGateway.dedupByImageDigest: true`
to reuse an already-ingested digest on uploads that provide
`?image=<ref>@sha256:<digest>`. Same-ownership uploads are acknowledged as
duplicates; a different ownership tuple gets a metadata/package/vulnerability
clone without parsing the document again.

### Original Document Store (Tier-2 Fidelity) {#original-document-store}

From v0.7 the parsing worker keeps the **original bytes** of every ingested SBOM so it can be reproduced byte-for-byte later (download, enriched export, re-signing — see [Architecture](/docs/architecture/#original-document-store-tier-2-fidelity)). ClickHouse only stores a reference and `sha256`; the bytes go to a blob store selected by `originalStore.backend`:

| `backend` | Where originals go | When to use |
|-----------|-------------------|-------------|
| `auto` (default) | `s3` if `s3.buckets` is set, else `fs` if `originalStore.fs.enabled`, else `none` | Almost always — follows your ingestion setup. |
| `s3` | `originalStore.s3.bucket` (default: first non-`skipScan` bucket) under `originalStore.s3.prefix` (default `_bomhort/originals/`) | Any deployment with object storage. Anything under `_bomhort/` is ignored by the ingestion watcher, so originals are never re-ingested. |
| `fs` | A dedicated PVC (`originalStore.fs.pvcName`) mounted read-write into the workers and API gateway (the gateway persists TEA snapshots) | Air-gapped / filesystem-only deployments. |
| `none` | Nowhere | Only deliberately — SBOMs ingested while disabled can **never** be recovered byte-for-byte. |

**S3 (default with buckets configured) — nothing to do.** Optionally pin a dedicated archive bucket:

```yaml
s3:
  buckets: '[{"name":"my-org-sboms","region":"us-east-1"},{"name":"bomhort-archive","region":"us-east-1","skipScan":true}]'

originalStore:
  s3:
    bucket: bomhort-archive
    prefix: originals/
```

**Filesystem (no S3):**

```yaml
originalStore:
  backend: fs
  fs:
    enabled: true
    storageSize: 20Gi
    # Required if parsingWorker.replicas > 1 (they all write) — needs a
    # ReadWriteMany-capable storage class (EFS, Azure Files, NFS, …).
    accessMode: ReadWriteMany
    storageClassName: nfs
```

Sizing: originals are **gzip-compressed** and stored once per `sbom_id` (a re-ingest replaces the previous blob instead of adding a second one). SBOM JSON typically shrinks 6–10×, so budget roughly **10–15 % of the raw size of your SBOM corpus** plus growth — a 50 GB corpus needs about 5–8 GB. `document_store.stored_size_bytes` tells you the exact footprint per SBOM (`SELECT sum(stored_size_bytes), sum(size_bytes) FROM document_store FINAL`). A worker that cannot reach the blob store fails the job (it is retried later) rather than ingesting without the original.

Performance: compression runs at `gzip.BestSpeed` and costs a few milliseconds per document on the worker; the gateway never decompresses for clients that accept gzip (all browsers, `curl --compressed`) — it passes the stored bytes through with `Content-Encoding: gzip`, so downloads of stored originals are usually *faster* than reading the source file.

**Volume ownership.** The images run as `nobody` (uid/gid 65534). A freshly provisioned PVC is normally root-owned, so the chart sets `podSecurityContext.fsGroup: 65534` (with `fsGroupChangePolicy: OnRootMismatch`) on the worker and gateway pods by default. The worker also probes the directory at startup and refuses to start with a `not writable by uid 65534 … set fsGroup / chown` error instead of failing every job. If your cluster forbids `fsGroup` (e.g. a restrictive admission policy) set `podSecurityContext: null` and make the volume writable for uid 65534 yourself. The same applies to `sbomSource.writable` for push uploads.

The download endpoint advertises a served original with `X-BOMHort-Original: true` and its digest in `ETag` / `X-BOMHort-SHA256` (always the sha256 of the *decoded* document, regardless of transfer encoding); SBOMs ingested before this feature fall back to the source file transparently.

---

## 2. Ownership – Labelling SBOMs by Cluster, Namespace, Project and Tags

{{% alert title="See it before you configure it" color="info" %}}
[Fleet Views]({{< relref "/docs/ownership" >}}) shows what the cluster and
namespace views look like, and ships a runnable demo fleet: `make demo-fleet`
wipes the database and ingests `examples/fleet/` (three clusters, five
namespaces, six projects) with `INGEST_PATH_LAYOUT=cluster/namespace/project`.
For the tag dimension there is `make demo-catalogue`, which ingests
`examples/catalogue/` (six projects across three tiers) with `TAGS` instead.
{{% /alert %}}

Every ingested row carries three orthogonal ownership labels, plus a list of
free-form [tags](#tags). All default to `""` / `[]` (unassigned), so an
existing deployment that sets none of them keeps behaving exactly as before.
Provenance is separate from ownership: the optional `origin` records how an
SBOM arrived (`cluster-scan`, `ci`, `registry`, `vendor`, or `manual`).

| Label | Question it answers | Example | Typical cardinality | Owned by |
|-------|---------------------|---------|---------------------|----------|
| `cluster` | Where is it deployed? | `prod-eu` | 1–50 | Platform |
| `namespace` | Which tenant/team boundary inside the cluster? | `payments` | 10–500 | Platform / team |
| `project` | What is it / who owns it? | `payment-service` | 50–5000 | Dev teams |
| `tags` | Which grouping does it belong to? | `sandbox-applications` | 5–100 | Curator |
| `origin` | How did the SBOM arrive? | `cluster-scan` | 5 | Ingestion source |

Stored as `LowCardinality(String)` columns on every core table (`sboms`,
`sbom_packages`, `vulnerabilities`, `license_compliance`, `ingestion_queue`,
`vex_statements`, `document_store`) by migrations `012` (cluster) and `015`
(namespace, project). `tags` is an `Array(String)` on `sboms` and
`ingestion_queue` (migration `022`).
Set `ownership.origin` for the instance default, a bucket's `"origin"` for a
source-specific value, or `?origin=` on a push upload for a per-document
override. The accepted values are fixed and validated; unset stays empty and
is omitted from the image detail API. Origin is persisted with the SBOM and
carried through the ingestion queue, but is not derived from path layout.

### Static values

The simplest setup — one BOMHort instance per cluster, everything labelled the
same:

```yaml
ownership:
  cluster: prod-eu
  namespace: ""
  project: ""
```

Per bucket, for the bucket-per-team case:

```yaml
s3:
  buckets:
    - name: team-payments-sboms
      region: eu-central-1
      cluster: prod-eu
      namespace: payments
    - name: team-search-sboms
      region: eu-central-1
      cluster: prod-eu
      namespace: search
```

### Deriving labels from the ingestion path

If your buckets are already organised by cluster/team/service, declare that
layout instead of repeating it per bucket:

```yaml
ownership:
  pathLayout: "cluster/namespace/project"
```

```
prod-eu/payments/payment-service/app.spdx.json
  → cluster=prod-eu  namespace=payments  project=payment-service
```

Segments map **positionally** onto the leading path segments, relative to the
ingestion root — `SBOM_DIR` for local files, or a bucket's configured `prefix`
for S3 (the prefix is stripped first, so a bucket with `prefix: k3s-io/` does
not end up with `cluster=k3s-io`). The filename itself is never consumed.

| Segment | Meaning |
|---------|---------|
| `cluster` / `namespace` / `project` | Assign this path level to that dimension |
| `parent` | Assign this path level as the project's parent (product); see [Parent projects]({{< relref "/docs/ownership" >}}#parent-projects) |
| `_` | Skip this level (it carries no meaning) |

```yaml
pathLayout: "cluster/namespace/project"   # prod-eu/payments/svc/f.json
pathLayout: "namespace/project"           # payments/svc/f.json
pathLayout: "cluster/_/project"           # prod-eu/ignored/svc/f.json
pathLayout: "project/cluster"             # reordering is fine, it is positional
```

Per-bucket override, for fleets where one bucket is nested and another flat:

```yaml
s3:
  buckets:
    - name: nested-sboms
      pathLayout: "cluster/namespace/project"
    - name: flat-sboms
      namespace: legacy          # no layout: label it statically instead
```

{{% alert title="Explicit configuration always wins" color="info" %}}
Derivation only fills dimensions that are still empty after upload params,
per-bucket config and the instance defaults have been applied. If you set
`cluster: prod-eu` and the path also yields a cluster segment, the configured
value is kept — an operator who names a dimension means it, and silently
overriding that from directory structure would be impossible to debug.
{{% /alert %}}

**Tolerant on data, strict on config.** A path shallower than the layout fills
what it can and leaves the rest empty; a deeper one is matched from the left.
One oddly-placed file therefore cannot fail an ingestion run. A *malformed
layout* is the opposite — it is rejected at startup, because accepting it would
ingest the whole fleet unlabelled, and `DEFAULT ''` makes that mistake
indistinguishable from "genuinely unassigned". Only a full re-ingest would fix
it.

### Push-model uploads

The server cannot infer ownership from an uploaded body, so a pushing CI job
states it per request:

```bash
curl -X POST "https://bomhort.example.com/api/v1/sboms/upload?cluster=prod-eu&namespace=payments&project=payment-service" \
  -H "X-API-Key: $BOMHORT_API_KEY" \
  -H "X-Filename: payment-service.spdx.json" \
  --data-binary @payment-service.spdx.json
```

Any parameter you omit falls back to the instance default. A blank parameter
(`?namespace=`) is treated as omitted, so a client cannot accidentally blank
out a configured value.

### Tags – grouping projects {#tags}

The three dimensions above describe where a workload *runs*. On a
catalogue-style instance — a foundation collecting SBOMs of its member
projects, a vendor publishing SBOMs for its product portfolio — nothing runs
in a cluster at all, so `cluster` and `namespace` stay structurally empty. That
instance still needs to say *"these 40 projects are sandbox applications"*.
Tags (#357) are that fourth, orthogonal dimension.

**Tags group projects, they do not replace them.** A project with three SBOMs
stays one project named after itself and merely carries the label — so a
catalogue keeps its per-project view *and* gains the grouping.

```yaml
# values.yaml
ownership:
  project: ""                                  # left to pathLayout / per-bucket
  tags: ["sandbox-applications", "platform"]
```

A list rather than a single value, because the groupings are genuinely
many-to-many: one project can be a sandbox application *and* an observability
tool. Per bucket and per upload:

```yaml
s3:
  buckets:
    - name: sandbox-sboms
      tags: ["sandbox-applications"]
    - name: graduated-sboms
      tags: ["graduated"]
```

```bash
curl -X POST "https://bomhort.example.com/api/v1/sboms/upload?tags=sandbox-applications,observability" \
  -H "X-API-Key: $BOMHORT_API_KEY" \
  -H "X-Filename: k2s.spdx.json" \
  --data-binary @k2s.spdx.json
```

{{% alert title="Tags merge, they do not override" color="info" %}}
This is the one place where tags deliberately break the ownership precedence
rules. `cluster`/`namespace`/`project` are *answers* — a more specific level
overrides a less specific one, because a document has exactly one owner. Tags
are *memberships*: a bucket adding `sandbox-applications` does not contradict
an instance-wide `platform`, so the document ends up with both. Values are
normalised on ingestion (trimmed, lowercased, deduplicated, sorted), so casing
in your values file is not load-bearing.
{{% /alert %}}

Read the groupings back data-driven — never hard-code a tag vocabulary, the
API reports exactly the tags that exist in the data:

```bash
curl -s https://bomhort.example.com/api/v1/tags
# [{"tag":"graduated","sbom_count":89,"project_count":12},
#  {"tag":"sandbox-applications","sbom_count":312,"project_count":41}]

curl -s "https://bomhort.example.com/api/v1/projects?tag=sandbox-applications"
```

Tags need migration `022`. See
[Fleet Views]({{< relref "/docs/ownership" >}}) for the full model and
`make demo-catalogue` for a runnable three-tier catalogue.

### Applying the change

These are ingestion-time labels, not query-time ones: they are written when an
SBOM is parsed. Changing them affects **new** ingests only.

Run migration `015` before deploying the new images — the columns must exist
before any writer references them. The `migrate` Job does this automatically on
`helm upgrade` or an Argo CD sync ([schema migrations](#schema-migrations)).

```bash
helm upgrade bomhort ./deploy/helm/bomhort -f my-values.yaml

# Re-label existing data by re-ingesting it:
kubectl create job --from=cronjob/bomhort-ingestion-watcher reingest-$(date +%s)
```

{{% alert title="Rolling upgrades" color="warning" %}}
`ingestion_queue` is append-only — a status change is a new row, not an update
— so during a rolling upgrade an **old** parsing worker can claim a job that a
**new** ingestion watcher enqueued, and write the status row back without the
`namespace`/`project` columns it doesn't know about. Those rows land with `''`,
exactly as if the labels had never been set.

This is transient and harmless (the data is merely unlabelled, never wrong),
but if you care about complete labelling from the first ingest, let the worker
rollout finish before the next watcher run — or simply re-ingest afterwards.
The same applied to `cluster` when #131 shipped.
{{% /alert %}}

---

## 3. License Exceptions

License exceptions suppress specific license violations. They come from exactly
one source, which the API Gateway and the workers re-read every
`licenseExceptions.refreshInterval` (default `60s`):

| Source | Set | Use when |
|--------|-----|----------|
| Chart-rendered ConfigMap | `licenseExceptions.custom` (default) | the rules live in your Helm values |
| Your own ConfigMap | `licenseExceptions.existingConfigMap` | a second GitOps source / kustomize manages the reviewed file |
| URL or S3 object | `licenseExceptions.source` | the rules live outside the cluster, e.g. in a governance repository |

**No exceptions are enabled or downloaded by default.** Adapt the inactive
`examples/license-exceptions/license-exceptions.example.json` structure to your
organization and approve only reviewed rules:

```bash
helm upgrade --install bomhort deploy/helm/bomhort -n bomhort \
  -f my-values.yaml --set-file licenseExceptions.custom=./my-exceptions.json
```

A change needs neither a restart nor a re-scan: the pods reload the rules and
**granting or revoking an exception applies to every SBOM already ingested**.
The rule format, the `source` / `existingConfigMap` options, the Argo CD
workflow and how the retroactive re-check works are on the dedicated
[License Exceptions](/docs/license-exceptions/) page.

---

## 4. License Policy

The license policy defines which SPDX IDs are classified as **permissive** or **copyleft**. Every license is then in one of four categories:

| Category | Meaning | Violation |
|----------|---------|-----------|
| `permissive` | Listed under `permissive` in the policy | no |
| `copyleft` | Listed under `copyleft` in the policy | yes |
| `unapproved` | A declared license the policy does not list (e.g. `CC0-1.0`, `Unlicense`, `LicenseRef-…`) — not necessarily copyleft, but nobody approved it | yes |
| `unknown` | No license information in the SBOM (`NOASSERTION`, `NONE`, empty) after resolution, or an unparseable expression | yes (needs review) |

Approve an `unapproved` license by adding it to the policy, or per package via `license-exceptions.json`.

```bash
kubectl edit configmap bomhort-license-policy
kubectl rollout restart deployment bomhort-api-gateway bomhort-parsing-worker
```

To manage the policy outside the chart, set `licensePolicy.existingConfigMap`
(key `licensePolicy.existingConfigMapKey`, default `license-policy.json`). It
works exactly like
[`licenseExceptions.existingConfigMap`](/docs/license-exceptions/#reviewed-rules-from-their-own-source-existingconfigmap),
including the restart after a content change.

### Remediation SLA Policy

BOMHort derives target remediation due dates and overdue counts at query time from `remediation-policy.json` (mounted at `/data/config/remediation-policy.json` via `REMEDIATION_POLICY_FILE`). Because dates are derived from the policy rather than stored per finding, updating the policy takes effect after restarting `api-gateway` without re-ingesting SBOMs.

The computed `due_date` is a policy-derived target based on `discovered_at`, severity, and effective VEX status, not a manual remediation date entered per finding. Configure custom thresholds in Helm via `remediationPolicy.custom` or `remediationPolicy.existingConfigMap`. Both `sla_days` (`1`–`3650`) and `under_investigation_grace_days` (`0`–`3650`) are capped at 3,650 days (10 years).

### Compound SPDX expressions

Declared licenses are often expressions rather than single IDs —
`Apache-2.0 AND BSD-3-Clause AND MIT`, `MIT OR GPL-2.0-only`,
`GPL-2.0-only WITH Classpath-exception-2.0`. BOMHort parses them (precedence
`WITH` > `AND` > `OR`, parentheses, case-insensitive operators, deprecated `+`,
and deprecated bare GNU IDs such as `GPL-2.0` → `GPL-2.0-only` or
`GPL-2.0-with-classpath-exception` → `GPL-2.0-only`)
and folds the operands into one category according to
`licensePolicy.expressionMode`.

Before that, common free-text spellings are rewritten to SPDX IDs at ingest
(`MPL 2.0` → `MPL-2.0`, `CC BY-SA 4.0` → `CC-BY-SA-4.0`,
`The Apache Software License, Version 2.0` → `Apache-2.0`,
`Eclipse Public License - v 1.0` → `EPL-1.0`,
`Lesser General Public License, version 3 or greater` → `LGPL-3.0-or-later`,
also inside expressions), so the stored package license already carries the
SPDX form. Only spellings that name an explicit version are mapped. Ambiguous
ones — `BSD` (which clause count?), `Apache Software License` (1.1 or 2.0?),
`Public Domain` (no SPDX ID) — are deliberately not guessed and stay
**unapproved** until the SBOM is fixed or an exception is added.

The project's own Yarn workspace packages (`pkg:npm/…@0.0.0-use.local`) and
Maven modules with unresolved `${project.*}` coordinates are, like the SBOM's
root package, first-party code rather than dependencies. They remain in the
package list but are excluded from the compliance check, so they do not show up
as NOASSERTION. Every normalization and resolution rule, and why it exists, is
listed on the [License Resolution](/docs/license-resolution/) page.

The folding modes:

| Mode | `Apache-2.0 AND MIT` | `MIT AND GPL-3.0-only` | `MIT OR GPL-3.0-only` |
|------|----------------------|------------------------|-----------------------|
| `strict` (default) | permissive | copyleft | permissive |
| `permissive-wins` | permissive | permissive | permissive |
| `off` | unapproved | unapproved | unapproved |

```yaml
licensePolicy:
  expressionMode: permissive-wins   # rendered as LICENSE_EXPRESSION_MODE
```

`strict` follows SPDX semantics and never hides a copyleft operand.
`permissive-wins` is for catalogues whose SBOM generators join a package's
licenses with `AND` regardless of dual-licensing (the CNCF example values use
it). `off` restores the pre-evaluation behaviour. The Helm value overrides the
`expressionMode` field of the policy file; an invalid value fails
`helm template`. A verbatim policy entry for a whole expression always wins,
and a malformed expression stays `unknown`.

Folding uses the order permissive < unknown < unapproved < copyleft: `AND`
(under `strict`) takes the worst operand, `OR` the best — so
`MIT AND CC0-1.0` is `unapproved` and `CDDL-1.0 OR GPL-2.0-only` is
`unapproved` rather than copyleft.

{{% alert title="Re-process after changing the mode" color="warning" %}}
The mode is applied when an SBOM is parsed. Existing rows keep their stored
category until the SBOMs are re-processed; a watcher run alone skips unchanged
files (SHA256 dedup).
{{% /alert %}}

---

## 5. Custom Theme

The chart renders no theme ConfigMap: the stylesheet comes from one you manage
yourself in the release namespace. Create it, then name it in the values:

```bash
kubectl create configmap bomhort-theme \
  --from-file=custom-theme.css=./my-theme.css \
  --dry-run=client -o yaml | kubectl apply -f -
```

```yaml
ui:
  customTheme:
    enabled: true
    existingConfigMap: bomhort-theme
    existingConfigMapKey: custom-theme.css   # default; the key holding the CSS
```

The key is served as `custom-theme.css` whatever it is called, so a ConfigMap
generated by another tool needs no renaming. `enabled: true` without
`existingConfigMap` fails `helm template`; a missing ConfigMap or key keeps the
UI pods from starting. The file is mounted via `subPath`, so restart the UI
after changing the CSS:

```bash
kubectl rollout restart deployment bomhort-ui
```

{{% alert title="Upgrading with customTheme enabled" color="warning" %}}
Earlier chart versions rendered `<release>-custom-theme` themselves. Helm
deletes that ConfigMap on upgrade, along with any CSS applied to it. Copy the
CSS into a ConfigMap with a different name first and point
`existingConfigMap` at it.
{{% /alert %}}

Write overrides as `:root:root { … }` and `:root:root[data-theme="dark"] { … }`:
Angular appends its own stylesheet after the theme link, so a plain `:root`
block ties on specificity and the default palette wins. A complete example
(CNCF colour palette) lives in `examples/themes/cncf/`; locally:
`CUSTOM_THEME=./examples/themes/cncf/custom-theme.css make dev`.

---

## 6. Site Configuration

```yaml
ui:
  siteConfig:
    enabled: true
    content:
      brandName: "My Platform"
      brandLogo: "/brand/my-logo.svg"          # optional, default: BOMHort mascot
      brandLogoDark: "/brand/my-logo-white.svg" # optional, used in dark mode
      brandLogoAlt: "My Platform"
      pageTitle: "My Platform"
      dashboard:
        title: "Overview"
        subtitle: "Software Supply Chain Governance"
```

`brandLogo` is rendered at 28 px height with free width, so a landscape
wordmark works as well as a square mark. A dark wordmark vanishes on the dark
navbar, so `brandLogoDark` can name a light variant for dark mode. It must be same-origin (the UI's CSP
is `img-src 'self' data:`), i.e. either a path served by the UI container or
a `data:` URI. Locally, `BRAND_ASSETS=./my-brand make dev` mounts a directory
at `/brand/`; in Kubernetes, mount a ConfigMap/volume with the file into the
UI container at `/usr/share/nginx/html/brand/`.

Locally with Docker Compose, the same keys live in `ui/public/ui-config.json`;
point `UI_CONFIG=./my-ui-config.json` in `.env` at your own file and run
`docker compose up -d --force-recreate ui`. All fields are optional and fall
back to the built-in BOMHort default.

---

## 7. API Authentication (Optional)

API authentication is **fully optional and disabled by default**. When you expose the API Gateway externally (e.g. via Ingress), enable it to prevent unauthenticated access.

### When you need it

- ✅ API Gateway exposed via Ingress / public endpoint
- ✅ CI/CD pipelines pushing data (when upload endpoint lands in #135)
- ✅ Multi-tenant or shared deployments

### When you don't need it

- ❌ Internal cluster-only deployments (network policy is enough)
- ❌ Local development (`make dev`)
- ❌ Air-gapped environments behind a corporate VPN

### Two authentication modes (combinable)

**Mode 1: Service Token** — a single shared secret, ideal for upstream proxy/gateway integrations (Kong, oauth2-proxy, custom auth) **and** for letting the bundled UI authenticate against the API Gateway:

```yaml
apiGateway:
  auth:
    enabled: true
    serviceToken: "your-strong-random-secret-here"
```

> **UI ⇄ API Gateway:** When you deploy the bundled Angular UI alongside the API Gateway, the chart automatically injects the same `SERVICE_TOKEN` into the UI's nginx container. Nginx adds the `Authorization: Bearer …` header on `/api/` read requests before forwarding to the API Gateway, so the browser never sees the token. No extra configuration is required — flip `auth.enabled` to `true` and both sides are wired up.
>
> The token is injected on **`GET` and `HEAD` only**. The UI is read-only, and the nginx proxy is reachable by anyone who can open the UI — injecting on writes would let every anonymous visitor call `POST /api/v1/sboms/upload` and `PATCH /api/v1/sboms/{id}` as the service. Writers (CI pipelines pushing SBOMs) must send their own credential, e.g. an `X-API-Key`, either directly to the API Gateway or through the UI host; a client-supplied `Authorization` header is always passed through unchanged.

Clients send the token via either header:

```bash
curl -H "Authorization: Bearer your-strong-random-secret-here" \
  https://bomhort.example.com/api/v1/stats/dashboard

# Or:
curl -H "X-Service-Token: your-strong-random-secret-here" \
  https://bomhort.example.com/api/v1/stats/dashboard
```

**Mode 2: API Keys** — pre-shared keys for direct consumers (CI/CD pipelines, scripts).

Can be configured as a comma-separated string (flat keys) or as a list of **named, scoped API keys** (#456):

```yaml
apiGateway:
  auth:
    enabled: true
    # Option A: flat keys (backward-compatible)
    apiKeys: "ci-cd-pipeline-key,monitoring-key,backup-script-key"

    # Option B: named, scoped API keys
    apiKeys:
      - name: "ci-pipeline"
        secret: "super-secret-key-1"
        scope:
          origins: ["ci"]
          clusters: ["prod-eu"]
          namespaces: ["payments"]
          projects: ["payment-service"]
      - name: "cluster-scanner"
        secret: "super-secret-key-2"
        scope:
          origins: ["cluster-scan"]
```

When using scoped keys:
- Uploads (`POST /api/v1/sboms/upload`) are validated against the key's allowed `origins`, `clusters`, `namespaces`, and `projects`.
- Single values in scope are automatically applied as defaults if omitted by the request.
- Violations return `403 Forbidden` with the key name (`credential "ci-pipeline" is not permitted for origin "manual"`). Secrets are never logged or exposed in errors.
- Every ingested SBOM records the key's name in `uploaded_by` for audit attribution.

Clients send the key via:

```bash
curl -H "X-API-Key: ci-cd-pipeline-key" \
  https://bomhort.example.com/api/v1/stats/dashboard
```

**Both modes can be enabled at the same time** — useful when a proxy uses the service token while direct CI/CD jobs use API keys.

### Using Kubernetes Secrets (recommended for production)

Reference a pre-existing Secret instead of inlining the token in Helm values — same pattern as `s3.credentialsSecret` and `clickhouse.userPasswordSecret`:

```bash
kubectl create secret generic bomhort-api-auth \
  --from-literal=SERVICE_TOKEN="$(openssl rand -hex 32)" \
  --from-literal=API_KEYS="key1,key2,key3" \
  --from-literal=API_KEYS_JSON='[{"name":"ci-pipeline","secret":"...","scope":{"origins":["ci"]}}]' \
  -n bomhort
```

```yaml
apiGateway:
  auth:
    enabled: true
    existingSecret:
      enabled: true
      secretName: "bomhort-api-auth"
      serviceTokenKey: "SERVICE_TOKEN"   # key inside the Secret
      apiKeysKey: "API_KEYS"
      apiKeysJsonKey: "API_KEYS_JSON"   # optional: JSON array of named scoped keys
```

Both the API Gateway and the UI nginx container automatically read `SERVICE_TOKEN` from this Secret. To rotate the token, update the Secret and restart both Deployments:

```bash
kubectl rollout restart deployment bomhort-api-gateway bomhort-ui
```

### Public endpoints (always accessible)

Even when authentication is enabled, the following endpoints are always reachable without credentials:

| Endpoint | Purpose |
|----------|---------|
| `/healthz` | Kubernetes health check (legacy, always 200) |
| `/livez` | Liveness probe (always 200 if process running) |
| `/readyz` | Readiness probe (pings ClickHouse, 503 if DB unavailable) |
| `OPTIONS *` | CORS preflight |

### Security notes

- Use **at least 32 random bytes** for the service token: `openssl rand -hex 32`
- Rotate tokens by restarting the API Gateway pod after updating the secret
- All comparisons are **constant-time** to prevent timing attacks
- Failed auth attempts are logged with sanitized client IPs
- The frontend UI bundle is publicly served by Nginx — auth applies to the API Gateway only

### Failure scenarios

| Scenario | Response |
|----------|----------|
| No credentials sent (auth enabled) | `401 Unauthorized` with `WWW-Authenticate: Bearer realm="bomhort"` |
| Invalid token/key | `401 Unauthorized` |
| `AUTH_ENABLED=true` but no `SERVICE_TOKEN` and no `API_KEYS` configured | All requests rejected (misconfiguration warning logged at startup) |

### Query limits {#query-limits}

The API gateway sends three ClickHouse session settings with every query it runs, so one expensive request — a search over a large fleet, a project page over thousands of SBOMs — fails with an error instead of starving every other page and the ingestion pipeline (#344):

```yaml
apiGateway:
  queryLimits:
    maxExecutionTime: 30        # seconds per query (max_execution_time)
    maxMemoryUsage: 536870912   # bytes per query (max_memory_usage), 512 MiB
    maxThreads: 0               # threads per query (max_threads); 0 = server default
```

{{% alert title="New in v0.8.0 — on by default" color="warning" %}}
Before v0.8.0 the gateway ran every query unbounded. An upgrade turns the limits
on with the defaults above, so a page that used to take 45 seconds now fails
with `500` after 30. If you know of slow pages on a large instance, raise the
limits in your values before upgrading rather than after the first complaint.
{{% /alert %}}

`0` leaves a setting unset, so the ClickHouse server or user-profile default applies. `maxMemoryUsage` is a plain byte count — `512Mi` fails the render — and the default is half of the chart's 1Gi ClickHouse memory limit: raise it together with `clickhouse.installation.podTemplate.resources.limits.memory`. A query that hits a limit returns `500` to that one caller; everything else keeps working.

Only the gateway is limited. The parsing workers, the CVE refresher and the migration job read the same ClickHouse but get none of these variables: their long inserts and full-table refreshes are the job, not an accident, and a limit sized for interactive pages would make them fail on large instances. If legitimate pages start hitting the limit, scale ClickHouse and raise the limit rather than removing it — and `apiGateway.replicas` adds request capacity, not per-query headroom.

Outside Helm, set `CLICKHOUSE_MAX_EXECUTION_TIME`, `CLICKHOUSE_MAX_MEMORY_USAGE` and `CLICKHOUSE_MAX_THREADS` on the gateway only. An invalid or negative value stops the gateway at startup.

### CORS configuration {#cors-configuration}

When accessing the API Gateway directly from web applications on different origins (e.g. custom dashboards, external portals), configure Cross-Origin Resource Sharing (CORS):

```yaml
apiGateway:
  cors:
    allowedOrigins: "https://dashboard.example.com"  # default: "*"
    allowedMethods: ""                               # default: route-scoped (GET, HEAD, OPTIONS, POST on upload/evidence, PATCH on /api/v1/sboms/{id})
    allowedHeaders: ""                               # default: Content-Type, Authorization, X-Service-Token, X-API-Key, X-Filename, X-Evidence-Ref
    allowCredentials: false                          # default: false
    maxAge: 86400                                    # preflight cache duration in seconds (0 disables caching, default: 86400)
```

Outside Helm (Docker Compose or bare metal), set the corresponding environment variables:
- `CORS_ALLOWED_ORIGINS` (default `*`): Comma-separated list of allowed origins.
- `CORS_ALLOWED_METHODS` (default route-scoped): Comma-separated list of allowed HTTP methods (`GET, POST, PATCH, OPTIONS`). Setting this overrides the route-scoped defaults globally.
- `CORS_ALLOWED_HEADERS` (default standard headers): Comma-separated list of allowed request headers. Setting this overrides the standard defaults globally.
- `CORS_ALLOW_CREDENTIALS` (default `false`): When `true`, emits `Access-Control-Allow-Credentials: true` for matched origins. Note: browsers disallow credentials with wildcard (`*`) origins.
- `CORS_MAX_AGE` (default `86400`): Seconds browsers may cache preflight responses. Setting `0` disables preflight caching.

---

## 7a. Metrics {#metrics}

BOMHort exposes Prometheus metrics. Enable them in the chart:

```yaml
metrics:
  enabled: true
  port: 9090              # sets METRICS_PORT on api-gateway and parsing-worker
  serviceMonitor:
    enabled: true         # scrapes api-gateway via its Service
  podMonitor:
    enabled: true         # scrapes parsing-worker pods
  prometheusRule:
    enabled: true         # parse-failure, 5xx and queue-backlog alerts
```

| Binary | Where | Auth |
|---|---|---|
| `api-gateway` | `/metrics` on the API port | same as every route: public when `AUTH_ENABLED=false` |
| `api-gateway` | `/metrics` on `METRICS_PORT` | none — keep the port cluster-internal |
| `parsing-worker` | `/metrics` on `METRICS_PORT` | none |
| `ingestion-watcher` | not scraped | a CronJob exits before Prometheus sees it |

`METRICS_PORT` unset or `0` disables the separate listener. The `ServiceMonitor`/`PodMonitor`/`PrometheusRule` kinds need the Prometheus Operator CRDs.

## 8. GitHub Token (License Resolution)

BOMHort resolves unknown package licenses (`NOASSERTION`) by querying the GitHub API. Without a token, you are limited to **60 requests per hour**. With a token, the limit increases to **5,000 req/h**.

**We strongly recommend setting a GitHub token for any production deployment.**

When the limit is hit, the parsing worker does not guess and does not wait: the SBOM's job is parked in `ingestion_queue` (`status = pending`, `retry_after` = the reset time GitHub reports, `error_message = github rate limit …`) and claimed again automatically once that time has passed. Other jobs keep flowing. Without a token this means an SBOM-heavy backlog advances about 60 lookups per hour — see [License resolution, D15](/docs/license-resolution/#d15-a-github-rate-limit-defers-the-job-nothing-is-guessed).

Create a [Personal Access Token (classic)](https://github.com/settings/tokens) with **no scopes required**.

```yaml
github:
  token: "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
```

Or pass it securely via `--set`:

```bash
helm install bomhort deploy/helm/bomhort/ -n bomhort -f values.yaml \
  --set github.token="ghp_..."
```

See [FAQ: Should I use a GitHub token?](/docs/faq/#should-i-use-a-github-token) for more details and how to re-ingest after adding a token.

Licenses that are still unknown after the GitHub pass are looked up in public package registries for **npm** (`registry.npmjs.org`), **NuGet** (`api.nuget.org`) and **deps.dev** (`api.deps.dev`, covering Maven, PyPI, Cargo, Go, NuGet and npm; a package without a usable version is resolved via its latest release). These lookups need no credentials and are rate-limited client-side. They can be disabled individually, e.g. in air-gapped environments:

```yaml
parsingWorker:
  skipGitHubResolve: false
  skipNPMResolve: false
  skipNuGetResolve: false
  skipDepsDevResolve: false
  skipPackagistResolve: false
  skipPyPIResolve: false
```

See [Architecture: License Resolution](/docs/architecture/#license-resolution) for the exact resolution strategy.

---

## 8a. Public Exploit Code {#public-exploit-code}

`cve-refresher` also refreshes, on every run, an index of which CVEs have public exploit code: Nuclei templates, Metasploit modules and Exploit-DB entries. Findings show it next to the CVE, link each exploit, and the listings and the CSV report take `?exploit=available` ([API reference](/docs/api-reference/#exploit-code)).

| Source | Index file | License | Size |
|--------|------------|---------|------|
| `nuclei` | `projectdiscovery/nuclei-templates` `cves.json` | MIT | ~2 MB |
| `metasploit` | `rapid7/metasploit-framework` `db/modules_metadata_base.json` (`exploit/` modules and `auxiliary/` modules outside `auxiliary/scanner/`, which only detect a flaw) | BSD-3-Clause | ~12 MB |
| `exploitdb` | `exploit-database/exploitdb` `files_exploits.csv` | GPL-2.0 (index read as data; no exploit code is fetched or linked into BOMHort) | ~10 MB |

The refresher downloads the three index files, not the repositories: about 25 MB per run, a few seconds of work, and no `git` in the image. Each source is independent. A source that fails to download or parse, or parses to nothing (a format change upstream), keeps its previous snapshot and is logged as a `WARNING`; it never empties the signal. The CVE refresh runs either way.

```yaml
cveRefresher:
  exploitRefs:
    enabled: true                               # false: skip the sync
    sources: [nuclei, metasploit, exploitdb]    # any subset
    urls:                                       # empty = upstream file
      nuclei: ""
      metasploit: ""
      exploitdb: ""
```

For air-gapped installs, mirror the three files and point `urls` at an internal `https://` location, or at `file:///path` on a volume you mount into the CronJob. Outside Helm the variables are `SKIP_EXPLOIT_REFS`, `EXPLOIT_SOURCES` (comma-separated) and `EXPLOIT_NUCLEI_URL` / `EXPLOIT_METASPLOIT_URL` / `EXPLOIT_EXPLOITDB_URL`. An unknown source name or URL scheme stops the refresher at startup. Plain `http://` is refused — in the URL and as a redirect target — because an index rewritten in transit would plant false exploit matches; use `https://` or `file://`.

The data lives in `exploit_refs` (migration `033`). Findings are matched against it at query time, by `vuln_id` or any alias, so nothing has to be re-scanned when a new exploit appears.

### CISA KEV Catalogue

The `cve-refresher` CronJob also downloads the CISA Known Exploited Vulnerabilities (KEV) catalogue JSON (~2 MB, defaulting to CISA's official `cisagov/kev-data` GitHub mirror) on each run and stores it in `kev_catalog` with sync outcomes recorded in `kev_sync_status` (migration `043`). When both `catalogVersion` and `dateReleased` match the latest stored snapshot, the insert is skipped.

```yaml
cveRefresher:
  kev:
    enabled: true    # false: skip the KEV sync (SKIP_KEV=true)
    feedUrl: ""      # empty = upstream CISA JSON feed
    existingClaim: "" # optional read-only PVC for air-gapped file:// mirrors
```

For air-gapped installs, mirror the JSON file and point `feedUrl` (or `KEV_FEED_URL` outside Helm) at an internal `https://` URL, or set `cveRefresher.kev.existingClaim` to mount a read-only PVC (default `file:///data/kev/known_exploited_vulnerabilities.json`). Plain `http://` URLs and redirects away from `https://` are refused. When the stored catalogue has at least 50 entries, `cve-refresher` refuses any feed that drops the entry count by more than 50% (preserving the previous snapshot); if you intentionally switch to a much smaller custom mirror, clear `kev_catalog` first. Findings are matched against `kev_catalog` at query time by `vuln_id` or any alias.

## 8b. EPSS Scores {#epss-scores}

`cve-refresher` also downloads, on every run, FIRST's daily [EPSS](https://www.first.org/epss/) feed (#64): for every published CVE, the probability that it is exploited in the next 30 days and that score's percentile. Findings carry `epss_score`, `epss_percentile`, `epss_date` and `epss_model_version`, and the listings and the CSV report take `?sort=epss_score` ([API reference](/docs/api-reference/#epss)).

The feed is one gzip-compressed CSV of about 3 MB (about 420,000 CVEs, a few seconds to store), from `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`; the older `epss.cyentia.com` address redirects there. The bulk file is used rather than FIRST's REST API, which is meant for single lookups. A day that is already stored is skipped, so running the refresher twice a day costs one download. A day older than the stored one fails the sync instead, so a mirror serving an old file shows up in the status.

Thirty days are kept. After storing a new day the refresher deletes every day outside the 30-day window that ends at that day, counted from the newest stored day rather than by TTL: a feed that stops updating never empties the table. A download or parse failure keeps the stored days and is logged as a `WARNING`; a malformed line fails the whole day rather than storing part of it. Three more checks fail the sync and keep the stored days: a score date more than one day ahead of the clock, which would otherwise become the current day and prune every real one; a newer day with fewer than half the scores of the stored day; and a feed above 32 MiB decompressed or 750,000 scores (today about 13 MB and 425,000), which keeps the refresher inside its 512 MiB limit. The CVE refresh runs either way.

```yaml
cveRefresher:
  epss:
    enabled: true   # false: skip the download
    url: ""         # empty = the newest upstream day
```

For air-gapped installs, mirror the file and point `url` at an internal `https://` location, or at `file:///path` on a volume you mount into the CronJob. Outside Helm the variables are `SKIP_EPSS` and `EPSS_FEED_URL`. Plain `http://` is refused, in the URL and as a redirect target; any other scheme stops the refresher at startup.

The data lives in `epss_scores` (migration `044`), one row per CVE and day with the EPSS `model_version`, since scores of different models are not comparable. Findings are matched against the newest day at query time, by `vuln_id` or any alias.

Every run records the outcome of its EPSS sync (`loaded`, `unchanged`, `failed` or `skipped`) in `epss_sync_status`, also migration `044`. A failed download only logs a warning in the refresher, so watch `GET /api/v1/epss/status` instead: its `state` is `sync_failed` until the next good run, and `missing` until the first day is stored.

## 8c. OpenSSF Scorecard {#openssf-scorecard}

The refresher maps every `golang` and `github` package of the corpus to its GitHub repository, with the mapping the archived-repo report uses, and fetches each repository's [OpenSSF Scorecard](https://scorecard.dev/): a 0-10 score and the individual checks (branch protection, code review, maintenance, signed releases, …). The package detail page shows it; the API is `GET /api/v1/packages/scorecard`.

deps.dev is asked first, 100 repositories per call, and `api.scorecard.dev` only for the repositories deps.dev has no Scorecard for. A result is fetched again once it is older than seven days, Scorecard's own cadence, at most 5,000 repositories per run and for at most 15 minutes, longest-ago first. When the 15 minutes run out, the answers fetched so far are stored and the rest follow on the next run. A lookup that fails (network error, `429`, `5xx`) stores nothing and is retried on the next run; only a definite "no Scorecard" from both sources is recorded as `not-found`. A failure never stops the CVE refresh.

```yaml
cveRefresher:
  scorecard:
    enabled: true   # false: skip the lookup
```

The lookup tells deps.dev and `api.scorecard.dev` which repositories the instance depends on. Disable it for air-gapped installs or when that list must stay in-house. Outside Helm the variable is `SKIP_SCORECARD`. The data lives in `scorecard_results` (migration `045`), keyed by repository, so a score is shared by every SBOM using it.

## 9. Full Deployment Example

### S3-based (recommended)

```bash
helm install bomhort ./deploy/helm/bomhort \
  -f values-production.yaml \
  --set 's3.buckets=[{"name":"my-org-sboms","region":"us-east-1"}]' \
  --set s3.accessKey="AKIA..." \
  --set s3.secretKey="..." \
  --set parsingWorker.replicas=10
```

### Schema migrations {#schema-migrations}

Every install and upgrade creates a `migrate` Job alongside the workloads.
It applies all files in the chart's `migrations/` directory.
One-off data backfills record themselves in `data_migrations` and are skipped
afterwards. Migration `028` also uses this marker because it rebuilds
`ingestion_queue`; it must not run again after the first successful rebuild.

The Job is named `<release>-migrate-<hash>`. The hash covers the migration
files, the migration script and the Job spec, so a new Job runs exactly when
one of them changes. The Job is not a Helm hook: a pre-install hook would run
before its ConfigMap, the credentials Secret and ClickHouse exist. Because it
starts together with the new workloads, migration `028` needs the writer pause
below.

**Upgrading an existing installation with migration `028` requires a short
queue-writer pause.** The migration rebuilds and exchanges `ingestion_queue`;
all queue writers must be stopped so no rows are lost during the copy. Before
the upgrade, suspend the watcher, scale down the API gateway and parsing
workers, and wait until any already-running watcher Job and those deployments'
pods have stopped:

```bash
kubectl -n bomhort patch cronjob bomhort-ingestion-watcher \
  --type merge -p '{"spec":{"suspend":true}}'
kubectl -n bomhort scale deployment/bomhort-api-gateway --replicas=0
kubectl -n bomhort scale deployment/bomhort-parsing-worker --replicas=0
kubectl -n bomhort get pods --field-selector=status.phase=Running \
  -l 'app.kubernetes.io/component in (api-gateway,parsing-worker,ingestion-watcher)'
kubectl -n bomhort get jobs -l app.kubernetes.io/component=ingestion-watcher
```

Confirm no matching writer pods or active watcher Jobs remain. Upgrade with
the writers kept at zero, so the new Deployments do not start during the
rebuild, and wait for the migration Job:

```bash
helm upgrade bomhort <chart> -n bomhort --reuse-values \
  --set apiGateway.replicas=0 --set parsingWorker.replicas=0
kubectl -n bomhort wait --for=condition=complete --timeout=1h \
  job -l app.kubernetes.io/component=migrate
```

Then upgrade again with your normal replica counts (the migration Job is
unchanged, so nothing reruns) and resume the watcher:

```bash
helm upgrade bomhort <chart> -n bomhort --reuse-values \
  --set apiGateway.replicas=<n> --set parsingWorker.replicas=<n>
kubectl -n bomhort patch cronjob bomhort-ingestion-watcher \
  --type merge -p '{"spec":{"suspend":false}}'
```

With Argo CD, sync once with both replica values set to `0` and wait for the
`migrate` Job, then restore the values and sync again. If the migration fails,
keep the writers stopped, fix the cause, and sync again. A fresh install does
not need this pause.

{{% alert title="Up to 0.8.0-rc.1: the Job was named after the Helm revision" color="warning" %}}
These charts named the Job `<release>-migrate-<revision>`. Argo CD renders
charts with `helm template`, where the revision is always `1`. The Job stayed
`bomhort-migrate-1` forever: it was created once and never ran again, so the
migrations added by later releases were never applied. Once its pod template
changed, every Argo sync also failed with `spec.template: … field is
immutable`.

When you upgrade, Argo creates the new `bomhort-migrate-<hash>` Job. With
`prune: true` it also removes `bomhort-migrate-1`. Without pruning, delete the
old Job yourself (`kubectl -n bomhort delete job bomhort-migrate-1`); the new
Job runs either way. After that sync, check that the missing columns exist
before anything else:

```bash
kubectl -n bomhort get jobs -l app.kubernetes.io/component=migrate
kubectl -n bomhort logs -l app.kubernetes.io/component=migrate --tail=40
```
{{% /alert %}}

After restoring ClickHouse from an older backup, delete the `migrate` Job and
run a Helm upgrade or Argo sync to run it again. Migration `028` runs only if
its `data_migrations` marker is absent.

**A failed `migrate` Job is not retried automatically by another upgrade.**
The migration script exits with an error instead of waiting forever;
Kubernetes retries the pod up to `backoffLimit` (10) times and then marks the
Job `Failed`:

- rejected credentials (wrong password or user) end each attempt
  immediately, with ClickHouse's error in the log;
- an unreachable ClickHouse ends an attempt after 100 tries, three seconds
  apart, again with the last error;
- the whole Job, retries included, is stopped after
  `migrations.activeDeadlineSeconds` (default `3600`).

Fix the cause (for example the password in `clickhouse.password` or in the
`clickhouse.userPasswordSecret` secret), delete the failed Job, then retry the
upgrade or sync:

```bash
kubectl -n bomhort get jobs -l app.kubernetes.io/component=migrate
kubectl -n bomhort logs -l app.kubernetes.io/component=migrate --tail=40
```

### Argo CD (GitOps) {#argo-cd}

Argo CD renders the chart with `helm template` and applies the result. Nothing
in the chart relies on Helm's release history. Two settings matter for the
batch Jobs:

- **`cleanBatchJobs: false`.** With the default `true`, a finished Job deletes
  itself after five minutes. Argo then reports the Job as missing, and with
  `selfHeal` it recreates it, so the migrations run every few minutes. Keep the
  Jobs; they are small.
- **`ignoreDifferences` for Jobs.** Kubernetes adds `controller-uid` labels to a
  Job's selector and pod template. Argo shows these as a permanent diff unless
  they are ignored. Ignoring them is safe because the chart never changes a
  Job's spec under the same name: a different spec renders as a different Job.

```yaml
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: bomhort
  namespace: argocd
spec:
  project: default
  sources:
    - repoURL: ghcr.io/seebom-labs/bomhort/charts
      chart: bomhort
      targetRevision: 0.8.0
      helm:
        valuesObject:
          cleanBatchJobs: false
          clickhouse:
            userPasswordSecret:
              enabled: true
              secretName: clickhouse-password
              key: password
          s3:
            buckets:
              - name: my-org-sboms
                endpoint: https://s3.example.com
                region: us-east-1
          licenseExceptions:
            enabled: true
            existingConfigMap: my-license-exceptions
            existingConfigMapKey: license-exceptions.json
    # Optional second source for the ConfigMaps you manage yourself
    # (license exceptions, ...), see /docs/license-exceptions/#argo-cd-gitops.
    - repoURL: https://github.com/my-org/platform.git
      targetRevision: HEAD
      path: manifests/bomhort
  destination:
    server: https://kubernetes.default.svc
    namespace: bomhort
  syncPolicy:
    automated:
      prune: true      # removes Jobs the chart no longer renders, e.g. bomhort-migrate-1
      selfHeal: true
    syncOptions:
      - CreateNamespace=true
      - RespectIgnoreDifferences=true
  ignoreDifferences:
    - group: batch
      kind: Job
      jqPathExpressions:
        - .status
        - .spec.selector
        - .spec.template.metadata.labels
```

Do not use `ignoreDifferences` to hide changes to a Job's containers or
volumes. If a Job's spec shows as changed under the same name, the chart is
outdated: upgrade it rather than ignoring the diff.

---

## 10. Headless Mode (API-Only)

For CI/CD integrations, custom dashboards, or environments where the Angular UI is not needed, BOMHort can be deployed in **headless mode**. This skips all UI-related resources (Deployment, Service, nginx ConfigMap) and reduces the cluster's resource footprint.

```yaml
# values-headless.yaml
ui:
  enabled: false

apiGateway:
  auth:
    enabled: true
    serviceToken: "my-ci-token"
```

With `ui.enabled: false`:
- No UI Deployment, Service, or ConfigMaps are rendered
- All 25 API endpoints remain fully functional
- The API Gateway is the only externally exposed component
- Pair with `apiGateway.auth.enabled: true` to secure access

This is ideal for:
- **CI/CD pipelines** that push SBOMs and query results programmatically
- **Grafana/custom dashboards** that consume the REST API directly
- **Resource-constrained clusters** where every pod counts
- **Air-gapped deployments** where the UI is served separately

---

## 10a. MCP Server (Optional)

The MCP server (#399) exposes BOMHort's read-only data as [Model Context Protocol](https://modelcontextprotocol.io) tools, so an AI agent can ask `get_project` instead of someone writing a REST client first. It ships disabled.

**Most people do not deploy it.** An MCP client on a laptop starts the binary itself and speaks stdio — no port, no token, no origin list, because nothing is listening. See the [MCP Server page](/docs/mcp/) for that setup.

Deploy it in-cluster only when agents *outside* your machine need to reach the instance:

```yaml
mcp:
  enabled: true
  transport: http
  httpToken: "change-me"          # or existingSecret
  allowedOrigins:
    - https://agent.example.com
```

`helm template` **fails** if `httpToken` is missing, `allowedOrigins` is empty, or it contains `*`. That is intentional and not configurable: the HTTP transport is a remote tool-execution endpoint, and `*` re-opens the cross-site hole described by CVE-2026-33252. A CLI client sends no `Origin` at all and is unaffected by the list — it exists to stop a browser page from driving the server.

When `apiGateway.auth.enabled: true`, the MCP server reads the release's `SERVICE_TOKEN` from the same Secret; there is no second token to keep in sync.

The pod mounts neither the release ConfigMap nor its Secret: it talks to the API Gateway like any external consumer and holds no database credentials. A chart test asserts this, so it stays true.

---

## 11. Ingress – Exposing the API Externally

BOMHort includes an optional Ingress resource to expose the API Gateway (and optionally the UI) outside the cluster. The template is controller-agnostic — it works with any Ingress controller that implements the Kubernetes Ingress spec (Envoy Gateway, Contour, AWS ALB, etc.).

Direct API paths require `apiGateway.auth.enabled: true` if they are publicly reachable. The bundled UI is intentionally public by itself; when its `/api/` proxy reaches an authenticated API Gateway, nginx adds the release's service token to anonymous read requests. Therefore gateway authentication alone does not protect data exposed through a public UI Ingress path. Configure user authentication at the ingress/controller or an external auth proxy before exposing the UI.

The chart prints a Helm install/upgrade note when an Ingress exposes unauthenticated API paths or the UI without declared external authentication. Set `ingress.requireAuth: true` to fail rendering unless gateway auth is enabled and every UI path has `ingress.externalAuth.enabled: true`. That value is an operator assertion only: the chart cannot validate controller-specific auth configuration, so confirm your annotations/proxy actually enforce it. For API-only access, route only to the API Gateway and set `ui.enabled: false` if the UI is not needed.

{{% alert title="Gateway API" color="info" %}}
For the newer [Gateway API](https://gateway-api.sigs.k8s.io/), configure Gateway/HTTPRoute resources separately. The Helm chart provides the classic Ingress resource.
{{% /alert %}}

### Basic (Envoy Gateway)

```yaml
ingress:
  enabled: true
  className: eg
  hosts:
    - host: bomhort.example.com
      paths:
        - path: /api
          pathType: Prefix
        - path: /
          pathType: Prefix
          serviceSuffix: ui
```

### With TLS (cert-manager)

```yaml
ingress:
  enabled: true
  className: eg
  annotations:
    cert-manager.io/cluster-issuer: letsencrypt-prod
  hosts:
    - host: bomhort.example.com
      paths:
        - path: /api
          pathType: Prefix
        - path: /
          pathType: Prefix
          serviceSuffix: ui
  tls:
    - secretName: bomhort-tls
      hosts:
        - bomhort.example.com
```

### Contour

```yaml
ingress:
  enabled: true
  className: contour
  hosts:
    - host: bomhort.example.com
      paths:
        - path: /api
          pathType: Prefix
        - path: /
          pathType: Prefix
          serviceSuffix: ui
```

### AWS ALB

```yaml
ingress:
  enabled: true
  className: alb
  annotations:
    alb.ingress.kubernetes.io/scheme: internet-facing
    alb.ingress.kubernetes.io/target-type: ip
    alb.ingress.kubernetes.io/certificate-arn: arn:aws:acm:...
    alb.ingress.kubernetes.io/listen-ports: '[{"HTTPS":443}]'
  hosts:
    - host: bomhort.example.com
      paths:
        - path: /api
          pathType: Prefix
        - path: /
          pathType: Prefix
          serviceSuffix: ui
```

### API-only (headless)

```yaml
ingress:
  enabled: true
  className: eg
  hosts:
    - host: api.bomhort.example.com
      paths:
        - path: /
          pathType: Prefix
```

{{% alert title="Security" color="warning" %}}
When exposing the API externally, ensure `apiGateway.auth.enabled: true` is set. Without authentication, all SBOM data is publicly accessible.
{{% /alert %}}

---

## 12. Upgrading from v0.5.0 or Earlier (SeeBOM → BOMHort)

Starting with v0.6.0, the project was renamed from **SeeBOM** to **BOMHort**. This affects the Helm chart name, namespace, ClickHouse database name, and container image paths. Existing deployments running v0.5.0 or earlier need a one-time data migration.

### What changed

| Resource | v0.5.0 (old) | v0.6.0+ (new) |
|----------|--------------|----------------|
| Helm chart | `seebom` | `bomhort` |
| Namespace | `seebom` | `bomhort` |
| ClickHouse database | `seebom` | `bomhort` |
| ClickHouse host | `chi-seebom-clickhouse-seebom-cluster-0-0` | `chi-bomhort-clickhouse-bomhort-cluster-0-0` |
| Image repository | `ghcr.io/seebom-labs/seebom/*` | `ghcr.io/seebom-labs/bomhort/*` |
| PVC name | `seebom-sbom-data` | `bomhort-sbom-data` |
| OCI chart URL | `oci://ghcr.io/seebom-labs/seebom/charts/seebom` | `oci://ghcr.io/seebom-labs/bomhort/charts/bomhort` |

### Migration steps

The chart includes a built-in **data migration hook** that copies all ClickHouse tables from the old `seebom` instance to the new `bomhort` instance using ClickHouse's `remote()` function. It runs as a Helm post-install/post-upgrade Job.

#### 1. Keep the old deployment running

Do **not** delete the `seebom` namespace yet. The migration Job connects to the old ClickHouse cross-namespace.

#### 2. Create the password Secret in the new namespace

The migration Job needs access to the old ClickHouse password:

```bash
kubectl create namespace bomhort

# Copy the old ClickHouse password into the new namespace
OLD_PW=$(kubectl get secret clickhouse-password -n seebom -o jsonpath='{.data.password}' | base64 -d)
kubectl create secret generic clickhouse-migration-source \
  --from-literal=password="$OLD_PW" \
  -n bomhort
```

#### 3. Add the `cluster` column to the old database

v0.6.0 introduces a `cluster` column (migration 012). The data migration Job uses `SELECT * FROM remote(...)`, which requires matching schemas. Add the column to the source tables first:

```bash
kubectl exec -n seebom chi-seebom-clickhouse-seebom-cluster-0-0-0 -c clickhouse -- \
  clickhouse-client --database=seebom --password="$OLD_PW" --multiquery <<'EOF'
ALTER TABLE sboms ADD COLUMN IF NOT EXISTS cluster LowCardinality(String) DEFAULT '';
ALTER TABLE sbom_packages ADD COLUMN IF NOT EXISTS cluster LowCardinality(String) DEFAULT '';
ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS cluster LowCardinality(String) DEFAULT '';
ALTER TABLE license_compliance ADD COLUMN IF NOT EXISTS cluster LowCardinality(String) DEFAULT '';
ALTER TABLE ingestion_queue ADD COLUMN IF NOT EXISTS cluster LowCardinality(String) DEFAULT '';
ALTER TABLE vex_statements ADD COLUMN IF NOT EXISTS cluster LowCardinality(String) DEFAULT '';
EOF
```

This is safe and non-destructive — existing rows get an empty default value.

#### 4. Deploy with migration enabled

```bash
helm install bomhort oci://ghcr.io/seebom-labs/bomhort/charts/bomhort \
  --version 0.7.0 \
  -n bomhort \
  -f your-values.yaml \
  --set dataMigration.enabled=true \
  --set dataMigration.source.host=chi-seebom-clickhouse-seebom-cluster-0-0.seebom.svc.cluster.local \
  --set dataMigration.source.port=9000 \
  --set dataMigration.source.database=seebom \
  --set dataMigration.source.user=default \
  --set dataMigration.source.passwordSecret.secretName=clickhouse-migration-source \
  --set dataMigration.source.passwordSecret.key=password
```

Or add this to your values file:

```yaml
dataMigration:
  enabled: true
  source:
    host: chi-seebom-clickhouse-seebom-cluster-0-0.seebom.svc.cluster.local
    port: 9000
    database: seebom
    user: default
    passwordSecret:
      secretName: clickhouse-migration-source
      key: password
```

#### 5. Monitor the migration

```bash
kubectl logs -n bomhort job/bomhort-data-migration-1 -f
```

The Job migrates these tables (skipping any that are empty or already populated in the target):
- `sboms`, `sbom_packages`, `vulnerabilities`, `license_compliance`
- `ingestion_queue`, `vex_statements`, `cve_refresh_log`
- `github_license_cache`, `github_repo_metadata`, `registry_license_cache`, `document_store`

Stored originals themselves (the blobs referenced by `document_store`) are not moved by the Job — they stay in their S3 prefix or PVC; make sure the new release points at the same bucket / volume.

The `dashboard_stats_mv` materialized view repopulates automatically.

#### 6. Verify and clean up

```bash
# Verify row counts match
kubectl exec -n bomhort $(kubectl get pod -n bomhort -l app.kubernetes.io/component=api-gateway -o name | head -1) \
  -- wget -qO- http://localhost:8080/api/v1/stats/dashboard

# Once satisfied, disable migration for future upgrades
helm upgrade bomhort oci://ghcr.io/seebom-labs/bomhort/charts/bomhort \
  -n bomhort -f your-values.yaml \
  --set dataMigration.enabled=false

# Delete the old deployment when ready
kubectl delete namespace seebom
```

{{% alert title="Important" color="warning" %}}
The migration Job is **idempotent** — it skips tables that already contain data in the target database. It is safe to re-run, but it will not merge partial data. If you need to re-migrate a specific table, truncate it in the new database first.
{{% /alert %}}

### ArgoCD users

If you manage deployments via ArgoCD, create a new Application resource pointing to the new chart:

```yaml
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: bomhort
  namespace: argocd
spec:
  source:
    repoURL: ghcr.io/seebom-labs/bomhort/charts
    chart: bomhort
    targetRevision: "0.7.0"
    helm:
      values: |
        dataMigration:
          enabled: true
          source:
            host: chi-seebom-clickhouse-seebom-cluster-0-0.seebom.svc.cluster.local
            port: 9000
            database: seebom
            user: default
            passwordSecret:
              secretName: clickhouse-migration-source
              key: password
  destination:
    namespace: bomhort
```

After confirming data integrity, set `dataMigration.enabled: false` and remove the old `seebom` Application. See [Argo CD (GitOps)](#argo-cd) for the Job settings every Argo-managed install needs.

---

## 13. Verifying the Deployment

```bash
kubectl get pods -l app.kubernetes.io/name=bomhort

kubectl exec -it $(kubectl get pod -l app.kubernetes.io/component=api-gateway -o name | head -1) \
  -- wget -qO- http://localhost:8080/api/v1/stats/dashboard
```

---

## Summary

| What | Where | How to Change |
|---|---|---|
| **SBOMs (S3)** | S3-compatible buckets | Configure `s3.buckets` in Helm values |
| **SBOMs (volume)** | PVC via git-sync or populated by you | Push to Git (git-sync re-syncs) or copy into the PVC |
| **SBOMs (push/CI-CD)** | `skipScan` S3 bucket, or PVC | `POST /api/v1/sboms/upload` — see [Option E](#option-e-push-model-uploads-cicd) |
| **VEX files** | Same S3 bucket or directory | Place `*.openvex.json` alongside SBOMs |
| **License Exceptions** | ConfigMap (chart-rendered, or your own via `existingConfigMap`), or a URL / S3 object via `source` | Update the ConfigMap or the remote file → pods reload within `refreshInterval` → stored results [re-checked automatically](/docs/license-exceptions/#retroactive-application) |
| **License Policy** | ConfigMap (chart-rendered, or your own via `existingConfigMap`) | `kubectl edit configmap` (or update your own ConfigMap) → restart API + Workers |
| **Custom Theme** | ConfigMap | `kubectl create configmap` → restart UI |
| **Site Config** | ConfigMap | Helm values `ui.siteConfig.content.*` → restart UI |
| **S3 credentials** | Secret | `--set s3.accessKey=...` or `s3.credentialsSecret` (existing K8s Secret) |
| **API Authentication** | Env vars (Secret recommended) | `AUTH_ENABLED=true` + `SERVICE_TOKEN` and/or `API_KEYS`; off by default |
| **Headless Mode** | Helm value | `ui.enabled: false` — skips UI Deployment/Service/ConfigMaps |
| **Ingress** | Ingress resource | `ingress.enabled: true` + configure hosts/tls in Helm values |
