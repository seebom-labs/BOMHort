# BOMHort – Architecture Blueprint v7

> **Status:** K8s-DEPLOYMENT READY + CVE REFRESH  
> **Date:** 2026-03-12  
> **Author:** AI Architect

## TL;DR

Kubernetes-native SBOM platform as a monorepo. Go backend with four binaries (CronJob Ingestion-Watcher, scalable Parsing-Workers, stateless API-Gateway, background CVE-Refresher). ClickHouse (supported floor: 24.8 LTS, pinned by digest in the chart; CI also tests 24.12, #392) as the analytical database with MergeTree tables and array-based dependency storage. Angular frontend with virtual scrolling, OnPush change detection, full-text search, dark-mode toggle, and custom CSS theming. The SPDX files already exist as 1000+ files in the repository — no external scanner needed. Job coordination via a ClickHouse queue table (no NATS/Redis). **VEX support (OpenVEX)** enables vendor-side vulnerability assessment. **Cross-project search** for CVE impact, license violations, and dependency statistics. **License policy + exceptions** fully externalized as config files (no rebuild needed). **CVE Refresher** incrementally checks all known PURLs against OSV for newly disclosed CVEs — without re-scanning all SBOMs.

The API gateway also exposes the read-only Transparency Exchange API (TEA). It atomically publishes immutable collection and VEX snapshots to the shared original document store and indexes their versions and hashes in ClickHouse; see [TEA storage requirements](content/docs/tea/_index.md#versioning-and-storage).

CycloneDX JSON ingestion also extracts declared cryptographic assets separately
from software packages. The worker stores sanitized asset metadata and a
per-document inspection marker. The read-only document, project and fleet
inventory APIs report conservative quantum classifications without conflating
separate artifacts. A controlled worker backfill checks captured SHA-256 or
conditional source identity before inspecting historical documents; see the
deployment guide for its single-worker requirement and limitations.
Protocol suite indicators resolve algorithm references only within the source
document and retain unknown or ambiguous references; merely seeing classical
and PQC algorithms together does not prove a hybrid construction. Fleet
inventory can filter declared metadata and order results by declared reference
count, which is not a deployment count.
Project history keeps version and ownership groups separate and reports document
inspection coverage; an on-demand agility query aggregates declared suite
references and function/name diversity without asserting runtime agility.
An offline, journaled repair reconciles historical package rows with verified
sources and updates affected license and vulnerability data. Ambiguous cases
are rejected, and an interrupted repair must be resumed before services restart.
Original-document storage remains byte-for-byte and must be protected if CBOMs
contain key material.
The gateway evaluates optional external crypto rules and expiring exceptions
against declared assets at query time; rulesource provides live reload and
last-known-good transport handling, while invalid updates are surfaced.
The project crypto panel shows policy results for its selected, known product
version. The dashboard summarizes declared classifications and the ten most
frequent algorithm primitives; neither is a readiness score.
An independent exact-PURL catalogue identifies crypto libraries in existing
SBOMs; per-document vulnerability counts reuse SBOM-scoped VEX handling.
The grouped library/version view counts distinct projects and documents and
VEX-aware document/PURL findings, without merging the underlying declarations.
Catalogued capability is not evidence of runtime use.
TLS scan imports retain source-reported endpoint probe metadata separately
from document-local asset associations. Negotiated probe values and supported
groups must not be presented as passive runtime observations; key exchange
and authentication are distinct cryptographic roles, not a project readiness
score. Document provenance is producer-reported, not independently verified.

---

## 1. Monorepo Directory Structure

```
bomhort/
├── AGENTS.md
├── .ai/                        # Shared internal AI rules and review procedure
├── CLAUDE.md                   # Claude adapter importing the small AGENTS.md
├── .agents/skills/             # Tool-neutral/Codex review skill entry point
├── .claude/skills/             # Claude review skill adapter
├── .github/copilot-instructions.md # Copilot adapter to the shared root policy
├── .github/instructions/       # Scoped Copilot adapters to shared rules
├── README.md
├── LICENSE
├── Makefile                    # dev, dev-reset, re-ingest, re-scan, ch-shell, etc.
├── .env.example                # All configurable variables documented
├── docker-compose.yml
├── docs/
│   ├── ARCHITECTURE_PLAN.md
│   └── DEPLOYMENT_GUIDE.md
├── backend/
│   ├── Dockerfile                  # Multi-stage, multi-target (5 binaries)
│   ├── .dockerignore
│   ├── go.mod / go.sum
│   ├── cmd/
│   │   ├── ingestion-watcher/main.go   # K8s CronJob
│   │   ├── parsing-worker/main.go      # SBOM + VEX processor
│   │   ├── api-gateway/main.go         # REST API (39 endpoints)
│   │   ├── cve-refresher/main.go       # Background CVE Refresh CronJob
│   │   └── mcp-server/                 # Read-only MCP tool surface (#399)
│   │       ├── main.go                 #   transports: stdio (default) | http
│   │       ├── tools.go                #   the seven read-only tools
│   │       └── http.go                 #   bearer + Origin allow-list guard
│   ├── internal/
│   │   ├── spdx/              # SPDX JSON streaming parser
│   │   ├── cyclonedx/         # CycloneDX JSON parser
│   │   ├── sbom/              # Multi-format dispatch layer (auto-detect + route)
│   │   ├── protobomparser/    # Protobom-based parser (opt-in, all formats)
│   │   ├── vex/               # OpenVEX parser (with URL normalization)
│   │   ├── clickhouse/
│   │   │   ├── client.go      # Connection + hash dedup
│   │   │   ├── queue.go       # ClickHouse queue (job_type: sbom|vex|license_recheck)
│   │   │   ├── insert.go      # Batch INSERTs (SBOM, Packages, Vulns, Licenses, VEX)
│   │   │   ├── queries.go     # Dashboard, SBOM list, vuln list, license, VEX, deps
│   │   │   ├── queries_projects.go # Project listing (depth-aware key derivation)
│   │   │   ├── queries_project_groups.go # Parent grouping: per-project signals, grouped listing
│   │   │   ├── queries_search.go  # SBOM detail, CVE impact, license violations, dep stats
│   │   │   ├── queries_refresh.go # CVE Refresh: PURL dedup, reverse-lookup, refresh log
│   │   │   ├── queries_exploit.go # Public exploit code: snapshot write, per-finding lookup, ?exploit filter
│   │   │   ├── queries_epss.go    # EPSS scores: day write and prune, per-finding lookup, ?sort=epss_score
│   │   │   ├── queries_github_cache.go # GitHub license cache read/write
│   │   │   └── queries_license_recheck.go # Stored compliance rows + latest recheck job
│   │   ├── github/            # GitHub API client for license resolution (PURL→license)
│   │   ├── npm/ nuget/ depsdev/ packagist/ pypi/ # Registry license resolvers (see docs: License Resolution)
│   │   ├── osv/               # OSV API client (rate-limited, exponential backoff retry)
│   │   ├── osvutil/           # Shared OSV helpers (severity, fixed version, affected versions)
│   │   ├── advisory/          # OSV-format advisory feeds (ADVISORY_SOURCES): sync, apk/dpkg/rpm version order, feed-first matching; strict local evaluation (local.go)
│   │   ├── osvsnapshot/       # OSV_MODE=local: export sync + validation, immutable snapshots, local provider, S3 publish/pull
│   │   ├── exploit/           # Public exploit-code indexes (Nuclei, Metasploit, Exploit-DB): fetch, parse, snapshot sync
│   │   ├── epss/              # FIRST EPSS daily feed: parse the gzip CSV, store one day, keep 30
│   │   ├── s3/                # S3-compatible bucket client (AWS S3, MinIO, GCS)
│   │   ├── license/           # License compliance + externalized policy + exceptions (+ Reevaluate)
│   │   ├── rulesource/        # Rules documents from file / https / s3, polled with last-known-good
│   │   ├── projectgroup/      # Parent (product) resolution: mapping file, explicit, tag, owner signals
│   │   ├── repo/              # Filesystem scanner (SBOM + VEX, SHA256)
│   │   └── config/            # Environment-based configuration
│   └── pkg/
│       ├── models/            # SBOM, VEXStatement, Vulnerability, License, IngestionJob
│       └── dto/               # API DTOs
├── ui/
│   ├── Dockerfile             # Angular build → Nginx
│   ├── nginx.conf             # SPA routing + API proxy
│   └── src/
│       ├── index.html             # Optionally loads custom-theme.css
│       ├── styles.scss            # CSS Custom Properties (60+ variables, light + dark)
│       ├── assets/
│       │   └── custom-theme.example.css   # Template for custom branding
│       └── app/
│           ├── app.ts                 # Navbar + dark-mode toggle
│           ├── app.routes.ts          # 14 lazy-loaded routes
│           ├── core/                  # ApiService, models, HTTP interceptor
│           ├── shared/charts/         # DonutChart, HorizontalBarChart (themeable)
│           └── features/
│               ├── archived-packages/  # Archived GitHub repos (dependency health)
│               ├── dashboard/          # Stats + donut charts + bar charts + VEX counts
│               ├── sbom-explorer/      # SBOM list + detail (vulns/licenses/deps tabs)
│               ├── vulnerability/      # Vuln list with VEX status badges + filter
│               ├── search/
│               │   ├── cve-impact.component.ts          # CVE → affected projects
│               │   ├── license-violations.component.ts  # Projects with license issues
│               │   ├── dependency-stats.component.ts    # Top dependencies cross-project
│               │   ├── version-skew.component.ts        # Packages with inconsistent versions
│               │   ├── package-search.component.ts      # Fuzzy package name search
│               │   └── package-detail.component.ts      # All projects using a specific package
│               ├── license-compliance/ # License overview
│               └── vex/                # VEX statements (with empty state)
├── db/
│   └── migrations/            # 001-012 SQL migrations
├── sboms/                     # Config files + example SBOMs/VEX
│   ├── license-policy.json        # Permissive/copyleft classification
│   ├── license-exceptions.json    # Organization-managed exceptions; empty by default
│   ├── _example.spdx.json
│   ├── _example.openvex.json
│   ├── golang-common.openvex.json
│   └── otel-protobuf.openvex.json
└── deploy/
    └── helm/bomhort/           # 19 Helm templates
        ├── configmap.yaml
        ├── configmap-license-exceptions.yaml
        ├── configmap-license-policy.yaml
        ├── configmap-migrations.yaml
        ├── configmap-nginx.yaml
        ├── configmap-ui-config.yaml
        ├── secret.yaml
        ├── deployment-api-gateway.yaml
        ├── deployment-parsing-worker.yaml  # git-sync initContainer
        ├── deployment-mcp-server.yaml      # Optional MCP server (#399), off by default
        ├── deployment-ui.yaml              # Optional custom-theme + ui-config volumes
        ├── cronjob-ingestion-watcher.yaml  # git-sync initContainer
        ├── cronjob-cve-refresher.yaml      # Daily CVE refresh (configurable)
        ├── job-migrate.yaml                # DB migration job, named after a hash of its migrations (re-runs when they change)
        ├── validate-removed-values.yaml    # Fails the render on removed values (seedJob, #391)
        ├── _sbom-source.tpl                # sbom-data volume modes: git-sync emptyDir, PVC, or none (#590)
        ├── pvc-sbom-data.yaml              # PVC for SBOM storage (not with git-sync or sbomSource.enabled=false)
        ├── service-api-gateway.yaml
        ├── service-mcp-server.yaml         # Only rendered for mcp.transport=http
        ├── service-ui.yaml
        └── clickhouse-installation.yaml
```

## 2. Data Flow

```
┌─────────────────────────────────────────────────────────┐
│                    SBOM Sources                          │
│                                                          │
│  S3 (default):                                           │
│    s3://my-org-sboms/k3s-io/...spdx.json       │
│    s3://platform-sboms/k3s-io/...spdx.json          │
│    (multiple buckets, streamed with pagination)          │
│                                                          │
│  Local (alternative):                                    │
│    sboms/*.spdx.json + *.openvex.json                   │
└──────────────────────┬──────────────────────────────────┘
       │ S3 ListObjects (streamed) + filepath.Walk (local)
       │ SHA256 hashing + file-type detection (sbom|vex)
       │ Accepts any .json file (format auto-detected at parse time)
       │ Configurable ignore prefix (SBOM_IGNORE_PREFIX, default "_")
       ▼
Ingestion Watcher (CronJob)
       │ Hash dedup (one KnownHashes query per run, checked in memory) → batch INSERT INTO ingestion_queue (500/batch)
       │ SBOM_LIMIT applies to SBOMs only – VEX files are always included
       │ SourceFile = relative path (local) or s3://bucket/key (S3)
       ▼
ClickHouse: ingestion_queue (status='pending')
       │ SELECT + Claim (status='processing')
       ▼
Parsing Workers (N replicas)
       ├── Local files: os.Open(filepath.Join(sbomDir, sourceFile))
       ├── S3 files:    s3.GetObject(bucket, key) → io.ReadCloser
       ├── job_type=sbom: go-json → OSV Batch (rate-limited) → License Check → Batch INSERT
       │                 → VEX rescue: re-resolve unscoped statements against the new SBOM
       ├── job_type=vex:  OpenVEX Parse (URL normalization) → resolve product @id to SBOM
       │                  (scoped; unresolvable → unscoped, product_ref persisted for rescue)
       │                  → INSERT vex_statements
       └── job_type=license_recheck: re-evaluate stored license_compliance rows against
                          the current exceptions → INSERT only the changed rows
       ▼
ClickHouse: sboms, sbom_packages, vulnerabilities, license_compliance, vex_statements
       │
       │         ┌──────────────────────────────────┐
       │         │ CVE Refresher (CronJob, daily)   │
       │         │  1. SELECT DISTINCT PURLs (~20k) │
       │         │  2. OSV BatchQuery (1000/chunk)   │
       │         │  3. Dedup vs existing vulns       │
       │         │  4. Reverse-lookup PURL→SBOMs     │
       │         │  5. INSERT new vulns + log        │
       │         └──────────────────────────────────┘
       │
       ├── Dashboard:      Aggregated stats + VEX effective/suppressed + CVE refresh status
       ├── SBOM Detail:    Vulns + licenses (with package list) + dependencies per project
       ├── SBOM Explorer:  Full-text search across project name/file path/version
       ├── CVE Impact:     has(package_purls, ?) → all affected projects
       ├── Violations:     sumIf(copyleft|unapproved|unknown) − exceptions (from config file)
       └── Dep Stats:      ARRAY JOIN + count(DISTINCT sbom_id) cross-project
       ▼
API Gateway (REST) → 37 Endpoints
       │ HTTP/JSON + CORS + security headers + rate limit + optional auth (Bearer/X-Service-Token, X-API-Key)
       │ per-query ClickHouse limits (max_execution_time / max_memory_usage / max_threads), gateway only (#344-I)
       ▼
Angular UI (14 lazy-loaded routes, virtual scrolling, OnPush, dark mode)
       │ Custom CSS theme mountable without Angular rebuild
```

### Document name fallback

All three parser adapters use `internal/sbomname` to resolve empty or temporary
document names before returning metadata to the worker. Meaningful existing names
are preserved verbatim. For SPDX JSON (including the built-in in-toto path), the
fallback uses exactly one explicitly described package from `documentDescribes`,
document-originating `DESCRIBES`, or inverse `DESCRIBED_BY`, and appends its known
version. Duplicate references are deduplicated; multiple, dangling, or duplicate
package IDs do not cause an arbitrary dependency to be selected. Both parser
backends inspect the same source metadata rather than relying on inferred graph roots.

CycloneDX uses its metadata component, retaining the serial-number fallback.
If there is no usable unambiguous root, use the S3 object key or local/HTTP basename
without the SBOM JSON suffix, finally `Unnamed SBOM`. The extra JSON metadata pass
is limited to unusable names; already parsed XML can fall back to its source label.
Quoted, bounded logs record the original and resolved names. Raw source documents,
source URIs, checksums, SBOM IDs, package arrays, and schemas are not changed.

The resolved value is stored in the existing `document_name` column, not computed
only by the UI. Existing rows therefore require re-processing; a watcher run alone
does not bypass deduplication. Project-scoped license rules use this exact resolved
name, including its version, without implicit aliases for the old `tmp.*` value.
S3 project grouping continues to use the source path. See the
[producer-facing fix report](reports/2026-09-08-temporary-sbom-document-names.md).

## 3. API Endpoints (29)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/healthz` | Health check |
| GET | `/livez` | Liveness probe (always 200 if process alive) |
| GET | `/readyz` | Readiness probe (checks ClickHouse connectivity) |
| POST | `/api/v1/sboms/upload` | Push-model SBOM/VEX ingestion for CI/CD. Requires `AUTH_ENABLED=true` (self-enforced). Stages to a `skipScan` S3 bucket or `SBOM_DIR/pushed/` (the latter only when `SBOM_DIR` is shared with the workers, never with `SBOM_DIR_DISABLED=true`), then enqueues a normal ingestion job |
| GET | `/api/v1/stats/dashboard` | Dashboard statistics (incl. VEX effective/suppressed, license breakdown) |
| GET | `/api/v1/stats/dependencies?limit=N` | Top-N dependencies cross-project with vuln count |
| GET | `/api/v1/stats/version-skew?page=&page_size=&search=` | Packages with inconsistent versions across projects (paginated, searchable) |
| GET | `/api/v1/sboms?page=&page_size=&search=&digest=&image=` | Paginated SBOM list with package/vuln counts and optional image identity filters |
| GET | `/api/v1/images` | Image reference/digest inventory with counts, worst severity, and first/last seen |
| GET/HEAD | `/api/v1/images/{digest}` | SBOMs and ownership tuples for one immutable image digest |
| GET | `/api/v1/sboms/{id}/detail` | SBOM detail with severity breakdown |
| GET | `/api/v1/sboms/{id}/vulnerabilities` | All vulns for an SBOM with VEX status |
| GET | `/api/v1/sboms/{id}/licenses` | License breakdown per SBOM (with package list per license) |
| GET | `/api/v1/sboms/{id}/dependencies` | Dependency tree as array reconstruction |
| GET | `/api/v1/vulnerabilities?page=&page_size=&cluster=&namespace=&project=&parent=&tag=` | Paginated vuln list (every finding, VEX status attached); comma-separated ownership filters, OR within, AND across (#459) |
| GET | `/api/v1/vulnerabilities/{id}/affected-projects` | All projects affected by a CVE (direct + transitive) |
| GET | `/api/v1/reports/vulnerabilities?format=csv&scope=` | CSV export of the vulnerability listing, streamed (#266) |
| GET | `/api/v1/licenses/compliance` | Aggregated license overview |
| GET | `/api/v1/licenses/sources` | License provenance breakdown (source / unresolved reason per package) |
| GET | `/api/v1/projects?page=&page_size=&search=` | Grouped project listing (derived from S3 path or document_name) |
| GET | `/api/v1/projects?group_by=parent` | Projects grouped under their resolved parent (`internal/projectgroup`: mapping file `PROJECT_GROUPS_FILE`, explicit bucket/path/upload `parent`, tag, then repository owner, document name, purl namespace, supplier — ambiguous owners group nothing) |
| GET | `/api/v1/projects/license-compliance` | Projects with copyleft/unapproved/unknown licenses (filtered by exceptions); `?summary=true` returns counts instead of package lists, read in batches |
| GET | `/api/v1/license-exceptions` | Active license exceptions (read-only, from config file) |
| GET | `/api/v1/license-policy` | Active license classification (permissive/copyleft lists) |
| GET | `/api/v1/vex/statements?page=&page_size=` | Paginated VEX statements with matched affected_sboms |
| GET | `/api/v1/packages/archived` | Packages using archived GitHub repos (no longer maintained); `?sbom_id=` scopes to one document |
| GET | `/api/v1/packages/archived/repos` | Same findings grouped by repository, paginated over repos (what the UI page renders) |
| GET | `/api/v1/packages/search?q=&page=&page_size=` | Fuzzy package name search across all SBOMs (ILIKE, paginated) |
| GET | `/api/v1/packages/detail?name=&page=&page_size=` | All projects using a specific package (paginated) |
| GET | `/api/v1/search?q=&limit=` | Global faceted search across packages, projects, vulnerabilities, licenses |
| GET | `/api/v1/clusters` | List all clusters with summary stats (SBOM count, packages, vulns) |
| GET | `/api/v1/clusters/{name}/stats` | Per-cluster dashboard statistics |
| GET | `/api/v1/clusters/{name}/sboms?page=&page_size=` | Paginated SBOM list for a specific cluster |
| GET | `/api/v1/clusters/{name}/vulnerabilities` | Vuln list pinned to one cluster (#459) |
| GET | `/api/v1/namespaces?cluster=` | List all namespaces with summary stats (optionally scoped to one cluster) |
| GET | `/api/v1/namespaces/{name}/stats?cluster=` | Per-namespace dashboard statistics (+ clusters the namespace spans) |
| GET | `/api/v1/namespaces/{name}/sboms?cluster=&page=&page_size=` | Paginated SBOM list for a specific namespace |
| GET | `/api/v1/namespaces/{name}/vulnerabilities?cluster=` | Vuln list pinned to one namespace (#459) |
| GET | `/api/v1/fleet` | Full `cluster → namespace → project` tree in one response (drives the UI Fleet view) |

## 4. ClickHouse Schema (15 Migrations)

### Ownership Columns

Every core table carries three orthogonal, low-cardinality ownership
dimensions. All are `LowCardinality(String) DEFAULT ''`, all are regular
columns — **none is in `ORDER BY`**, because MergeTree cannot alter a sort
key in place and a full rebuild is not worth it for filter dimensions at
these cardinalities. Filtering is by `WHERE`.

| Column | Migration | Question it answers | Example | Cardinality |
|--------|-----------|---------------------|---------|-------------|
| `cluster` | `012` (#131) | Where is it deployed? | `prod-eu` | 1–50 |
| `namespace` | `015` (#138) | Which tenant/team boundary inside the cluster? | `payments` | 10–500 |
| `project` | `015` (#57) | What is it / who owns it? | `payment-service` | 50–5000 |

Tables covered: `sboms`, `sbom_packages`, `vulnerabilities`,
`license_compliance`, `ingestion_queue`, `vex_statements`, `document_store`.

**How values get there.** The ingestion watcher resolves all three once per
object and stamps them onto the `ingestion_queue` row; the parsing worker
copies them from the job onto every data row it writes. Because the queue
is append-only (status changes are new rows), all five queue writers share
a single column list — a dimension dropped on claim/complete would
resurface as empty data.

Resolution order, highest priority first:

1. **Per-object upload params** — `?cluster=`, `?namespace=`, `?project=` on
   `POST /api/v1/sboms/upload`. The server cannot infer ownership from an
   uploaded body, so the pusher states it.
2. **Per-bucket config** — `cluster`/`namespace`/`project` in an `s3.buckets`
   entry, for the bucket-per-team case.
3. **Instance defaults** — `CLUSTER_NAME` / `NAMESPACE` / `PROJECT`.
4. **Path derivation** — `INGEST_PATH_LAYOUT` (see below). Fills *only* what
   the levels above left empty: explicit configuration always wins, because
   silently overriding a named value from directory structure would be
   impossible to debug.

**Cluster scanners.** BOMHort does not discover pod images itself; a scanner
inside each cluster lists running pods, generates one SBOM per image digest
with an existing generator (syft, trivy) and pushes it through level 1. A
reference scanner is planned in the monorepo. Its contract is the conformance
list on the *Scanning a Cluster* docs page
(`docs/content/docs/scanning-a-cluster/_index.md`). That list is asserted
against `uploadHandler` by `TestDocsScannerConformanceInSync`
(`cmd/api-gateway/scanner_conformance_test.go`), so a parameter added to the
upload without a conformance row, or a *planned* one that starts being read,
fails `go test`.

### Dependency Depth (`internal/depgraph`, migration `025`)

Whether a vulnerable or copyleft package is something a project pulls in
directly or something buried five levels down changes who has to act, so
every package stores its **shortest distance from the SBOM root**:
`sbom_packages.package_depths Array(UInt16)` (parallel to `package_names`)
and the denormalised `vulnerabilities.dependency_depth UInt16`.

- Computed **once at parse time** by `depgraph.Compute` (BFS over the
  relationship arrays): roots are the SPDX `DESCRIBES` targets, protobom
  root elements, or — for CycloneDX, where the product lives outside the
  component array in `metadata.component` — its `dependsOn` targets are
  seeded at depth 1. Forward edges: `DEPENDS_ON`, `CONTAINS`,
  `*_DEPENDENCY`, `STATIC_LINK`/`DYNAMIC_LINK`; backward: `DEPENDENCY_OF`,
  `*_DEPENDENCY_OF`, `CONTAINED_BY`, `PREREQUISITE_FOR`.
- Without a declared root the single in-degree-0 package is used; several
  candidates or a flat list yield `65535` (unknown) for every package. The
  sentinel is the max value so `min()` aggregations across SBOMs naturally
  prefer a known depth and `BETWEEN 2 AND 65534` means transitive.
- Vocabulary exposed by the API as `dependency_scope`: `root` (0),
  `direct` (1), `transitive` (≥ 2), `unknown`. Vulnerability endpoints
  accept `?scope=`; license breakdowns carry `package_scopes`. The former
  "root = index 0" heuristic in `QueryAffectedProjectsByCVE` is gone —
  `is_direct` is now derived from the stored depth.
- Rows ingested before the migration are `unknown` until `make re-scan`.

### Deferred Jobs on GitHub Rate Limit (migration `026`)

The GitHub license resolver used to sleep inside the worker for up to an hour
when the API rate limit was hit, and then record `""` as the answer — which
was cached as a negative, so the registry resolvers answered instead. deps.dev
derives licenses from the files a module ships, which turned
`google/licenseclassifier/v2` (Apache-2.0, bundles the SPDX corpus) into
148 licenses `AND`-ed together on a public instance.

Now a rate limit (`429`, or `403` with `X-RateLimit-Remaining: 0` /
`Retry-After`) is an **error, not a result**:

- `github.Resolver` returns `ErrRateLimited`, records the reset time from
  `X-RateLimit-Reset` (fallback `Retry-After`, then one hour), never sleeps,
  caches nothing, and short-circuits further lookups until the reset.
- `resolvePackageLicenses` aborts before any registry resolver runs, so a
  lower-precedence resolver can never answer for GitHub.
- The worker calls `DeferJob`: a new `pending` row with
  `retry_after = reset time` and the reason in `error_message`. `ClaimJobs`
  filters `argMax(retry_after, created_at) <= now()`, so the job is invisible
  until then and claimed again automatically. Other jobs keep flowing.

Decision log: license-resolution docs, D15. Tests:
`internal/github/ratelimit_test.go`,
`cmd/parsing-worker/license_provenance_test.go`,
`internal/clickhouse/queue_defer_integration_test.go` (live).

### Queue state and retries (#482, #487)

`ingestion_queue` is append-only and `ORDER BY (status, created_at, job_id)`,
so a job's older status rows never collapse under `FINAL`. Every reader that
asks "what state is this job in" goes through one subquery (`latestJobs` in
`queue.go`: `argMax(<col>, created_at) … GROUP BY job_id`) — `ClaimJobs`,
`HashExists`, `KnownHashes`, `RequeueStaleJobs`. Consequences:

- **A failed job's file is picked up again.** The watcher loads the set of
  hashes whose *latest* status is not `failed` once per run (`KnownHashes`,
  ~10 ms for 20k jobs) and checks the scan against it in memory — one query
  instead of one per file. A job marked `failed` drops out of the set, so
  the next scan enqueues the file as a new job.
- **The `sboms` row is the commit marker.** `processSBOMJob` writes
  `sbom_packages` → `vulnerabilities` → `license_compliance` → `sboms`. The
  `SBOMExists` guard skips a retry only when the previous run got all the
  way through; a run that died in between is redone, and its partial child
  rows are superseded by key (`ReplacingMergeTree` on `sbom_id`).
- **Shutdown defers, it does not fail.** When `ctx` is cancelled mid-job
  (rolling restart), the worker calls `DeferJob(now, "shutdown")` instead of
  `FailJob`; the next worker redoes the job from the start.
- **Dead workers are swept.** Every worker runs `RequeueStaleJobs(1h)` on
  start and hourly: a claim that has been `processing` longer than that is
  returned to `pending`. Nothing legitimately runs that long.

Tests: `internal/clickhouse/queue_retry_integration_test.go` (live).

### Claim ordering and exclusive claims (#446, #483)

`created_at` is the ReplacingMergeTree version and the `argMax` key, so it
decides which row is a job's current state. Two rules keep it honest:

- **One clock, strictly increasing.** `created_at` is `DateTime64(3)`
  (migration `028`, a table rebuild: the version column of a
  ReplacingMergeTree cannot be re-typed with `ALTER`). Every transition is
  written on the ClickHouse clock and at least 1 ms after the job's previous
  row (`nextVersion` in `queue.go`; `IngestionJob.Version` carries the
  previous row's time). A worker with a fast clock can therefore not write a
  claim that outranks its own completion, and two transitions never tie.
- **Claims are serialised.** `ClaimJobs` runs under `claimlock.Locker`. On
  Kubernetes that is a Lease (`bomhort-ingestion-queue-claims`, client-go
  leader election, 15 s/10 s/2 s, RBAC in `claim-lock-rbac.yaml`,
  `POD_NAMESPACE` from the downward API); outside Kubernetes an in-process
  mutex, which is why Compose runs one worker (`WORKER_REPLICAS=1`). A claim
  whose critical section outlived `maxHold` (5 s) or lost the Lease is
  discarded (`ErrLeaseLost`); the rows it already wrote are `processing`
  under this worker's id, and the worker's next `ClaimJobs` requeues its own
  leftover claims before claiming again, so they do not wait for the hourly
  sweep. After the insert, `ownClaimedJobIDs` re-reads the latest state and
  returns only jobs this worker still owns.

Tests: `internal/claimlock/lock_test.go` (fake clientset),
`internal/clickhouse/queue_claim_integration_test.go` (live: concurrent
claims, superseded claim, clock skew, abandoned claims).

### Ingestion Path Layout (`internal/ingestpath`)

Teams already organise buckets hierarchically. Rather than guessing that
structure — which silently mislabels an entire fleet when the guess is
wrong — the layout is declared explicitly and is **off by default**:

```
INGEST_PATH_LAYOUT="cluster/namespace/project"

prod-eu/payments/payment-service/app.spdx.json
  -> cluster=prod-eu  namespace=payments  project=payment-service
```

Segments map positionally onto the leading path segments, relative to the
ingestion root (`SBOM_DIR`, or a bucket's configured `prefix`, which is
stripped first — otherwise a bucket with prefix `k3s-io/` would label
everything `cluster=k3s-io`). The filename is never consumed.

Valid segments are `cluster`, `namespace`, `project`, and `_` to skip a
level that carries no meaning (`cluster/_/project`). Derivation is
deliberately tolerant at the edges — a path shallower than the layout fills
what it can, a deeper one matches from the left — so one oddly-placed file
cannot fail an ingestion run. A *malformed layout*, by contrast, fails at
startup: accepting it would ingest the whole fleet unlabelled, which
`DEFAULT ''` makes indistinguishable from "genuinely unassigned" and only
a full re-ingest would fix.

Per-bucket override: `pathLayout` in an `s3.buckets` entry, for fleets where
one bucket is nested and another flat.


| Table | Engine | ORDER BY | Purpose |
|-------|--------|----------|---------|
| `sboms` | ReplacingMergeTree | (sbom_id) | SBOM metadata, including optional source `origin` |
| `sbom_packages` | MergeTree | (sbom_id) | Parallel arrays (names, PURLs, licenses, relationships) |

> **Package Name Sanitization:** Go SBOM generators (e.g. `bom` by kubernetes-sigs) frequently capture temporary build directories as package names during CI/CD builds (e.g. `tmp.ej9m9OiO2V`). These Go artifacts are cleaned up in two places:
> 1. **SPDX Parser** (`internal/spdx/parser.go`): `cleanPackageName()` detects `tmp.<alphanumeric 6+>` patterns via regex and replaces them with the PURL-based name (e.g. `github.com/cncf/xds/go`) or the SPDX ID as a fallback.
> 2. **License Checker** (`internal/license/checker.go`): As a second safety net, packages with temp names are completely excluded from compliance analysis — they appear in neither `non_compliant_packages` nor `exempted_packages`.

| `vulnerabilities` | MergeTree | (sbom_id, purl, vuln_id) | OSV results; `cluster`/`namespace`/`project` are copied from the SBOM by both writers (parsing worker and `cve-refresher`, #480) so scoped views see CVEs disclosed after ingest |
| `license_compliance` | SummingMergeTree | (sbom_id, license_id) | License compliance per SBOM (+exempted_packages, exemption_reason) |
| `ingestion_queue` | ReplacingMergeTree | (job_id) | Job queue (job_type: sbom/vex/license_recheck; a recheck's `sha256_hash` is the digest of the exceptions it applies); `origin` carries optional SBOM provenance; `retry_after` (migration `026`) parks a job until a time, e.g. a GitHub rate-limit reset |
| `dashboard_stats_mv` | SummingMergeTree (MV) | (stat_date) | Pre-aggregated daily stats |
| `vex_statements` | ReplacingMergeTree | (vuln_id, product_purl, vex_id) | OpenVEX statements |
| `cve_refresh_log` | MergeTree | (started_at, refresh_id) | CVE refresh run history (timestamp, results, status) |
| `exploit_refs` | ReplacingMergeTree(last_seen) | (source, cve_id, ref) | Public exploit code per CVE (migration `033`): Nuclei templates, Metasploit modules, Exploit-DB entries. Reference data keyed by CVE, no ownership columns; each source is a snapshot (rows of its newest `last_seen` are current) |
| `epss_scores` | ReplacingMergeTree, partitioned by day | (score_date, cve_id) | EPSS score and percentile per CVE and day (migration `044`, #64) with the EPSS `model_version`. Reference data keyed by CVE, no ownership columns; readers use the newest day, the refresher keeps 30 |
| `epss_sync_status` | ReplacingMergeTree(last_attempt_at) | (source, status) | Newest EPSS sync attempt per outcome (`loaded`, `unchanged`, `failed`, `skipped`) with its error (migration `044`); `GET /api/v1/epss/status` reads it |
| `github_license_cache` | ReplacingMergeTree | (repo) | Cache for resolved GitHub licenses (avoids API redundancy) |
| `github_repo_metadata` | ReplacingMergeTree | (repo) | GitHub repo metadata (archived, fork, stars, pushed_at) for dependency health |
| `registry_license_cache` | ReplacingMergeTree | (registry, package) | Cache for npm/NuGet/deps.dev/Packagist/PyPI resolved licenses; negatives stored as `!<reason>` |
| `document_store` | ReplacingMergeTree | (sbom_id) | Reference + sha256 of the captured original SBOM bytes (#256); bytes live in the blob store |
| `data_migrations` | ReplacingMergeTree | (name) | Marker rows of completed one-off data backfills (migration `027`, #480): a backfill's `INSERT … SELECT` is guarded by its own marker, so the migration directory stays re-runnable without re-scanning the big tables |

Image identity (#457) is stored on `sboms` as `image_ref` / `image_digest`;
the digest is copied to `sbom_packages` and `vulnerabilities` for filtering
and joins. A bloom-filter skip index supports digest lookups. Image uploads
can opt into digest-based deduplication with `DEDUP_BY_IMAGE_DIGEST=true`.
SBOM provenance is stored separately as `origin` (`cluster-scan`, `ci`,
`registry`, `vendor`, or `manual`); it follows the queue job and is part of the
cloned image identity, so separate sources remain distinguishable.

### Key Queries for Search Features

**CVE Impact:** `has(package_purls, ?)` uses ClickHouse's native array search to find PURLs across all SBOMs. Direct/transitive is determined via `rel_source_indices[0]` (root package).

**License Violations:** `sumIf(package_count, category = 'copyleft')` + `groupArrayArrayIf(non_compliant_packages, ...)` aggregates per SBOM. Exceptions are filtered at query time (no re-ingest needed).

**Dependency Stats:** `ARRAY JOIN package_names, package_purls, package_versions` expands the parallel arrays, then `count(DISTINCT sbom_id)` for cross-project counting.

**Package Search:** `dep_name ILIKE ?` with `ARRAY JOIN` for fuzzy matching. Search results include project count, versions, and a preview of 5 projects. Detail endpoint returns all projects paginated via `GROUP BY project_key ORDER BY project_key LIMIT ? OFFSET ?`.

**Project Key Derivation:** Used consistently across all project-grouped queries. For S3 sources: path depth detection (5+ segments = org/project like `k3s-io/helm-controller`, 4 segments = project only like `aeraki-mesh`). Fallback for non-S3: extract project name from SBOM `document_name` field (text before ` - ` separator). Final fallback: full `source_file` path.

## 5. VEX Architecture

**Format:** OpenVEX (JSON, Spec v0.2.0)  
**File Detection:** `*.openvex.json` or `*.vex.json`  
**Storage:** `vex_statements` table (ReplacingMergeTree), ORDER BY `(vuln_id, product_purl, vex_id)`  
**Statuses:** `not_affected`, `affected`, `fixed`, `under_investigation`  
**Justifications:** `component_not_present`, `vulnerable_code_not_present`, `inline_mitigations_already_exist`, etc.  
**URL Normalization:** VEX vulnerability `@id` URLs are reduced to plain IDs (e.g. `https://pkg.go.dev/vuln/GO-2025-4188` → `GO-2025-4188`).  
**SBOM_LIMIT:** VEX files are never truncated by SBOM_LIMIT — always fully processed.

**Dashboard Integration:**
- `effective_vulnerabilities = total_vulnerabilities - suppressed_by_vex`
- `suppressed_by_vex` = COUNT(DISTINCT vulns with VEX status=not_affected)

**API Filtering:**
- `GET /api/v1/vulnerabilities` — returns every finding; the VEX status is attached per row for display, findings are never hidden
- Vulnerability rows carry a `vex_status` field via LEFT JOIN
- VEX statements API returns `affected_sboms` array with matched SBOMs

## 6. OSV Integration

**Endpoint:** `POST https://api.osv.dev/v1/querybatch`  
**Batch Limit:** 1000 PURLs per request (chunked)  
**Rate Limiting:** Token bucket (10 req/s, burst 5) — shared globally per worker process  
**Retry:** Exponential backoff on HTTP 429/503 (up to 5 retries, 500ms → 30s)  
**Skip Mode:** `SKIP_OSV=true` for fast initial ingestion (licenses only), then `make re-scan` with `SKIP_OSV=false`

### 6a. Advisory Feeds (`internal/advisory`, migration `029`)

**Problem:** osv.dev matches distro packages (`pkg:apk`, `pkg:deb`, `pkg:rpm`) against the *upstream* range of a CVE, so a fix the distro backported into `-r4` / `+deb12u1` / `.el9_2` still reads as vulnerable; vendor feeds that publish OSV records on their own hosts (with per-component status and file location) never reach BOMHort.

**Solution:** `ADVISORY_SOURCES` adds OSV-format feeds (`name|index[|purl-prefix…]`; index on `https://`, `s3://` or `file://`). OSV stays the only data model.

- **Sync** (`advisory.Sync`, cve-refresher step 0): reads each index (`[{id, modified}]`), fetches only records new or modified since the stored version, stores them in `advisory_records` (`ReplacingMergeTree(synced_at)`, `ORDER BY (source, id)`, `package_keys` = `type/namespace/name` for lookup). A failing feed keeps its last records. Ids the index no longer lists get a tombstone row (empty `record_json` and `package_keys`), which wins over the live row and is skipped by lookups and version reads; an empty index while records are stored is an error, not a mass withdrawal.
- **Reconcile** (`Matcher.Reconcile`, cve-refresher step 1b): stored findings under the authoritative prefixes are re-evaluated against today's records. `fixed` removes the finding from every SBOM (`ALTER TABLE vulnerabilities DELETE … SETTINGS mutations_sync = 1`, the VEX rescue pattern); `not_affected` writes the feed's VEX statement per SBOM. Closing only — status changes on open findings wait for the lifecycle work.
- **Match** (`advisory.Matcher`, parsing worker and cve-refresher): for every PURL, records of its package are evaluated with the package's own version order (apk, dpkg, rpm; SemVer for `SEMVER` ranges; anything else is skipped, never guessed). A feed authoritative for the PURL's prefix decides every flaw it has a record of (identity = id ∪ aliases ∪ related): in range → one finding attributed to the feed (built on osv.dev's entry when it has the flaw), past the fix → osv.dev's upstream match is dropped, `not_affected` → finding plus a feed-authored VEX statement (deterministic `vex_id`), so the existing suppression joins apply unchanged. Feeds without prefixes only add open findings.
- **Columns:** `vulnerabilities.advisory_source` (`DEFAULT 'osv'`), `advisory_status`, `component_location` (JSON); API fields `advisory_source`, `advisory_status`, `advisory_components`.
- **OSV alias deduplication (#936):** `osvutil.Deduplicate` folds osv.dev hits per full PURL by overlapping IDs/aliases (including transitive groups). The highest-severity record supplies metadata, with CVSS, summary and ID tie-breakers; a missing summary, affected data/fix and CWE ids are filled from group members without concatenating duplicate affected ranges. All other IDs remain aliases for VEX/search/KEV. `related` and `upstream` alone do not equate OSV hits. Worker and refresher share this rule; the refresher checks stored primary IDs, while advisory-feed matching also checks stored aliases. If a stored alias cannot be revalidated, the refresher skips the related new candidate rather than risking a duplicate. Historical rows are not rewritten or deleted: a newer primary ID can be added alongside an older alias row, and a full re-scan is needed to clean such legacy duplicates.
- **Ordering:** feed lookups happen after osv.dev hydration and before the insert; a failed lookup fails the job (retried) instead of storing upstream matches the feed may have closed. Feed-only findings borrow severity from osv.dev's record of the related CVE/GHSA (`advisory.Enrich`).

Operator documentation: `docs/content/docs/advisory-feeds/_index.md`.

### 6b. Local OSV Evaluation (`internal/osvsnapshot`, #547)

**Problem:** `querybatch` sends every PURL with its exact version to api.osv.dev, at ingest and daily. Some organisations cannot disclose that inventory.

**Solution:** `OSV_MODE=local` evaluates against a snapshot of OSV's `{ecosystem}/all.zip` exports. No new service, no persistent watcher and no ClickHouse advisory schema: the snapshot is files.

- **Sync** (`osvsnapshot.Sync`, cve-refresher step 0b): downloads each export into `staging/` (or copies it from a `file://` source), enforces download and uncompressed size limits, reads every record (zip CRC, OSV JSON with an id), builds a per-export package index (`advisory.LocalKeys` → ids, plus the distro releases present) and writes a manifest with sizes and SHA-256s. Only then is `current.json` renamed into place; any failure keeps the active snapshot. Unchanged exports are recognised by ETag or SHA-256 and reused; an unchanged sync is a success (`status.json.last_success_at`), so age is not inflated. Required ecosystems default to `osvsnapshot.RequiredEcosystems(distinct PURLs)`.
- **Evaluation** (`osvsnapshot.Provider` → `Scan`): each job / refresh run pins one snapshot (reference-counted, so a sync never closes it under a running scan) and answers `QueryBatch` and `HydrateVulns` from it — the same two calls the remote client answers, so `scanVulnerabilities`, the refresher and `advisory.Enrich` are unchanged in shape. Matching is `advisory.EvaluateLocal`: the feed matcher's range evaluator and version orders, but strict — an entry it cannot evaluate makes the PURL incomplete instead of being left to osv.dev. PURLs are grouped by package key so each candidate record is read once per batch and not retained.
- **Identity** (`advisory.LocalIdentity`): Syft's `distro` qualifier gives the release (`debian-12.7` → `Debian:12`, codenames matched against the record's purl), `upstream` the source package for Debian/Ubuntu/Alpine (their records are per source package), `epoch` is folded into rpm versions; Syft's `rpm/rocky` maps to OSV's `rocky-linux`. Red Hat (variant + stream ecosystems) is `unsupported-identity`. A version with a vendor repository's marker (PGDG's `pgdg`, MariaDB's `+maria`) is `vendor-build`, not matched against the distro's records. A distro release the snapshot has no records for is `missing-release`.
- **Fail closed:** no snapshot or a corrupt one defers the parsing job (`deferError`, 5 min) before anything is written; in strict mode a failed batch, a failed hydration or a matched id without a record fails the job/run instead of the remote path's log-and-continue. A refresh that could not evaluate every PURL logs `incomplete`, not `completed`, in `cve_refresh_log`.
- **Distribution:** Compose shares one volume (refresher rw, worker and gateway ro). Kubernetes pods share no filesystem, so the refresher publishes the snapshot to `OSV_SNAPSHOT_S3_BUCKET` (files, then `current.json`) and every consumer pulls the active one into its own directory, verifying each file; the chart refuses local mode without a bucket.
- **Status:** `GET /api/v1/osv/status` (authenticated, counts only) and a dashboard strip; `/livez` / `/readyz` are unaffected.

Operator documentation: `docs/content/docs/local-osv/_index.md`.

## 7. License Policy (see Section 10)

Moved to Section 10 for comprehensive coverage including exemptions and visual representation.

## 8. Angular UI Architecture

| Route | Component | Key Features |
|-------|-----------|-------------|
| `/` | DashboardComponent | KPI cards (incl. VEX, exempted), 3 donut charts, 2 bar charts, CVE refresh banner, quick links |
| `/fleet` | FleetViewComponent | **Ownership tree** cluster → namespace → project (one `GET /api/v1/fleet` call), per-scope detail panel with severity + license breakdown, `(unassigned)` rendered explicitly as a misconfiguration signal |
| `/sboms` | SbomListComponent | **Full-text search** (project name, file path, version), virtual scroll, package/vuln count. Two modes (#58): *Documents* (one row per SBOM, virtual-scrolled) and *By project* (`?view=grouped`, one expandable row per project, rendered by `ProjectGroupListComponent`). Grouped rows show the read model's de-duplicated counts and fetch their versions from `GET /projects/{name}/sboms` — grouping the loaded page client-side would miscount a project whose versions span pages. |
| `/sboms/:id` | SbomDetailComponent | **3 tabs:** Vulnerabilities (VEX badges), Licenses (exemption status + package list), Dependencies (tree, exempted=orange, **archived=badge**) |
| `/vulnerabilities` | VulnerabilityListComponent | Virtual scroll, VEX status badges, all/effective toggle |
| `/cve-impact` | CVEImpactComponent | **CVE search field** → affected projects with DIRECT/TRANSITIVE badge |
| `/licenses` | LicenseOverviewComponent | Category cards + virtual scroll |
| `/license-compliance` | LicenseViolationsComponent | **2 tabs:** Violations (filtered by exceptions), active exceptions |
| `/dependencies` | DependencyStatsComponent | Top-100 dependencies, version pills, vuln count, unique deps counter |
| `/package-search` | PackageSearchComponent | Fuzzy package name search, expandable results with project preview, link to detail |
| `/package-search/:name` | PackageDetailComponent | All projects using a specific package (paginated table with SBOM links) |
| `/version-skew` | VersionSkewComponent | Packages with inconsistent versions across projects (paginated, searchable) |
| `/vex` | VEXListComponent | Virtual scroll, status badges, justification, empty state |
| `/archived-packages` | ArchivedPackagesComponent | Grouped by repo, project aggregation with version tags, stars, last push |

**All components:** Standalone, OnPush change detection, lazy-loaded.

**Parity gate:** `ui/e2e/` (Playwright) drives every route above through nginx against a demo-fleet stack and `e2e/bundle-size.mjs` checks the production bundle against a committed baseline — the contract any frontend refactor or component extraction has to keep (see Development → Testing).

**Reusable packages (`ui/packages/`):** `@bomhort/api-client` is a zero-dependency fetch client with all DTO types (the Angular `ApiService` is proven equivalent by `api-client-parity.spec.ts`); `@bomhort/elements` builds the shared charts, scope badge/matrix and vuln aliases into framework-independent custom elements, plus `<bomhort-page route=…>`, which renders any app route through the real router on an in-memory `LocationStrategy` (`src/elements/page.component.ts`) and emits `navigate` to the host — so every page of the UI is embeddable without a second implementation via `@angular/elements` (`ng run ui:build-elements`, API base from `window.BOMHORT_API_URL`, injected through the `API_BASE_URL` token); `@bomhort/react` wraps those elements for React apps. The Angular app itself keeps its own bundle — the extraction adds a second build entry (`src/elements/main.ts`), not a rewrite.

**Theming:**
- 60+ CSS custom properties in `styles.scss` (layout, brand, navbar, text, severity, status, license, charts)
- **Dark Mode Toggle** in the navbar (top right), persisted to `localStorage`, respects `prefers-color-scheme`
- **Custom Theme CSS:** External `custom-theme.css` mountable without Angular rebuild. Overrides any CSS variables.
  - K8s: a ConfigMap you manage yourself (`ui.customTheme.enabled: true`, `ui.customTheme.existingConfigMap` / `existingConfigMapKey`)
  - Local: `CUSTOM_THEME=./my-theme.css` in `.env`
- **Site Configuration (ui-config.json):** All UI texts (brand name, page title, dashboard title/description/disclaimer, footer) configurable via external JSON file without Angular rebuild. Loaded via `APP_INITIALIZER` at app startup. Missing keys fall back to built-in defaults.
  - K8s: `bomhort-ui-config` ConfigMap (`ui.siteConfig.enabled: true`, content via `ui.siteConfig.content.*` in Helm values)
  - Local: `UI_CONFIG=./my-ui-config.json` in `.env` or edit `ui/public/ui-config.json` directly

## 9. CVE Refresher (Background Job)

**Problem:** New CVEs published after ingestion remain undetected. A full re-scan of all SBOMs is too expensive.

**Solution:** Lightweight background job (`cmd/cve-refresher`) that runs as a K8s CronJob (default: daily at 2 AM).

**Flow:**
0. With `ADVISORY_SOURCES` set: sync the feeds into `advisory_records` (Section 6a), then (step 1b) close stored findings the authoritative feeds now report as fixed or not affected
0b. With `OSV_MODE=local`: sync the OSV snapshot (Section 6b) and run steps 2–5 against it instead of the API; a failed sync keeps the last valid snapshot, the refresh still runs, and the job exits non-zero
1. `SELECT DISTINCT purl FROM sbom_packages` → ~20k unique PURLs
2. OSV `QueryBatch` in 1000-item chunks → ~20 API requests (~2-5s)
3. Dedup: filter against existing `(vuln_id, purl)` combinations in ClickHouse
4. Reverse-lookup: PURL → which SBOMs contain it? (`has(package_purls, ?)`)
5. With feeds: run the matcher over all PURLs (new osv.dev hits plus feed-only flaws not yet stored under any of their ids), then `INSERT` new vulnerability records — and feed `not_affected` VEX statements — for all affected SBOMs
6. Write refresh log to `cve_refresh_log`

**Public exploit code.** Before the OSV pass, the refresher syncs `exploit_refs` from three index files — nuclei-templates `cves.json`, Metasploit `db/modules_metadata_base.json`, Exploit-DB `files_exploits.csv` (~25 MB together, a few seconds; downloads, not clones, so no `git` in the image and no GB-scale checkouts). Each source is written as one batch with a shared `last_seen`; readers keep only each source's newest snapshot, so an entry removed upstream disappears and a failed sync (download, parse, or an index that suddenly parses to nothing) leaves the previous snapshot in force. Links are built from fixed upstream prefixes plus a validated path, never taken from the document. Indexes are only read over `https://` (redirects to plain HTTP refused) or from `file://`. Metasploit's `auxiliary/scanner/` category is left out: those modules detect a flaw, they do not exploit it. `first_seen` is carried over on every re-insert.

The signal is **not** copied onto `vulnerabilities`. Finding listings look it up at query time — one `cve_id IN (…)` lookup per page (per 500 rows for the CSV stream), matching `vuln_id` and every alias — and `?exploit=available` is a row-local predicate: each row's `vuln_id` and aliases are probed against the current exploit CVE set, built once per query, so a scoped listing reads only its own rows and the count query does not rescan `vulnerabilities`. A new template therefore shows on findings ingested long ago without rewriting them, and the remediation SLA policy can read the same table when it lands.

**EPSS scores.** Next, the refresher downloads FIRST's daily EPSS feed (one ~3 MB gzip CSV, ~420k CVEs) and writes it to `epss_scores` as one day in one batch, unless that day is already stored or the feed fails its checks (a day ahead of the clock or older than the stored one, fewer than half the stored day's scores, above 32 MiB or 750,000 scores), and records the outcome in `epss_sync_status` for `GET /api/v1/epss/status`. It then deletes every day outside the 30-day window that ends at the newest stored one, so a stalled feed never empties the table. Like exploit references, scores are looked up per page at query time by `vuln_id` and every alias, never copied onto `vulnerabilities`; the CSV export loads the scores of every CVE the findings name once, before its first row, instead of per batch. `?sort=epss_score` first queries the highest score per `vuln_id` and sends it with the paged listing or export as an external table that its `ORDER BY` joins (only for that sort), so the sorted listing costs what the default order costs; the per-SBOM and per-project listings, which are assembled in full, are sorted after the lookup.

**Shared Helpers:** `internal/osvutil` package (extracted from parsing-worker) for `ClassifySeverity`, `ExtractFixedVersion`, `ExtractAffectedVersions`.

## 9a. MCP Server (#399)

**Problem:** Every new consumer of BOMHort's data writes its own REST client first. For an AI agent that cost is prohibitive, so the data stays unreachable from the place people increasingly ask questions.

**Solution:** A fifth binary, `cmd/mcp-server`, speaking the [Model Context Protocol](https://modelcontextprotocol.io) over the existing REST API.

**Why it calls the API instead of ClickHouse.** It would be one import to give it a database client. It does not get one, for three reasons:

1. **It cannot leak what the API does not expose.** A read-only tool surface over a public frontend is auditable by reading the route list; a tool surface over SQL is not.
2. **It exercises the contract 1.0 freezes.** #398 exists because the UI could paper over wrong aggregates with grouping logic in Angular. An agent calling `get_project` cannot — and that is exactly the property that makes an external consumer worth having *before* the freeze, not after.
3. **It holds no credentials.** The Deployment mounts neither the release ConfigMap nor its Secret; a Helm test asserts this, so the claim cannot rot.

**The seven tools** — `list_projects`, `get_project`, `search_packages`, `list_vulnerabilities`, `get_affected_projects`, `get_dashboard_stats`, `get_sbom` — are annotated read-only, idempotent and closed-world. There are no write tools in 1.0, and BOMHort never calls a language model itself: the server is a transport, automated reasoning lives in the VEXViper sidecar (#338).

**Transports:**

| | stdio (default) | Streamable HTTP (opt-in) |
|---|---|---|
| Who starts it | the MCP client, as a subprocess | Kubernetes |
| Listening | nothing | `mcp.port`, behind a Service |
| Auth | not applicable | bearer token, constant-time compare |
| Cross-origin | not applicable | explicit allow-list, `*` rejected |

The HTTP transport is remote tool execution, so both guards are mandatory rather than recommended: the binary refuses to start without them, and `helm template` refuses to render. The reference is CVE-2026-33252 — a Streamable HTTP transport that accepted cross-site `POST`s without validating `Origin`. The SDK fixed its half; the token and the allow-list are ours, because only the operator knows which origins are legitimate.

**Paging asymmetry worth knowing:** `list_vulnerabilities` pages server-side instance-wide, but *in the MCP server* when scoped to a project — the project endpoint answers with the project's distinct findings in one response, because de-duplication across versions cannot be done a page at a time. A `severity` filter is therefore only accepted together with `project`; filtering one server-paginated page and calling the result a count would be a lie, so the tool returns an error instead.

**Dependency:** `github.com/modelcontextprotocol/go-sdk`, direct dependency #6 of 6, pinned `>= v1.4.1` (shipped on `v1.8.0`). The four advisories that set that floor are listed in `AGENTS.md`.

**Dashboard Integration:** Banner shows last refresh timestamp + number of new vulnerabilities.

**Usage:**
- Local: `make cve-refresh`
- K8s: Automatic as CronJob (`cveRefresher.enabled: true` in values.yaml)

## 9b. Prometheus Metrics (#460)

`internal/metrics` owns one registry per process (`prometheus/client_golang`, direct dependency #8, approved for this). `api-gateway` serves `/metrics` on the API port behind the normal auth chain and, when `METRICS_PORT` is set, on a separate unauthenticated port for in-cluster scraping; `parsing-worker` serves it on `METRICS_PORT`. The ingestion watcher is a CronJob and is not scraped. Labels are bounded by design: routes are mux patterns, upload metrics carry `origin`/`result` only (no request-supplied cluster), and the queue-depth gauge is refreshed every 30s rather than per claim because it scans the whole queue. Helm ships opt-in `ServiceMonitor`, `PodMonitor` and `PrometheusRule` under `metrics.*`.

## 10. License Governance

**License Policy** (`license-policy.json`): Defines which SPDX IDs are permissive/copyleft. Read by API Gateway and workers. A declared license not listed = `unapproved` (violation); no license information (`NOASSERTION`/`NONE`) = `unknown`.

**License Exceptions** (`license-exceptions.json`): Operator-managed blanket and package/license/project rules, empty by default. No automatic CNCF download or project-to-blanket promotion. An inactive structure example lives in `examples/license-exceptions/`. Blanket exceptions retain SPDX modifier-prefix matching (e.g. `MPL-2.0` matches `MPL-2.0-no-copyleft-exception`). Package rules match case-sensitive exact names or complete slash-delimited suffixes; optional project restrictions use the exact SBOM document name in both worker and API filtering. Multiple project rules are preserved and matching order is deterministic. Scope descriptions and dates remain audit metadata, not executable conditions.

The first existing exception file is authoritative, even when empty. Fallback to the SBOM directory occurs only when the primary is missing. Unknown JSON fields, malformed structure, and read errors are surfaced (worker startup failure / exception-related API HTTP 500), not silently replaced by another list. Helm `licenseExceptions.custom` accepts a YAML object or JSON string and validates the two required arrays. Alternatively `licenseExceptions.existingConfigMap` / `licensePolicy.existingConfigMap` (#397) mount a ConfigMap the operator manages (Argo CD multi-source, kustomize `configMapGenerator`); the chart then renders no ConfigMap of its own and `custom` alongside it fails the render. A third option, `licenseExceptions.source` (`EXCEPTIONS_SOURCE`), reads the rules from an `https://` URL (optional bearer token, ETag, 10 MiB cap) or an `s3://bucket/key` object instead of any ConfigMap.

**Live reload and retroactive application.** The exceptions ConfigMap is mounted as a directory (never `subPath`, which does not see updates), and the API gateway and workers re-read the rules every `EXCEPTIONS_REFRESH_INTERVAL` (default 60s) through `internal/rulesource`: last-known-good on transport errors, an invalid document is reported (gateway HTTP 500) but never replaces good rules, a remote document that is missing is an error rather than "no exceptions". When a worker sees a new digest it enqueues one `license_recheck` job — deterministic id from the previous recheck's id plus the digest, so replicas seeing the same change collide on one job and a revert to an earlier version still counts — parked via `retry_after` for 2 × the interval (+90s for a mounted ConfigMap) so every replica has reloaded first. The job streams `license_compliance FINAL`, re-splits each row's stored `non_compliant_packages` + `exempted_packages` under the new rules (`license.Reevaluate`, property-tested against a fresh `CheckWithExceptions`) and inserts only rows whose outcome changed; `ReplacingMergeTree(checked_at)` makes them replace the old ones. No re-parse, no registry or OSV traffic, no schema change. Policy changes (recategorisation) still need a re-scan.

Exemptions are written at ingest time into `exempted_packages` + `exemption_reason` columns, rewritten by the license recheck when the rules change, and considered at query time. Read-only — no write API (frontend is public), no schema changes or automatic data resets.

**Permissive Licenses:** Packages with permissive licenses (MIT, Apache-2.0, BSD) are **never** tracked as non-compliant.

**Visual Representation:**
- License cards: Green = exempted copyleft, Red = actual copyleft
- Dependencies tab: Orange = exempted, Red = violation
- Dashboard donut: Dedicated "Exempted" segment (copyleft count is adjusted)

**Configuration:**
- Local: JSON files in `sboms/`, mounted via Docker Compose
- K8s: ConfigMaps (`bomhort-license-policy`, `bomhort-license-exceptions`)
- Remote: `licenseExceptions.source` (https URL or `s3://bucket/key`), no ConfigMap
- Argo CD: Git-backed `helm.valueFiles` or `helm.valuesObject` supplies `licenseExceptions.custom`. Rendering changes only the exception ConfigMap; the pods reload it and stored results are re-checked, without a rollout or a Helm upgrade hook. See the [Argo CD deployment checklist](content/docs/license-exceptions/_index.md#argo-cd-gitops).

## 10a. GitHub Dependency Health

**Problem:** Archived GitHub repositories receive no updates or security patches. Users of such dependencies should be warned.

**Solution:** During GitHub license resolution, repo metadata is automatically captured:
- `archived` (bool) — repository is archived
- `fork` (bool) — repository is a fork
- `stargazers` (int) — GitHub stars
- `pushed_at` (timestamp) — last push

**Storage:** `github_repo_metadata` table (ReplacingMergeTree), ORDER BY `(repo)`

**Data Flow:**
1. Parsing worker calls GitHub API for license resolution
2. Repo metadata is saved simultaneously
3. Dashboard shows warning count for archived repos
4. Dedicated `/archived-packages` page lists all affected packages

**API Endpoint:** `GET /api/v1/packages/archived`
- Returns all packages whose PURL points to an archived GitHub repo
- With project aggregation (name + version tags)
- Sorted by stars (most popular archived repos first)
- `?sbom_id=` scopes the result to one SBOM. The detail page uses it; the
  corpus-wide list (~100k rows, ~200 MiB of allocations per call on the CNCF
  instance) is served to one caller at a time, because a handful of concurrent
  calls OOM-killed a 512 MiB gateway.

**API Endpoint:** `GET /api/v1/packages/archived/repos`
- Paginated (`page`, `page_size`) over archived repositories, stars desc
- Each repo carries its dependent SBOMs once (no package-name expansion)
- Paging over repos happens before package rows are read, so a page is
  bounded (~50 MiB for the top 20 repos on the CNCF instance vs. ~400 MiB
  for the flat list)

**UI Integration:**
- Dashboard: Orange warning banner when archived_repos_count > 0
- SBOM Detail/Dependencies tab: `📦 ARCHIVED` badge next to affected packages
- Archived Packages page: `/packages/archived/repos`, grouped by repo, then by project with version tags, "Load more" per 20 repos

## 11. Decision Log

| # | Decision | Status |
|---|----------|--------|
| 1 | Queue: ClickHouse table (`ingestion_queue`) | ✅ Implemented |
| 2 | External Go dependencies (`go-json`, `clickhouse-go`) accepted | ✅ Implemented |
| 3 | Ingestion: Local repo (`sboms/`, 1000+ files) | ✅ Implemented |
| 4 | VEX format: OpenVEX (no CSAF VEX, no CycloneDX VEX) | ✅ Implemented |
| 5 | VEX storage: Dedicated ClickHouse table with ReplacingMergeTree | ✅ Implemented |
| 6 | VEX ingestion: Same pipeline path as SBOM (job_type field) | ✅ Implemented |
| 7 | CVE impact: Array search via `has()` instead of normalization | ✅ Implemented |
| 8 | Dep stats: `ARRAY JOIN` instead of separate dependency table | ✅ Implemented |
| 9 | Direct/transitive: Relationship index analysis (idx 0 = root) | ✅ Implemented |
| 10 | License exceptions: Read-only from config file, no write API endpoint | ✅ Implemented |
| 11 | License policy: Externalized as JSON file (was hardcoded) | ✅ Implemented |
| 12 | OSV rate limiting: Token bucket + exponential backoff | ✅ Implemented |
| 13 | VEX URL normalization: `@id` URLs → plain CVE/GHSA IDs | ✅ Implemented |
| 14 | SBOM_LIMIT: Only SBOMs limited, VEX files always passed through | ✅ Implemented |
| 15 | UI theming: CSS custom properties + external custom-theme.css | ✅ Implemented |
| 16 | Dark mode: Built-in toggle with localStorage persistence | ✅ Implemented |
| 17 | CVE refresher: Background CronJob for incremental CVE checks | ✅ Implemented |
| 18 | Shared OSV helpers: `internal/osvutil` package (extracted from parsing-worker) | ✅ Implemented |
| 19 | License exemption: Blanket prefix match (MPL-2.0 → MPL-2.0-no-copyleft-exception) | ✅ Implemented |
| 20 | Permissive licenses: No non-compliant packages for permissive licenses | ✅ Implemented |
| 21 | SBOM Explorer: Client-side full-text search (project name, file, version) | ✅ Implemented |
| 22 | Dashboard: CVE refresh banner + exempted license segment in donut | ✅ Implemented |
| 23 | License overview: Project grouping with version tags (like CVE impact) | ✅ Implemented |
| 24 | GitHub license resolution: Packages with NOASSERTION resolved via GitHub API | ✅ Implemented |
| 25 | GitHub license cache: ClickHouse table avoids redundant API calls | ✅ Implemented |
| 26 | GitHub repo metadata: Archived/fork status captured for dependency health | ✅ Implemented |
| 27 | Archived repos warning: Dashboard banner + dedicated page for archived dependencies | ✅ Implemented |
| 28 | SBOM detail: Archived badge on dependencies from archived repos | ✅ Implemented |
| 29 | Go temp package name sanitization: `tmp.xxxxx` CI/CD artifacts replaced in SPDX parser with PURL-based names and filtered in license checker as fallback | ✅ Implemented |
| 30 | S3 bucket ingestion: Multi-bucket S3 support as default ingestion method via `minio-go/v7`. Streaming ListObjects with batched enqueue (500/batch). Worker fetches via `s3://` URIs. Local filesystem ingestion preserved. | ✅ Implemented |
| 31 | Package search: Fuzzy ILIKE search on package names with detail page showing all projects using a package (paginated). Search preview shows first 5 projects; detail page shows all. | ✅ Implemented |
| 32 | Multi-format SBOM parsing: Format-detection dispatch layer (`internal/sbom`) with built-in SPDX + CycloneDX parsers (default) and opt-in protobom backend (`USE_PROTOBOM=true`) for maximum format coverage. `.cdx.json` recognized alongside `.spdx.json`. | ✅ Implemented |
| 33 | Project key derivation: Depth-aware S3 path parsing (5+ segments → org/project, 4 segments → project only). Fallback: extract project name from SBOM `document_name` field (before ` - ` separator). Non-S3 files without document_name use source_file as key. | ✅ Implemented |
| 34 | Configurable file ignore prefix: `SBOM_IGNORE_PREFIX` env var (default `_`) skips local files starting with prefix during scanning. Empty string = no skip. Useful for excluding demo/example files from ingestion. | ✅ Implemented |
| 35 | S3 shared settings inheritance: JSON-configured buckets (`S3_BUCKETS`) inherit shared env vars (`S3_ENDPOINT`, `S3_REGION`, `S3_ACCESS_KEY`, `S3_SECRET_KEY`, `S3_USE_PATH_STYLE`, `S3_USE_SSL`) as fallback when bucket-specific values are empty. | ✅ Implemented |
| 36 | Generic JSON file acceptance: Scanner accepts any `.json` file (not just `.spdx.json`/`.cdx.json`). Format is auto-detected at parse time by the `internal/sbom` dispatch layer. Config files (`license-policy.json`, `license-exceptions.json`, `project-groups.json`) are still excluded. | ✅ Implemented |
| 37 | License hygiene at ingest: Yarn-Berry lockfile PURLs/names (`ws@npm:^8, ws@8.20.0`, `patch:` protocol) repaired in `internal/sbom`; free-text license spellings (`MPL 2.0`, `CC BY-SA 4.0`) rewritten to SPDX IDs by `license.Normalize`; remaining NOASSERTION resolved via deps.dev (Maven, PyPI, Cargo, Go, npm, NuGet). Licenses missing from the policy are `unapproved`, `unknown` means no license information. | ✅ Implemented |
| 38 | License provenance (#439): Packagist and PyPI resolvers; every package records where its license came from or why it is missing (`sbom_packages.package_license_sources`, migration `024`), exposed via `GET /api/v1/licenses/sources`, the `license_source` field of the dependency tree, and the License Resolution panel in the UI. All heuristics are documented in `docs/content/docs/license-resolution/` and the page's tables are asserted against the code (`cmd/parsing-worker/docs_sync_test.go`, `golden_test.go`). | ✅ Implemented |
| 39 | Dependency scope: each package stores its shortest depth from the SBOM root (`sbom_packages.package_depths`, `vulnerabilities.dependency_depth`, migration `025`, computed by `internal/depgraph` at parse time). Exposed as `dependency_scope` (`root`/`direct`/`transitive`/`unknown`) on vulnerability, dependency-tree and affected-project rows, `package_scopes` on license breakdowns, `?scope=` filter on vulnerability endpoints, and scope badges + filter in the UI. | ✅ Implemented |
| 40 | CVE id and aliases (#412): every finding exposes `cve_id` (its own id when it is a CVE, else the CVE among its OSV aliases, `osvutil.CVEID`) and `aliases` next to `vuln_id`; VEX statements get the aliases of the findings they match. Lookups by id (`/vulnerabilities/{id}/affected-projects`, global search) accept any alias. The UI leads with the CVE and lists the other names as chips; no schema change (uses `vulnerabilities.aliases`, migration `019`). | ✅ Implemented |
| 41 | CSV export (#266): `GET /api/v1/reports/vulnerabilities?format=csv` streams the same rows as the vulnerability listing (`StreamVulnerabilities`, which shares its SQL with `QueryVulnerabilities` and has a deterministic ORDER BY) straight from ClickHouse into the response, flushed every 500 rows. `cve_id` comes first, cells are guarded against spreadsheet formula injection, and the "Export CSV" link on the vulnerability page follows the selected scope. | ✅ Implemented |
