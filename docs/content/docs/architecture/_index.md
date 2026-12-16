---
title: "Architecture"
linkTitle: "Architecture"
type: docs
weight: 2
description: >
  System architecture, data flow, ClickHouse schema, and component overview.
---

{{% pageinfo %}}
This page contains the full architecture blueprint for BOMHort.
{{% /pageinfo %}}

## TL;DR

Kubernetes-native SBOM platform as a monorepo. Go backend with five binaries (CronJob Ingestion-Watcher, scalable Parsing-Workers, stateless API-Gateway, background CVE-Refresher, and an optional read-only [MCP server](/docs/mcp/) that consumes the REST API rather than the database). ClickHouse as the analytical database with MergeTree tables and array-based dependency storage. Angular frontend with virtual scrolling, OnPush change detection, full-text search, dark-mode toggle, and custom CSS theming.

## Components

| Binary | Type | Purpose |
|--------|------|---------|
| `ingestion-watcher` | K8s CronJob | Scans SBOM/VEX directory, hash-dedup, enqueues jobs |
| `parsing-worker` | Deployment (N replicas) | Processes SBOMs (SPDX→ClickHouse), VEX files, OSV lookups, license resolution, compliance checks |
| `api-gateway` | Deployment | Stateless REST API (37 endpoints) |
| `cve-refresher` | K8s CronJob (daily) | Checks all known PURLs for newly disclosed CVEs |

## Data Flow

```
┌─────────────────────────────────────────────────────────┐
│                    SBOM Sources                          │
│  S3 (default):                                           │
│    s3://my-org-sboms/k3s-io/...spdx.json       │
│  Local (alternative):                                    │
│    sboms/*.spdx.json + *.openvex.json                   │
└──────────────────────┬──────────────────────────────────┘
       │ S3 ListObjects (streamed) + filepath.Walk (local)
       │ SHA256 hashing + file-type detection (sbom|vex)
       ▼
Ingestion Watcher (CronJob)
       │ Hash dedup (one query per run, in-memory set) → batch INSERT INTO ingestion_queue (500/batch)
       ▼
ClickHouse: ingestion_queue (status='pending')
       │ SELECT + Claim (status='processing')
       ▼
Parsing Workers (N replicas)
       ├── Local files: os.Open(filepath.Join(sbomDir, sourceFile))
       ├── S3 files:    s3.GetObject(bucket, key) → io.ReadCloser
       ├── job_type=sbom:
       │     1. Auto-detect format (SPDX / CycloneDX / in-toto envelope)
       │     2. Parse via appropriate backend (built-in or protobom)
       │     2a. Store original bytes → blob store, INSERT document_store
       │         (before any other row, so a blob-store outage retries cleanly)
       │     2b. Resolve unknown licenses via GitHub API
       │        (well-known Go module mappings + API fallback + static overrides)
       │        then via package registries (npm, NuGet, deps.dev) for what is still unknown
       │     3. Batch INSERT sboms + sbom_packages (with resolved licenses)
       │     4. OSV Batch Query → INSERT vulnerabilities
       │     5. License Compliance Check → INSERT license_compliance
       └── job_type=vex:  OpenVEX Parse → INSERT vex_statements
       ▼
ClickHouse: sboms, sbom_packages, vulnerabilities, license_compliance, vex_statements
       │
       │         ┌──────────────────────────────────┐
       │         │ CVE Refresher (CronJob, daily)   │
       │         │  OSV BatchQuery (1000/chunk)      │
       │         │  Dedup + reverse-lookup + INSERT  │
       │         └──────────────────────────────────┘
       ▼
API Gateway (REST) → 37 Endpoints → Angular UI
```

## ClickHouse Schema

| Table | Engine | Purpose |
|-------|--------|---------|
| `sboms` | ReplacingMergeTree | SBOM metadata incl. `document_version` (migration `021`): the version of the described product (SPDX root `versionInfo`, CycloneDX `metadata.component.version`), extracted at parse time |
| `sbom_packages` | MergeTree | Parallel arrays (names, PURLs, licenses, relationships) incl. `package_depths` (migration `025`): each package's shortest distance from the SBOM root, see [Dependency depth](#dependency-depth) |
| `vulnerabilities` | MergeTree | OSV results incl. `aliases` (migration `019`): every other identifier OSV lists for the entry (GHSA ↔ CVE); VEX matching accepts a statement whose `vuln_id` equals the finding's id **or** any alias — and `dependency_depth` (migration `025`), denormalised from the affected package |
| `license_compliance` | SummingMergeTree | License compliance per SBOM |
| `ingestion_queue` | ReplacingMergeTree | Job queue (job_type: sbom/vex) |
| `dashboard_stats_mv` | SummingMergeTree (MV) | Pre-aggregated daily stats |
| `vex_statements` | ReplacingMergeTree | OpenVEX statements incl. provenance (`author`, `role`, `tooling`, `status_notes`; #334, migration `017`) and the persisted product `@id` (`product_ref`, migration `020`) that powers the post-ingest VEX rescue pass |
| `cve_refresh_log` | MergeTree | CVE refresh run history |
| `github_license_cache` | ReplacingMergeTree | Resolved GitHub licenses cache |
| `github_repo_metadata` | ReplacingMergeTree | GitHub repo metadata (archived, fork, stars), keyed by `owner/repo`. A **resolver cache, not a view of the corpus**: entries outlive the SBOMs that produced them, so "archived repos" must be reported by joining it to `sbom_packages`, never by counting it. |
| `registry_license_cache` | ReplacingMergeTree | Resolved package-registry licenses cache (npm, NuGet, deps.dev, Packagist, PyPI), keyed by `(registry, package@version)`; negative results are stored as `!<reason>` |
| `document_store` | ReplacingMergeTree | Reference + `sha256` of the **original SBOM bytes** captured at ingest (#256). The bytes live in a blob store (S3 prefix or PVC), not in ClickHouse. |

All core tables (`sboms`, `sbom_packages`, `vulnerabilities`, `license_compliance`, `ingestion_queue`, `vex_statements`, `document_store`) carry three orthogonal ownership columns, each `LowCardinality(String) DEFAULT ''`:

| Column | Migration | Question it answers | Example | Cardinality |
|--------|-----------|---------------------|---------|-------------|
| `cluster` | `012` (#131) | Where is it deployed? | `prod-eu` | 1–50 |
| `namespace` | `015` (#138) | Which tenant/team boundary? | `payments` | 10–500 |
| `project` | `015` (#57) | What is it / who owns it? | `payment-service` | 50–5000 |

None of them is part of `ORDER BY`: MergeTree cannot alter a sort key in place, and a full table rebuild is not worth it for filter dimensions at these cardinalities. Filtering is by `WHERE`.
`sboms` and `ingestion_queue` additionally carry `source_repo` / `source_ref` (`String DEFAULT ''`, migration `016`, #332): the repository URL and ref (tag, branch or commit) of the product the SBOM describes. They are extracted at parse time (SPDX root `downloadLocation` / vcs `ExternalRef`, then a `source: <kind>:<url>` declaration in `creationInfo.creators` as written by waybill, then a repository-shaped `documentNamespace`; CycloneDX `metadata.component.externalReferences[type=vcs]` / `pedigree.commits`), overridable via the `X-Source-Repo` / `X-Source-Ref` upload headers or `PATCH /api/v1/sboms/{id}`.

`sboms` and `ingestion_queue` also carry `tags` (`Array(String) DEFAULT []`, migration `022`, #357): free-form grouping labels that sit *orthogonal* to the ownership triple. Where `cluster`/`namespace`/`project` answer "where does this run and who owns it", tags answer "which grouping does this project belong to" — the dimension a catalogue instance (foundation, vendor, internal platform team) needs when nothing runs in a cluster at all. Tags group projects, they do not replace them: a project keeps its identity and may carry several tags. Values are normalised at ingest (lowercase, trimmed, deduplicated, sorted) and — unlike the ownership triple — instance-wide, per-bucket and per-upload tags are **merged** rather than overridden. Tags can also be updated post-ingestion via `PATCH /api/v1/sboms/{id}` (#636). The distinct set is read back data-driven via `GET /api/v1/tags`; `GET /api/v1/projects?tag=<tag>` narrows the project list. `Array(String)` over `LowCardinality`: a document carries n tags, and ClickHouse's `has()` on a small string array is cheap at these cardinalities.

**Parent projects** (migration `023`): `sboms` and `ingestion_queue` carry `parent` (`LowCardinality(String) DEFAULT ''`), an explicit parent assigned at ingest (bucket `parent`, the `parent` path-layout token, `?parent=`, `PARENT`); `sboms` additionally stores `root_purl` and `supplier` (`String DEFAULT ''`), parsed from the described root component (SPDX root package purl / supplier / originator, taken from the highest-versioned described root and never from a Go temporary module `tmp.*`; CycloneDX `metadata.component.purl`, `metadata.manufacturer`/`manufacture`/`supplier`). These are only *inputs*: the parent itself is resolved at query time in the gateway (`internal/projectgroup`) from one row of signals per project — mapping file (`PROJECT_GROUPS_FILE`), explicit assignment, tag, then automatically by repository owner, `owner/repo` document name, purl namespace and supplier, with an ambiguity guard (several top-level projects sharing an owner group nothing). Resolving late means a changed mapping file or bucket config applies without re-ingesting; the result is cached for 30 s and invalidated when the mapping file changes. `GET /api/v1/projects?group_by=parent` lists the groups with counts de-duplicated across all members' SBOMs. See [Parent projects]({{< relref "/docs/ownership" >}}#parent-projects).

**Extra fields** (migration `035`): `sboms.extra_fields Map(String, Array(String))` holds the producer-written fields that the operator's extra-fields file (`EXTRA_FIELDS_FILE`, `internal/extrafields`) declares. Examples are a team contact (`bomhort:owner:contact`), read from CycloneDX `metadata.component.properties`, `metadata.properties` or `metadata.component.externalReferences`. A map, not one column per field, because the set of fields is configuration, not schema. The parsing worker extracts them from the raw document bytes, so the built-in and protobom backends agree. See [Extra SBOM Fields]({{< relref "/docs/extra-fields" >}}).

### Dependency depth

Whether a vulnerable or copyleft package is something the project pulls in
itself or something five levels down changes who has to act, so every package
stores its **shortest distance from the SBOM root** (`package_depths`,
`dependency_depth`; migration `025`).

- Computed **once at parse time** by `internal/depgraph` (BFS over the
  relationship arrays). Roots are the SPDX `DESCRIBES` targets or protobom
  root elements; for CycloneDX, whose product lives outside the component
  array in `metadata.component`, its `dependsOn` targets are seeded at depth 1.
  Forward edges: `DEPENDS_ON`, `CONTAINS`, `*_DEPENDENCY`, `STATIC_LINK` /
  `DYNAMIC_LINK`; backward: `DEPENDENCY_OF`, `*_DEPENDENCY_OF`,
  `CONTAINED_BY`, `PREREQUISITE_FOR`.
- Without a declared root the single in-degree-0 package is used; several
  candidates or a flat list yield **unknown** (`65535`) for every package. The
  sentinel is the maximum so `min()` across SBOMs prefers a known depth.
- Exposed by the API as `dependency_scope` — `root` (0), `direct` (1),
  `transitive` (≥ 2), `unknown` — on vulnerability, dependency-tree and
  affected-project rows, as `package_scopes` on license breakdowns, and as a
  `?scope=` filter on the vulnerability endpoints; the MCP
  `list_vulnerabilities` tool passes `scope` through. The UI shows a badge
  wherever a package is named.
- BOMHort reports the **declared** graph. A generator that lists every module
  as `DEPENDS_ON` of the root (a star, common for Go module SBOMs) yields
  `direct` for all of them. Rows ingested before the migration are `unknown`
  until re-processed.

## Ownership Data Model

BOMHort tags all ingested data with three orthogonal ownership dimensions — **cluster** (#131), **namespace** (#138) and **project** (#57). This is fully optional: every dimension defaults to `""`, and single-instance deployments work without any configuration.

### How it works

```
┌──────────────────────────────────────────────┐
│  Sources                                      │
│                                               │
│  bucket: prod-eu-sboms                        │
│    cluster: "prod-eu", namespace: "payments"  │  ← static per-bucket
│                                               │
│  bucket: fleet-sboms                          │
│    pathLayout: cluster/namespace/project      │  ← derived per object
│    key: prod-eu/search/search-api/app.json    │
│                                               │
│  POST /sboms/upload?namespace=…&project=…     │  ← stated by the pusher
└───────────────────────┬───────────────────────┘
                        │
                        ▼
           Ingestion Watcher / Upload endpoint
           (resolves all three per object)
                        │
                        ▼
   ingestion_queue.{cluster, namespace, project}
                        │
                        ▼
                 Parsing Worker
        (copies them onto every row it writes)
                        │
                        ▼
   sboms / sbom_packages / vulnerabilities /
   license_compliance / vex_statements / document_store
```

### Configuration

| Method | Use case |
|--------|----------|
| No config (default) | Single instance, nothing differentiated |
| `CLUSTER_NAME` / `NAMESPACE` / `PROJECT` | All data from this instance tagged the same |
| Per-bucket `cluster`/`namespace`/`project` in `S3_BUCKETS` JSON | One watcher ingests for several teams or clusters |
| `INGEST_PATH_LAYOUT` (or per-bucket `pathLayout`) | Buckets already organised hierarchically — derive per object |
| `?cluster=`/`?namespace=`/`?project=` on upload | Push-model: the pushing CI job states where the artifact belongs |

### Priority

1. Upload query parameter (highest — per object, explicitly stated)
2. Per-bucket field in S3 config
3. Global `CLUSTER_NAME` / `NAMESPACE` / `PROJECT`
4. Path derivation — fills **only** what the levels above left empty
5. Empty string `""` (unassigned)

Explicit configuration always outranks derivation: an operator who names a dimension means it, and silently overriding that from directory structure would be impossible to debug.

### Ingestion path layout (`internal/ingestpath`)

Teams already organise buckets hierarchically. Rather than guessing that structure — which silently mislabels an entire fleet when the guess is wrong — the layout is declared explicitly and is **off by default**:

```
INGEST_PATH_LAYOUT="cluster/namespace/project"

prod-eu/payments/payment-service/app.spdx.json
  → cluster=prod-eu  namespace=payments  project=payment-service
```

Segments map positionally onto the leading path segments, relative to the ingestion root (`SBOM_DIR`, or a bucket's configured `prefix`, which is stripped first — otherwise a bucket with prefix `k3s-io/` would label everything `cluster=k3s-io`). The filename is never consumed. Use `_` to skip a level that carries no meaning (`cluster/_/project`).

**Tolerant on data, strict on config.** A path shallower than the layout fills what it can and a deeper one matches from the left, so a single oddly-placed file cannot fail an ingestion run. A *malformed layout*, by contrast, is rejected at startup — accepting it would ingest the whole fleet unlabelled, which `DEFAULT ''` makes indistinguishable from "genuinely unassigned", and only a full re-ingest would fix it.

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/healthz` | Health check |
| GET | `/livez` | Liveness probe |
| GET | `/readyz` | Readiness probe (checks ClickHouse) |
| GET | `/api/v1/stats/dashboard` | Dashboard statistics |
| GET | `/api/v1/stats/dependencies?limit=N` | Top-N dependencies cross-project |
| GET | `/api/v1/stats/version-skew?page=&page_size=&search=` | Version skew detection |
| GET | `/api/v1/sboms?page=&page_size=` | Paginated SBOM list |
| GET | `/api/v1/sboms/{id}/detail` | SBOM detail with severity breakdown |
| GET | `/api/v1/sboms/{id}/vulnerabilities` | Vulnerabilities for an SBOM |
| GET | `/api/v1/sboms/{id}/licenses` | License breakdown for an SBOM |
| GET | `/api/v1/sboms/{id}/dependencies` | Dependency tree |
| GET | `/api/v1/sboms/{id}/vex` | VEX statements affecting this SBOM (#350; scoped + global) |
| GET | `/api/v1/vulnerabilities?page=&page_size=` | Paginated vulnerabilities |
| GET | `/api/v1/vulnerabilities/{id}/affected-projects` | CVE impact across projects |
| GET | `/api/v1/licenses/compliance` | Global license compliance |
| GET | `/api/v1/licenses/sources` | Where package licenses came from / why they are missing |
| GET | `/api/v1/projects?page=&page_size=&search=&tag=&group_by=parent` | Grouped project listing; `group_by=parent` groups projects under their resolved parent |
| GET | `/api/v1/projects/license-compliance` | Projects with license violations |
| GET | `/api/v1/license-exceptions` | Active license exceptions |
| GET | `/api/v1/license-policy` | Active license policy |
| GET | `/api/v1/vex/statements?page=&page_size=` | Paginated VEX statements |
| GET | `/api/v1/packages/archived` | Archived GitHub repo packages |
| GET | `/api/v1/packages/search?q=&page=&page_size=` | Fuzzy package name search |
| GET | `/api/v1/packages/detail?name=&page=&page_size=` | All projects using a specific package |
| GET | `/api/v1/clusters` | List all clusters with summary stats |
| GET | `/api/v1/clusters/{name}/stats` | Per-cluster dashboard statistics |
| GET | `/api/v1/clusters/{name}/sboms?page=&page_size=` | SBOMs for a specific cluster |
| GET | `/api/v1/namespaces?cluster=` | List all namespaces, optionally scoped to one cluster |
| GET | `/api/v1/namespaces/{name}/stats?cluster=` | Per-namespace dashboard statistics |
| GET | `/api/v1/namespaces/{name}/sboms?cluster=&page=&page_size=` | SBOMs for a specific namespace |
| GET | `/api/v1/fleet` | Full `cluster → namespace → project` tree in one response |
| GET | `/api/v1/search?q=` | Global search (SBOMs, packages, CVEs) |
| GET | `/api/v1/sboms/{id}/download` | Download the original SBOM document |
| POST | `/api/v1/sboms/upload` | Push-model SBOM upload (requires `AUTH_ENABLED=true`) |
| PATCH | `/api/v1/sboms/{id}` | Set/clear `source_repo` / `source_ref` and `tags` (#332, #636; requires `AUTH_ENABLED=true`) |

## VEX Architecture

- **Format:** OpenVEX (JSON, Spec v0.2.0)
- **File Detection:** `*.openvex.json` or `*.vex.json`
- **Statuses:** `not_affected`, `affected`, `fixed`, `under_investigation`
- **URL Normalization:** VEX vulnerability `@id` URLs are reduced to plain IDs
- **Dashboard:** `effective_vulnerabilities = total - suppressed_by_vex`

### SBOM scoping (#350)

A VEX statement asserts the status of a vulnerability **for a product** — the deliverable an SBOM describes — not for a component in general. Justifications like `vulnerable_code_not_in_execute_path` are reachability claims about *one* product: project A may never call the vulnerable function while project B, with the identical library version, is exploitable. BOMHort therefore scopes every statement to an SBOM (`vex_statements.sbom_id`, migration `018`):

1. **Explicit:** `POST /api/v1/sboms/upload?sbom_id=<uuid>` scopes every statement in the uploaded VEX document to that SBOM.
2. **Automatic:** the statement's OpenVEX product `@id` is resolved against `sboms` — by `sbom_id`, normalised `source_repo` URL (#332), `document_namespace` or `document_name`. `products[].subcomponents[]` are supported: the subcomponent purl matches `vulnerabilities.purl`, the product identifies the SBOM.
3. **Fallback:** no match → the statement is stored unscoped (`sbom_id = ''`) with a worker warning. Unscoped statements suppress **nothing**: without a resolved product they make no verifiable claim about any SBOM — there is no fleet-wide VEX scope.

**VEX rescue (migration `020`):** VEX and SBOM files land in arbitrary order. A statement whose product SBOM had not been ingested yet fails resolution and is stored unscoped — but its OpenVEX product `@id` is persisted (`vex_statements.product_ref`). After every successful SBOM ingest the parsing worker re-resolves all unscoped statements and scopes those whose product now exists, turning the ordering problem into a short delay. A statement naming a product with **no subcomponents** covers the whole product: it is stored product-wide (`product_purl = '*'`) and matches every component of its SBOM; a subcomponent-pinned statement keeps its component purl.
**Alias matching (migration `019`):** the same flaw carries several identifiers (OSV reports `GHSA-…` with alias `CVE-…`). Findings store the OSV alias list (`vulnerabilities.aliases`), and every suppression join matches a statement when its `vuln_id` equals the finding's `vuln_id` **or** appears in its aliases — a statement written about the CVE suppresses the finding stored under its GHSA id. The same alias list is exposed to clients (#412): every finding carries `cve_id` and `aliases`, and lookups by id accept any alias, so `CVE-2024-45338` finds a finding stored as `GO-2024-3333`.

Every suppression join is scope-aware: a statement applies iff its `sbom_id` matches the finding's SBOM; among the matching statements the latest-wins rule applies (#335). The UI surfaces statements as a **VEX tab** in the SBOM detail view; there is no fleet-wide VEX page (the `/api/v1/vex/statements` endpoint remains for automation).

## CVE Refresher

Lightweight daily CronJob that queries all unique PURLs (~20k) against the OSV API in 1000-PURL batch chunks, deduplicates against existing vulnerabilities, and inserts new findings — without re-scanning all SBOMs.

## OSV Integration

- **Endpoint:** `POST https://api.osv.dev/v1/querybatch`
- **Batch Limit:** 1000 PURLs per request
- **Rate Limiting:** Token bucket (10 req/s, burst 5)
- **Retry:** Exponential backoff on HTTP 429/503
- **Fixed version:** An OSV entry lists the fixes of every package and release line it affects (`stdlib` fixed in `1.21.9` and `1.22.2`, `golang.org/x/net` in `0.23.0`). A finding's `fixed_version` is read from the entry's `affected[]` for that finding's package only, from the range that covers the package's version (SemVer ranges and the apk/dpkg/rpm `ECOSYSTEM` ranges). When that range cannot be evaluated (an `ECOSYSTEM` range without a comparator, such as PyPI or Maven), it is the package's first listed fix: the release line is not guessed. An interval that ends in `last_affected` has no fix and stores an empty `fixed_version`.
- **Versionless PURLs** (`pkg:npm/next@`, `pkg:pypi/jinja2`) are not queried: osv.dev answers them with every advisory the package ever had, not the ones that affect the installed version. Such a package gets no OSV findings until its SBOM carries a version.

## License Governance

- **License Policy** (`license-policy.json`): Defines permissive vs. copyleft classifications
- **License Exceptions** (`license-exceptions.json`): Empty by default; explicit organization-managed blanket or package/license/project rules. No CNCF download or implicit global approval. Configure through `licenseExceptions.custom`, your own ConfigMap (`existingConfigMap`), or an https / `s3://` URL (`source`). API and workers reload the rules every `refreshInterval`; when they change, a `license_recheck` job re-evaluates the stored compliance results of every SBOM already ingested — no restart, no re-scan. See [Retroactive application](../license-exceptions/#retroactive-application).
- **Argo CD / GitOps:** Git-backed Helm values update the exception ConfigMap only; the pods pick it up without a rollout. Deploy matching chart and API/worker image revisions. See [Argo CD deployment](../license-exceptions/#argo-cd-gitops).
- **Permissive licenses** (MIT, Apache-2.0, BSD) are **never** tracked as non-compliant
- **Visual:** Green = exempted copyleft, Red = violation, Orange = exempted in dependency tree

## SBOM Parsers

BOMHort supports **multiple SBOM formats** through a format-detection dispatch layer (`internal/sbom`):

| Format | Detection | Parser |
|--------|-----------|--------|
| SPDX 2.3 JSON | `spdxVersion` field present | Built-in (`internal/spdx`) |
| In-toto envelope (SPDX) | `predicateType` contains "spdx" | Built-in (`internal/spdx`) |
| SPDX 3.0.1 JSON-LD | `@context` references `spdx.org/rdf/3.x` | protobom (`internal/protobomparser`), always |
| CycloneDX 1.0–1.7 JSON | `bomFormat: "CycloneDX"` | Built-in (`internal/cyclonedx`) |
| All above via protobom | (opt-in) | `internal/protobomparser` |

**File extensions recognized:** `.spdx.json`, `.cdx.json`, `.json` (any JSON file — format auto-detected at parse time)

Files starting with a configurable prefix (`SBOM_IGNORE_PREFIX`, default `_`) are skipped during local filesystem scanning. Config files (`license-policy.json`, `license-exceptions.json`, `project-groups.json`) are always excluded.

Two parser backends are available:

- **Built-in (default)** — Lightweight, high-performance parsers using `goccy/go-json`. Zero additional dependencies. Best for production with known formats.
- **Protobom** — Uses [github.com/protobom/protobom](https://github.com/protobom/protobom) for maximum format coverage. Always used for SPDX 3 (JSON-LD), which the built-in parsers do not understand. Enable for all formats with `USE_PROTOBOM=true`.

Both backends use `internal/sbomname` to replace empty or temporary (`tmp.*`)
document names with an unambiguous described root package and version, or a source
label when no usable root exists. Meaningful names, raw SBOM bytes, source identity,
and package data are preserved. This is applied during ingestion and stored in
`document_name`; existing records need re-processing. Exact project-scoped license
exceptions use the resolved name, while S3 project grouping remains source-based.

See the [Parsers documentation](/docs/development/parsers/) for configuration details,
fallback rules, upgrade implications, and trade-offs.

## License Resolution

For packages with `NOASSERTION`, `NONE` or empty licenses (common in container-image SBOMs generated by Syft), the parsing worker tries to resolve the license before the data is written to ClickHouse. Resolution runs in two passes: first the **GitHub resolver** (source repositories), then the **package-registry resolvers** (npm, NuGet, deps.dev, Packagist, PyPI) for whatever is still unknown. Each pass can be disabled independently (`SKIP_GITHUB_RESOLVE`, `SKIP_NPM_RESOLVE`, `SKIP_NUGET_RESOLVE`, `SKIP_DEPSDEV_RESOLVE`, `SKIP_PACKAGIST_RESOLVE`, `SKIP_PYPI_RESOLVE`).

Every package records where its license came from, or why it is still unknown (`sbom_packages.package_license_sources`). The full list of heuristics, what is deliberately not guessed, and the tests that pin each decision are on the [License Resolution](/docs/license-resolution/) page.

### GitHub (source repositories)

The GitHub resolver maps a PURL to a repository and asks the GitHub API for its license, using multiple strategies:

1. **Direct PURL extraction** — `pkg:golang/github.com/{owner}/{repo}` → `github.com/{owner}/{repo}`
2. **Well-known Go module mappings** (50+ entries) — Maps non-GitHub import paths to their GitHub repos:
   - `golang.org/x/*` → `github.com/golang/*`
   - `gopkg.in/yaml.v3` → `github.com/go-yaml/yaml`
   - `go.uber.org/zap` → `github.com/uber-go/zap`
   - `k8s.io/client-go` → `github.com/kubernetes/client-go`
   - `oras.land/oras-go` → `github.com/oras-project/oras-go`
   - `dario.cat/mergo` → `github.com/darccio/mergo`
   - `pkg:golang/stdlib` (Go standard library, emitted by Syft and others) → `github.com/golang/go`
   - And many more (see `internal/github/purl.go`)
3. **Fallback to `/license` endpoint** — If the repo API returns `NOASSERTION`, the dedicated `/repos/{owner}/{repo}/license` endpoint is tried (it does deeper file analysis)
4. **License-text classification** — If GitHub only labels the file as `Other` (custom preamble, reformatted whitespace, unusual copyright line), the returned license text is classified locally by matching distinctive phrases of common OSS licenses (`internal/licensetext`) and mapped to an SPDX ID
5. **Static overrides** — For repos where even that fails, manually verified overrides are applied (e.g., `opencontainers/go-digest` → Apache-2.0, `shopspring/decimal` → MIT)

Results are cached in-memory per worker and persisted to the `github_license_cache` and `github_repo_metadata` ClickHouse tables for cross-worker reuse.

{{% alert title="The mapping only works in one direction" color="warning" %}}
Strategy 2 exists because an import path and its repository routinely share no
text at all — `gopkg.in/yaml.v3` lives in `go-yaml/yaml`. Any read path that
needs to go from a repository *back* to its packages (the archived-repos view,
`GET /api/v1/packages/archived`) must therefore apply the same table, not match
`purl LIKE '%repo%'`: that finds only packages whose import path happens to
spell out their repository, and silently skips exactly the ones the table was
written for. `github.WellKnownModuleMappings` exports it for the query layer,
and a round-trip test asserts the two stay in agreement.
{{% /alert %}}

### Package registries (npm, NuGet, deps.dev, Packagist, PyPI)

Packages that are still unknown after the GitHub pass are offered to the registry resolvers. Each resolver only handles PURLs for supported ecosystems and requires no authentication. npm and NuGet are throttled to **5 req/s (burst 10)** per worker; deps.dev uses its batch endpoint and is throttled to **2 batch requests/s (burst 4)** per worker.

| Registry | PURL | Strategy |
|---|---|---|
| **npm** | `pkg:npm/{name}@{version}` | `GET registry.npmjs.org/{name}/{version}` → `license` field of the version manifest (string, legacy `{"type": …}` object, or deprecated `licenses` array). Without a version, the `latest` dist-tag is used. |
| **NuGet** | `pkg:nuget/{id}@{version}` | NuGet V3 API: registration leaf → catalog entry → `licenseExpression`. Legacy packages without `licenseExpression` fall back to (a) a well-known OSI `licenseUrl` mapped to an SPDX ID, or (b) a `licenseUrl`/`projectUrl` pointing at a GitHub repo, which is delegated to the GitHub resolver. Packages that only ship a license file inside the `.nupkg` (`aka.ms/deprecateLicenseUrl`) or proprietary EULAs remain unresolved. |
| **deps.dev** | `pkg:maven/*`, `pkg:pypi/*`, `pkg:cargo/*`, `pkg:golang/*`, `pkg:nuget/*`, `pkg:npm/*` | deps.dev version batch API (`POST api.deps.dev/v3alpha/versionbatch`) returns the declared licenses per version (`licenseDetails`). An entry deps.dev mapped to SPDX is used as is; a `non-standard` one is recovered from its raw text (POM `<name>`, PyPI classifier) via `license.Normalize` — `The Apache Software License, Version 2.0` → `Apache-2.0`, `Eclipse Distribution License - v 1.0` → `BSD-3-Clause` — and anything unrecognised becomes `LicenseRef-<name>`, so it is reported as **unapproved** instead of NOASSERTION. URL-only entries are ignored. Multiple licenses are joined with `AND`. A PURL without a usable version (`pkg:pypi/requests`, `…@unknown`, `${project.version}`) resolves via the package's default (latest) version — a heuristic, since licenses rarely change between releases; it is cached as `SYSTEM:name@*`. Composer is not supported by deps.dev. |
| **Packagist** | `pkg:composer/{vendor}/{name}@{version}` | `GET repo.packagist.org/p2/{vendor}/{name}.json` (tagged releases, composer/2.0 minified format) or `~dev.json` (branches). A dev branch (`dev-main`, `1.x-dev`) or unknown version uses the newest stable release (`+latest`). The `license` array is joined with `OR` (Composer semantics). |
| **PyPI** | `pkg:pypi/{name}@{version}` | `GET pypi.org/pypi/{name}/{version}/json`. Precedence: PEP 639 `license_expression` → unambiguous trove classifier → short free-text `license` field → first unmapped classifier as `LicenseRef-…`. Runs after deps.dev. Without a version the latest release is used; a concrete version missing on PyPI is **not** resolved via latest, since it is probably a private package with the same name. |

Results (including negative ones, with their reason) are cached in-memory and persisted to the `registry_license_cache` table, keyed by `(registry, package@version)`, so a package version is looked up at most once across all workers and restarts.

{{% alert title="Important" color="warning" %}}
License resolution runs **before** the ClickHouse insert so that `sbom_packages.package_licenses` contains the resolved values from the start. This ensures the dependency tree API returns correct licenses without requiring a separate join or lookup.
{{% /alert %}}

## Original Document Store (Tier-2 Fidelity)

ClickHouse is tuned as an **analytical** store: `sbom_packages` holds the dependency tree as parallel `Array()` columns, which is ideal for search and aggregation but drops most document-level detail (copyright text, supplier/originator, external references, formatting). To hand back the *exact* document later — download, enriched export, re-signing (#255) — the parsing worker captures the original bytes at ingest (#256).

```
Parsing Worker                                  Blob store              ClickHouse
──────────────                                  ──────────              ──────────
read source ──▶ sha256 ──▶ gzip ──▶ Put(<sbom_id>/<name>.gz) ──▶ s3://bucket/_bomhort/originals/…
                                                     or  fs://<sbom_id>/<name>.gz
                                     └──▶ INSERT document_store (ref, sha256, size, stored_size)
                                                    ──▶ then sboms, sbom_packages, …
API Gateway
───────────
GET /sboms/{id}/download ──▶ document_store? ──▶ GetEncoded(ref) ──▶ pass gzip through (Accept-Encoding: gzip)
                                  │                              └── else Get(ref) ──▶ gunzip ──▶ stream
                                  └── none / unreadable ──▶ fall back to source_file
```

**Design decisions**

- **Bytes never go into ClickHouse.** MB-scale blobs in a MergeTree bloat parts and slow merges. `document_store` holds only `(sbom_id, cluster, source_file, storage_backend, storage_ref, sha256_hash, size_bytes, content_type, content_encoding, stored_size_bytes)` as a `ReplacingMergeTree(stored_at)` keyed by `sbom_id`.
- **Originals are gzip-compressed at rest.** SBOM JSON is extremely repetitive (PURLs, license ids, hashes) and shrinks 6–10× even at `gzip.BestSpeed`, which is what the worker uses so the ingestion hot path pays a few ms per document rather than a few hundred. The `.gz` suffix on the reference is the encoding marker — a reader never needs the ClickHouse row to decode a blob. `sha256_hash`/`size_bytes` always describe the *original* bytes (that is the integrity contract), `stored_size_bytes` is what the object actually occupies.
- **Downloads pass the compressed bytes straight through.** If the client sends `Accept-Encoding: gzip` (every browser, `curl --compressed`) the gateway streams the stored object as-is with `Content-Encoding: gzip` — no decompression on the gateway, 6–10× less on the wire. Clients that don't accept gzip get the decoded original; both variants carry the same `ETag`/`X-BOMHort-SHA256` of the decoded bytes.
- **Re-ingest replaces, it doesn't accumulate.** A second capture for the same `sbom_id` supersedes the `document_store` row (`ReplacingMergeTree`) *and* deletes the previous blob once the new one is durable, so re-processing never leaves orphans behind. The S3 backend refuses to delete anything outside its own prefix as a guard against a misconfigured `ORIGINAL_STORE_S3_PREFIX` pointing at ingestion sources.
- **Memory: one buffer, not two.** `sbom.Parse` already needs the whole document in memory; the worker reads the source exactly once and hands the same buffer to the parser and the capture. The compressed copy adds ~10–15 % on top for the duration of the `Put`.
- **Two backends, one interface** (`internal/docstore`): `s3` writes to a configured bucket under a reserved prefix (default `_bomhort/originals/`, skipped by the ingestion watcher so originals are never re-ingested); `fs` writes atomically (temp file + rename) below a directory — a PVC shared by workers and gateway for air-gapped setups. References are opaque (`s3://…`, `fs://…`), so the gateway resolves them without knowing how they were produced. Compression lives in the shared layer above both, so a new backend only has to move bytes.
- **Capture happens before any ClickHouse insert.** If the blob store is unavailable the job fails; the watcher re-enqueues the file on its next run (a failed job's hash no longer counts as known), and the retry starts clean because the `sboms` row — the idempotency guard's input — is the last row a job writes.
- **The worker computes the sha256 itself.** S3-discovered jobs carry the bucket ETag as their dedup hash, which is not a sha256 (and never is for multipart uploads).
- **Download stays backward compatible.** `GET /api/v1/sboms/{id}/download` prefers the stored original (with `ETag`, `X-BOMHort-SHA256`, `X-BOMHort-Original: true`) and falls back to re-reading `source_file` for SBOMs ingested before this feature or with the store disabled.
- **Single capture point covers push uploads too.** `POST /api/v1/sboms/upload` only stages the file and enqueues a job; the worker reads that same file, so pushed and pulled SBOMs are treated identically.

Configuration: `ORIGINAL_STORE_BACKEND=auto|s3|fs|none` (`auto` → `s3` when S3 buckets are configured, else `fs` when `ORIGINAL_STORE_FS_PATH` is set, else `none`), `ORIGINAL_STORE_S3_BUCKET`, `ORIGINAL_STORE_S3_PREFIX`, `ORIGINAL_STORE_FS_PATH`. See the [Deployment Guide](/docs/deployment/#original-document-store) for Helm values.

{{% alert title="Forward-only" color="warning" %}}
Originals can only be captured at ingest. SBOMs ingested before this feature was enabled, or while `ORIGINAL_STORE_BACKEND=none`, are permanently limited to the parsed representation — a full re-ingestion is the only way to back-fill them.
{{% /alert %}}

## Angular UI

13 lazy-loaded routes with virtual scrolling, OnPush change detection, dark mode toggle, and CSS custom properties theming. Includes package search with fuzzy name matching and paginated detail views. External `custom-theme.css` and `ui-config.json` are mountable without rebuild.
