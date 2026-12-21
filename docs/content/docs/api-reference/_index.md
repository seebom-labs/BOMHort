---
title: "API Reference"
linkTitle: "API Reference"
type: docs
weight: 3
description: >
  Complete REST API reference for the BOMHort API Gateway. Essential for headless deployments, CI/CD integrations, and custom tooling.
---

{{% alert title="Mostly Read-Only API" color="info" %}}
The BOMHort API is primarily **read-only** (GET endpoints). One write endpoint exists — [`POST /api/v1/sboms/upload`](#post-apiv1sbomsupload) for push-model CI/CD ingestion — and it is disabled unless `AUTH_ENABLED=true`, regardless of the global auth default.
{{% /alert %}}

{{% alert title="Asking these questions from an AI agent" color="info" %}}
The [MCP server](/docs/mcp/) wraps a subset of these endpoints as Model Context Protocol tools, so an agent can query a BOMHort instance without a REST integration being written first. It is read-only, and it adds no endpoints — it *calls* the ones documented here.
{{% /alert %}}

## Base URL

```
http://<api-gateway-host>:8080/api/v1
```

In headless mode (Helm: `ui.enabled: false`), only the API Gateway is deployed. All endpoints remain the same.

## Authentication

Authentication is **fully optional** and disabled by default. Enable it via the `AUTH_ENABLED=true` environment variable on the API Gateway. See the [Deployment Guide](/docs/deployment/#7-api-authentication-optional) for full setup instructions.

### Two modes (combinable)

**Service Token** — single shared secret, typically used by upstream proxies (oauth2-proxy, Kong, custom auth gateways):

```bash
# Either header works:
curl -H "Authorization: Bearer <service-token>" \
  https://api.bomhort.example.com/api/v1/stats/dashboard

curl -H "X-Service-Token: <service-token>" \
  https://api.bomhort.example.com/api/v1/stats/dashboard
```

**API Keys** — pre-shared keys for direct API consumers (CI/CD pipelines, scripts). Can be configured as a flat list (`API_KEYS`) or as **named, scoped API keys** (`API_KEYS_JSON` or Helm `apiGateway.auth.apiKeys[]`):

```bash
curl -H "X-API-Key: <api-key>" \
  https://api.bomhort.example.com/api/v1/stats/dashboard
```

When using named, scoped API keys (#456), each credential has a name and an optional scope restricting allowed `origins`, `clusters`, `namespaces`, or `projects`. On upload (`POST /api/v1/sboms/upload`):
- If an upload parameter is omitted and the key's scope defines a single allowed value (e.g. `origins: ["ci"]`), that value is automatically applied as the default.
- If an upload parameter violates the key's scope restrictions, the request is rejected with `403 Forbidden` naming the credential (`credential "ci-key" is not permitted for origin "manual"`). Secrets are never leaked in error responses or startup logs.
- The key's name is recorded in `uploaded_by` for full attribution.

### Public endpoints (always accessible)

Even when authentication is enabled, the following endpoints bypass auth so Kubernetes probes and CORS preflight work:

| Endpoint | Reason |
|----------|--------|
| `/healthz` | K8s health check (legacy, always 200) |
| `/livez` | Liveness probe (always 200 if process alive) |
| `/readyz` | Readiness probe (pings ClickHouse, 503 if unavailable) |
| `/.well-known/tea` | TEA automated service discovery ([RFC 8615](/docs/tea/)) |
| `OPTIONS *` | CORS preflight |

### Responses

| Status | Condition |
|--------|-----------|
| `200 OK` | Auth disabled, or valid token/key presented |
| `401 Unauthorized` (with `WWW-Authenticate: Bearer realm="bomhort"`) | Auth enabled, no credential sent |
| `401 Unauthorized` | Auth enabled, invalid token/key |

{{% alert title="Security" color="info" %}}
All credential comparisons are constant-time (`crypto/subtle.ConstantTimeCompare`) to prevent timing attacks. Failed auth attempts are logged with sanitized client IPs.
{{% /alert %}}

## Common Patterns

### Request ID

Every response carries an `X-Request-ID` header (exposed to browsers via CORS). A client-supplied `X-Request-ID` of at most 64 characters is echoed after control characters are stripped; otherwise a UUID is generated. The ID appears in the access log (method, path, status, duration, client IP — never headers, query strings or bodies) and in error log lines, so quote it when reporting a problem.

### Pagination

Paginated endpoints accept:

| Parameter | Type | Default | Max | Description |
|-----------|------|---------|-----|-------------|
| `page` | uint64 | 1 | — | Page number (1-based) |
| `page_size` | uint64 | 50 | 500 | Items per page |

Paginated responses return:

```json
{
  "data": [...],
  "total": 1234,
  "page": 1,
  "page_size": 50
}
```

### Dependency scope

Every finding that points at a package carries where that package sits in the
SBOM's dependency graph, so a CVE or a copyleft license in a library you pull
in yourself reads differently from one five levels down:

| `dependency_scope` | `dependency_depth` | Meaning |
|--------------------|--------------------|---------|
| `root` | `0` | The product the SBOM describes (SPDX `DESCRIBES` target, CycloneDX `metadata.component`) |
| `direct` | `1` | Declared directly by the product |
| `transitive` | `≥ 2` | Pulled in by another dependency; the depth is the shortest path from the root |
| `unknown` | omitted | The SBOM carries no relationship graph (flat package list) or several candidate roots, or the row was ingested before BOMHort recorded depths (migration `025`) |

Depth is computed once at parse time from the document's relationships
(`DEPENDS_ON`, `DEPENDENCY_OF`, `CONTAINS`, CycloneDX `dependsOn`, …) and stored
per package; nothing is re-derived at query time. Endpoints that list
vulnerabilities accept `?scope=root|direct|transitive|unknown` to filter on it —
an invalid value is a `400`. Rows ingested before the column existed show up as
`unknown` until `make re-scan`.

The scope is only as good as the document: a generator that lists every module
as a `DEPENDS_ON` of the root (a star-shaped graph, common for Go module SBOMs)
yields `direct` for all of them, because that is what the SBOM states. BOMHort
reports the declared graph and does not second-guess it.

### Vulnerability ids and aliases {#vulnerability-ids}

New scans fold osv.dev records whose IDs or `aliases` overlap into one finding
per full PURL (including transitive overlaps). The highest-severity record
supplies the metadata, with CVSS score, summary and then the lexicographically
smallest ID as tie-breakers; an empty summary and missing affected-range data
and CWE ids are filled from other group members without concatenating duplicate
affected ranges. Discarded IDs remain in `aliases` and continue to match VEX
and searches. The CVE refresher skips an already stored primary ID, but may add
a better primary record whose ID was previously stored only as an alias. It
reuses cached OSV records when their `modified` timestamp matches; if a stored
alias cannot be revalidated, the related candidate is skipped rather than
risking a duplicate. It does not rewrite or delete historical rows; a full
re-scan is required to clean legacy duplicates.

For Go, npm, PyPI and most other ecosystems OSV's primary id is `GHSA-…`, `GO-…` or `PYSEC-…`; the CVE is only one of its aliases (#412). Every finding therefore carries three id fields:

| Field | Description |
|-------|-------------|
| `vuln_id` | The id OSV stores the finding under. Stable; use it to re-query OSV. |
| `cve_id` | The CVE of the same flaw: `vuln_id` itself when that is a CVE, else the CVE among `aliases` (the smallest one in the rare case of several). Omitted when the flaw has no CVE, and for a distribution advisory that fixes several CVEs (see `aliases`). |
| `aliases` | Every other OSV id of the flaw, sorted. Omitted when OSV lists none. osv.dev's distribution records (`DEBIAN-CVE-…`, `DSA-…`, `UBUNTU-CVE-…`, `ALPINE-CVE-…`, `RHSA-…`, `RLSA-…`) name their CVE only under OSV's `upstream`; when `upstream` names exactly one CVE, its ids are included too (#882). An advisory that fixes several CVEs (many `DSA-…`, `DLA-…`, `USN-…` and `RHSA-…` records) is not another name of any one of them, so its CVEs are not added: a VEX statement or KEV listing for one of them does not decide the advisory. Findings stored before this get the ids on the next `cve-refresher` run. |

They appear on `/api/v1/vulnerabilities`, `/api/v1/sboms/{id}/vulnerabilities`, `/api/v1/projects/{name}/vulnerabilities`, the vulnerability facet of `/api/v1/search`, and on VEX statements (where `vuln_id` stays the id the VEX author wrote and `aliases` come from the findings it matches). Lookups accept **any** of the names: `/api/v1/vulnerabilities/CVE-2024-45338/affected-projects` finds the findings stored as `GO-2024-3333`, and search matches aliases. Older API versions returned `vuln_id` only; clients that ignore the new fields are unaffected.

Single-CVE upstream records also include the canonical `CVE-…` alias when
only a distribution-prefixed id is supplied. The upgrade backfill does not
require stored `osv_json`: it fetches the upstream ids from OSV and preserves
the original finding's other fields, including its discovery time.

### Advisory source and status {#advisory-source}

Findings carry where they came from. With no [advisory feeds](../advisory-feeds/) configured every finding is `osv`.

| Field | Description |
|-------|-------------|
| `advisory_source` | `osv` when osv.dev reported the finding (every finding stored before migration `029` included), else the name of the `ADVISORY_SOURCES` feed that decided it. Always present. |
| `advisory_status` | The feed's status: `affected`, `under_investigation`, `pending_upstream_fix`, `fix_not_planned` or `not_affected`. Omitted for osv.dev findings. A feed's `fixed` verdict produces no finding, so it never appears here. |
| `advisory_components` | Where in the image the feed locates the vulnerable file: `[{"purl", "location", "architecture"}]`. Omitted when the feed does not say. |

A `not_affected` finding is also recorded as a VEX statement authored by the feed (`vex_author` = the feed name), so `vex_status` reads `not_affected` and the effective counts exclude it like any OpenVEX suppression. The fields appear on `/api/v1/vulnerabilities`, `/api/v1/sboms/{id}/vulnerabilities` and `/api/v1/projects/{name}/vulnerabilities`; clients that ignore them are unaffected.

### Public exploit code {#exploit-code}

Every finding says whether public exploit code exists for its CVE — the signal between "theoretically exploitable" and "exploited in the wild": a [Nuclei](https://github.com/projectdiscovery/nuclei-templates) template, a [Metasploit](https://github.com/rapid7/metasploit-framework) module or an [Exploit-DB](https://www.exploit-db.com) entry. The `cve-refresher` refreshes the three indexes daily (see [Deployment](/docs/deployment/#public-exploit-code)); a finding is matched by its `vuln_id` **or** any alias, so a finding stored as `GHSA-…` picks up exploits filed under its CVE.

| Field | Description |
|-------|-------------|
| `exploit_available` | `true` when at least one exploit is known. Always present. |
| `exploit_sources` | The sources that have one, in the order `nuclei`, `metasploit`, `exploitdb`. Omitted when none. |
| `exploits` | One entry per exploit: `source`, `ref` (template path, module name or EDB-ID), `url` (its public page) and `title`. Metasploit `exploit/` modules come before `auxiliary/` ones; detection-only modules (`auxiliary/scanner/`) are not counted. Omitted when none. |

```json
"exploit_available": true,
"exploit_sources": ["nuclei", "metasploit"],
"exploits": [
  {"source": "nuclei", "ref": "http/cves/2021/CVE-2021-44228.yaml",
   "url": "https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2021/CVE-2021-44228.yaml",
   "title": "Apache Log4j2 Remote Code Injection"},
  {"source": "metasploit", "ref": "exploit/multi/http/log4shell_header_injection",
   "url": "https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/multi/http/log4shell_header_injection.rb",
   "title": "Log4Shell HTTP Header Injection"}
]
```

The fields appear on `/api/v1/vulnerabilities` (and its cluster/namespace variants), `/api/v1/sboms/{id}/vulnerabilities`, `/api/v1/projects/{name}/vulnerabilities` and the CSV report. Each of these accepts `?exploit=available` to keep only findings with public exploit code; any other value is a `400`. The signal is looked up at query time, so a template published today shows on findings ingested months ago without a re-scan, and an entry removed upstream disappears with the next refresh.

### CISA KEV catalogue {#cisa-kev}

Every finding reports whether its CVE (matched by `vuln_id` or any alias) appears in the CISA Known Exploited Vulnerabilities (KEV) catalogue. KEV-listed findings are sorted first by default within each severity level.

| Field | Description |
|-------|-------------|
| `kev_listed` | `true` when the finding's CVE is listed in the current KEV snapshot. Always present. |
| `kev_date_added` | Date (`YYYY-MM-DD`) the CVE was added to KEV. Omitted when not listed. |
| `kev_due_date` | Remediation due date (`YYYY-MM-DD`, BOD 22-01). Omitted when not listed. |
| `kev_ransomware` | `true` when known to be used in ransomware campaigns. Omitted when false. |
| `kev_required_action` | Required remediation action from the KEV catalogue. Omitted when not listed. |
| `kev_sources` | Catalogue sources that list this CVE (e.g. `["cisa"]`). Omitted when not listed. |

Pass `?kev=true` on `/api/v1/vulnerabilities`, `/api/v1/sboms/{id}/vulnerabilities`, `/api/v1/projects/{name}/vulnerabilities`, or `/api/v1/reports/vulnerabilities?format=csv` to keep only KEV-listed findings (`400` on invalid values). `GET /api/v1/stats/dashboard` and `GET /api/v1/projects/{name}` also return `kev_count`.

`GET /api/v1/kev/status` reports the catalogue sync state per source (`enabled`, overall `state`, and each source's `state`, `catalog_version`, `date_released`, `entry_count`, `last_attempt_at`, `last_success_at`, `last_result`, and `last_error`) so alerting clients can tell "no finding is on KEV" from "KEV has not been loaded or failed to sync". Possible `state` values are `ok`, `sync_failed`, `missing`, and `disabled`.

### EPSS scores {#epss}

Every finding whose CVE has an [EPSS](https://www.first.org/epss/) score carries it (#64): FIRST's estimate of the probability that the CVE is exploited in the wild within the next 30 days. CVSS says how bad a flaw would be; EPSS says how likely it is to be used. The `cve-refresher` downloads the daily feed (see [Deployment](/docs/deployment/#epss-scores)); a finding is matched by its `vuln_id` **or** any alias, so a finding stored as `GO-…` or `GHSA-…` gets the score of its CVE. Only the newest stored day is used.

| Field | Description |
|-------|-------------|
| `epss_score` | Probability of exploitation in the next 30 days, `0`–`1`. When the finding's ids name several scored CVEs, the highest. |
| `epss_percentile` | Rank of that score among all scored CVEs, `0`–`1` (`0.95`: higher than 95 % of CVEs). |
| `epss_date` | The day the score was published (`YYYY-MM-DD`). |
| `epss_model_version` | The EPSS model that produced the score. Scores of different models are not comparable, so compare scores over time only within one model. |

All four are omitted when the finding has no score (no CVE, a CVE EPSS does not cover yet, or no feed downloaded), so "unscored" is never confused with a score of `0`. Whether scores are loaded at all is reported by [`GET /api/v1/epss/status`](#epss-status).

```json
"epss_score": 0.01072,
"epss_percentile": 0.66308,
"epss_date": "2026-12-09",
"epss_model_version": "v2026.06.15"
```

`?sort=epss_score` on the finding listings orders by score, highest first; unscored findings come last, in the default order.

#### GET /api/v1/epss/status {#epss-status}

Whether EPSS scores are loaded, so a client can tell "EPSS is not loaded" from "this CVE has no score". Each `cve-refresher` run records the outcome of its EPSS sync.

```json
{
  "state": "sync_failed",
  "score_date": "2026-12-09",
  "model_version": "v2026.06.15",
  "score_count": 423977,
  "last_result": "failed",
  "last_attempt_at": "2026-12-10T06:00:00Z",
  "last_success_at": "2026-12-09T06:00:00Z",
  "last_error": "fetch: index download: HTTP 503"
}
```

| Field | Description |
|-------|-------------|
| `state` | `ok` (scores loaded, last sync fine), `missing` (no scores stored yet), `sync_failed` (the last sync failed; the stored day, if any, is still served) or `disabled` (`SKIP_EPSS=true`). |
| `score_date`, `model_version`, `score_count` | The day served on findings. Omitted (`score_count` `0`) when none is stored. |
| `last_result` | The newest sync: `loaded` (a new day was stored), `unchanged` (the feed's day was already stored), `failed` or `skipped` (`SKIP_EPSS=true`). |
| `last_attempt_at`, `last_success_at` | The newest sync and the newest `loaded` or `unchanged` one, RFC 3339 UTC. Omitted when there is none. |
| `last_error` | Why the newest sync failed, without the feed URL. Only set when `last_result` is `failed`. |
### Error Responses

All errors return:

```json
{
  "error": "Human-readable error message"
}
```

| HTTP Status | Meaning |
|-------------|---------|
| 400 | Bad Request — invalid parameters (malformed UUID, missing required query param) |
| 429 | Too Many Requests — rate limit exceeded (100 req/10s per IP) |
| 500 | Internal Server Error — database or processing failure |

### Rate Limiting

- **100 requests per 10 seconds** per source IP (`RATE_LIMIT_MAX`, `0` disables it — only for tests)
- Returns `429 Too Many Requests` when exceeded
- No `Retry-After` header (client should implement exponential backoff)
- The source IP is `X-Real-IP` if set, else the **last** `X-Forwarded-For` entry, else the TCP peer. The bundled nginx sets both from the connecting address; a different proxy in front of the gateway must do the same, otherwise clients share one bucket (or, if the proxy forwards client-supplied headers unchanged, can spoof their own).

---

## Health

### `GET /healthz`

Health check endpoint for Kubernetes probes.

**Response:** `200 OK`
```json
{"status": "ok"}
```

### `GET /livez`

Liveness probe. Returns `200 OK` as long as the API Gateway process is running. Used by Kubernetes to determine if the pod should be restarted.

**Response:** `200 OK`
```json
{"status": "ok"}
```

### `GET /readyz`

Readiness probe. Pings ClickHouse to verify database connectivity. Returns `503 Service Unavailable` if the database is unreachable. Kubernetes uses this to remove the pod from service endpoints until it recovers.

**Response (healthy):** `200 OK`
```json
{"status": "ok"}
```

**Response (unhealthy):** `503 Service Unavailable`
```json
{"error": "ClickHouse unavailable"}
```

---

## Dashboard & Statistics

### `GET /api/v1/stats/dashboard`

Aggregated platform statistics for the dashboard view. Accepts the [ownership filters](#get-apiv1vulnerabilities) (`cluster`, `namespace`, `project`, `parent`, `tag`, #459) and `origin` (#455); every count is then limited to the matching SBOMs, except `new_vulns_since_refresh` and `archived_repos_count`, which are always instance-wide.

**Response:** `200 OK`
```json
{
  "total_sboms": 142,
  "total_packages": 18743,
  "total_vulnerabilities": 892,
  "effective_vulnerabilities": 756,
  "suppressed_by_vex": 136,
  "critical_vulns": 23,
  "high_vulns": 187,
  "medium_vulns": 412,
  "low_vulns": 270,
  "scope_breakdown": {
    "direct":     { "total": 301, "critical": 9,  "high": 70,  "medium": 150, "low": 72 },
    "transitive": { "total": 480, "critical": 12, "high": 101, "medium": 221, "low": 146 },
    "unknown":    { "total": 111, "critical": 2,  "high": 16,  "medium": 41,  "low": 52 }
  },
  "license_breakdown": {
    "permissive": 16755,
    "copyleft": 312,
    "unapproved": 41,
    "unknown": 18
  },
  "exempted_packages": 14,
  "total_vex_statements": 42,
  "last_cve_refresh": "2026-05-20T03:00:00Z",
  "new_vulns_since_refresh": 3,
  "archived_repos_count": 7,
  "origin_breakdown": {
    "cluster-scan": 98,
    "ci": 40,
    "vendor": 4
  }
}
```

`origin_breakdown` counts the matching SBOMs per [origin](#post-apiv1sbomsupload)
(#455). SBOMs without an origin are not listed, and the field is omitted when no
matching SBOM has one.

`scope_breakdown` splits the severity counts by dependency scope (`root`,
`direct`, `transitive`, `unknown`); the UI's dashboard renders it as one
severity chart per scope, each linking to `/vulnerabilities?scope=…`.

### `GET /api/v1/stats/dependencies`

Top-N most used dependencies across all projects.

**Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `limit` | uint64 | 50 | Number of top dependencies to return (max 500) |

**Response:** `200 OK`
```json
{
  "total_unique_deps": 4521,
  "top_dependencies": [
    {
      "package_name": "golang.org/x/net",
      "purl": "pkg:golang/golang.org/x/net",
      "project_count": 87,
      "versions": ["v0.23.0", "v0.24.0", "v0.25.0"],
      "vuln_count": 2
    }
  ]
}
```

### `GET /api/v1/stats/version-skew`

Packages with inconsistent versions across different projects (version skew detection).

**Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `page` | uint64 | 1 | Page number |
| `page_size` | uint64 | 50 | Items per page (max 500) |
| `search` | string | — | Filter by package name (case-insensitive substring match) |

**Response:** `200 OK`
```json
{
  "total_skewed_packages": 234,
  "items": [
    {
      "package_name": "golang.org/x/crypto",
      "purl": "pkg:golang/golang.org/x/crypto",
      "version_count": 4,
      "project_count": 12,
      "is_direct_in_count": 8,
      "versions": [
        {
          "version": "v0.23.0",
          "project_count": 5,
          "projects": ["prometheus", "grafana", "etcd"]
        },
        {
          "version": "v0.21.0",
          "project_count": 3,
          "projects": ["containerd", "runc"]
        }
      ]
    }
  ],
  "page": 1,
  "page_size": 50
}
```

---

## SBOMs

### `POST /api/v1/sboms/upload`

Push an SBOM or VEX document directly instead of relying on a filesystem/S3 scan — designed for CI/CD pipelines. The upload is enqueued as a normal ingestion job; the parsing worker processes it exactly like any other job, so no ingestion logic is duplicated here.

**Storage backend:** the upload is routed to whichever push-storage backend is configured, resolved once at API Gateway startup:
- If one of the configured `S3_BUCKETS` entries has `"skipScan": true`, the upload is written there (`s3://<bucket>/<prefix>/pushed/<uuid>-<filename>`). That bucket is excluded from the ingestion watcher's periodic scan so the same object is never rediscovered and re-enqueued under a different dedup hash.
- Otherwise, it falls back to the local filesystem under `SBOM_DIR/pushed/` — this requires the API Gateway's `SBOM_DIR` mount to be writable (see the [Deployment Guide](/docs/deployment/) for the Helm `sbomSource.writable` flag). The fallback is off when `SBOM_DIR_DISABLED=true`, which the Helm chart sets for deployments without the `sbom-data` volume (`sbomSource.enabled: false`): `SBOM_DIR` is then not shared with the parsing workers, so a file stored there could never be ingested.
- If neither is available, every request gets `503 Service Unavailable` rather than a confusing storage error.

{{% alert title="Requires authentication" color="warning" %}}
This endpoint refuses every request with `403 Forbidden` unless `AUTH_ENABLED=true` on the API Gateway — independent of whether the request would otherwise pass the global auth middleware. A write endpoint open by default is a materially different risk than a read-only API open by default, so this check is enforced by the handler itself.
{{% /alert %}}

**Headers:**

| Header | Required | Description |
|--------|----------|-------------|
| `X-Filename` | ✅ | Original filename. Must end in `.spdx.json`, `.cdx.json`, `.openvex.json`, `.vex.json`, or a generic `.json` (format auto-detected downstream, same as local scans). Only the base name is used — any directory components are stripped before the file is stored. |
| `X-Source-Repo` | — | Source repository URL for the product this SBOM describes (#332), e.g. `https://github.com/example-org/example-app`. Must be a plain `http(s)` URL without credentials — rejected with `400` otherwise. Overrides whatever the parser would extract from the document. Normalised before storage (`.git` suffix stripped, inline `@ref` split off). |
| `X-Workload-Kind` / `X-Workload-Name` / `X-Workload-UID` | — | Runtime workload identity (#458); same as the `workload_*` query parameters below, which take precedence. |
| `X-Source-Ref` | — | Commit SHA, tag or branch the SBOM was generated from. No whitespace, max 256 chars. An explicit value outranks a ref embedded in `X-Source-Repo`. |
| `Authorization` / `X-Service-Token` / `X-API-Key` | ✅ | Same credential options as the rest of the API — see [Authentication](#authentication). |

**Body:** Raw SBOM or VEX JSON content (not multipart form data). Max size is `MAX_UPLOAD_SIZE_MB` (Helm: `apiGateway.maxUploadSizeMB`, default 50 MB); larger bodies are rejected with `413`. The lower of this and `MAX_DOCUMENT_SIZE_MB` (default 50, `0` = unlimited) applies.

Concurrent requests are limited by `MAX_CONCURRENT_UPLOADS` (Helm:
`apiGateway.maxConcurrentUploads`, default 10 per gateway replica). When every
slot is busy, the endpoint returns `429` with `Retry-After: 5`. Set the limit
to `0` to disable it. A stalled request body times out after two minutes without
read progress; progress resets this idle timeout, so large uploads can continue
longer.

**Query Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `cluster` | string | Overrides this instance's configured `CLUSTER_NAME` for the resulting ingestion job. |
| `namespace` | string | Overrides the configured `NAMESPACE` (#138). The deployment namespace the artifact belongs to, e.g. `payments`. |
| `project` | string | Overrides the configured `PROJECT` (#57), e.g. `payment-service`. |
| `origin` | string | SBOM provenance (#455): `cluster-scan`, `ci`, `registry`, `vendor`, or `manual`. Overrides the configured `ORIGIN`; empty is allowed when unknown. |
| `parent` | string | Overrides the configured `PARENT`: the parent (product) this SBOM's project belongs to. Outranks the mapping file and the automatic grouping ([Project groups](#project-groups)). |
| `tags` | string | Comma-separated grouping labels (#357), e.g. `sandbox-applications,platform`. **Merged** with the instance-wide `TAGS` rather than overriding them — a CI job adding a grouping does not contradict a configured one. Normalised (trimmed, lowercased, deduplicated, max 32 × 64 chars). |
| `workload_kind` | string | Kubernetes workload kind (#458), case-insensitive: `Deployment`, `DaemonSet`, `StatefulSet`, `Job`, `CronJob`, `Pod`, `ReplicaSet`, `ReplicationController`, `Rollout`. Stored in canonical casing; anything else is rejected with `400`. |
| `workload_name` | string | Workload name, e.g. `payment-service`. When `project` is not set, `project` defaults to it. |
| `workload_uid` | string | Kubernetes workload UID; must be a UUID, otherwise `400`. |
| `image` | string | SBOM uploads only: OCI reference pinned as `<ref>@sha256:<64 lowercase hex characters>`. Overrides image identity extracted from the root OCI PURL. |
| `sbom_id` | — | **VEX uploads only** (#350): scopes every statement in the document to this SBOM. Must be a valid SBOM UUID; rejected with `400` on SBOM uploads or malformed values. Without it, the worker resolves the statement's OpenVEX product `@id` against `sboms` (`source_repo`, `document_namespace`, `document_name`); if nothing matches the statement is stored **unscoped** and suppresses nothing — until a later ingest of the product's SBOM lets the **VEX rescue** pass (migration `020`) re-resolve and scope it. |

The ownership parameters are optional and independent. A parameter that is absent **or blank** inherits the instance default (or the key's single scoped value if uploaded with a scoped API key) — `?namespace=` and omitting it entirely mean the same thing, so a client cannot accidentally blank out a configured value. Values are trimmed. `origin` is normalized to lowercase and values outside its listed vocabulary are rejected.

`tags` is the one exception to that override model: because groupings are many-to-many, upload tags are added to the configured ones instead of replacing them. `project` and `tags` also answer different questions — `project` names *what the artifact is*, `tags` say *what kind of thing it is* — so tagging an upload never collapses it into the tag. See [Fleet Views]({{< relref "/docs/ownership" >}}).


A cluster scanner pushing one SBOM per running image should follow the conformance list in [Scanning a Cluster]({{< relref "/docs/scanning-a-cluster#conformance-list" >}}), which says which of these parameters a scanner must send.

Unlike the bucket/directory ingestion path, the server cannot infer these from an uploaded body, so a pushing CI job states them explicitly. They are stamped onto the ingestion job and copied onto every row the parsing worker writes (`sboms`, `sbom_packages`, `vulnerabilities`, `license_compliance`, `vex_statements`, `document_store`).

**Response (accepted):** `202 Accepted`
```json
{
  "status": "pending",
  "job_id": "d465b76c-5b91-48a1-b069-97069e9759a1",
  "sha256_hash": "3a7bd3e2360a3d4b1f8e...",
  "job_type": "sbom",
  "cluster": "production",
  "namespace": "payments",
  "project": "payment-service",
  "origin": "ci",
  "uploaded_by": "ci-pipeline"
}
```

**Response (already ingested):** `200 OK`
```json
{
  "status": "duplicate",
  "sha256_hash": "3a7bd3e2360a3d4b1f8e...",
  "message": "Content already ingested, skipping"
}
```

Content deduplication is ownership-aware: an upload returns `200` with `"status": "duplicate"` if the identical content hash already exists for the same cluster, namespace, project, origin, and workload identity, and `202` with `"status": "pending"` and the existing `job_id` if that same ownership already has a queued job (concurrent identical uploads are serialised per content hash in-process, and concurrent cross-replica worker jobs defer until the first ingest finishes). For a different ownership tuple, BOMHort clones the existing parsed SBOM data and returns `200` with `"status": "reused"` and `"reused": true` without storing or parsing the document again. If identical content is still queued in the ingestion pipeline but has not yet been ingested, the upload returns `409` and can be retried once ingestion completes.

With `DEDUP_BY_IMAGE_DIGEST=false`, distinct content hashes stay distinct even
when their image metadata has the same digest. The gateway and worker use the
content hash for the copy's identity, not the image digest.

Explicit VEX uploads (`?sbom_id=`) deduplicate by both content hash and target
SBOM. The same bytes can therefore be mapped to another SBOM copy; repeating
the same mapping returns `200 duplicate`. Each target has a separate stable
statement ID, so storing or retrying one mapping cannot replace the other.
If the target already holds a cloned statement, mapping the same document,
product and vulnerability adds no row, regardless of status or timestamps.
Re-issue changed decisions with a new document `@id`, as described in the FAQ.

With `DEDUP_BY_IMAGE_DIGEST=true` (Helm: `apiGateway.dedupByImageDigest`, default `false`), an upload with `?image=<ref>@sha256:<digest>` performs this deduplication and reuse keyed by container image digest.

**Errors:**
- `400` — Missing `X-Filename` header, unsupported file extension, empty body, malformed image/source metadata, or content that fails validation (SBOM uploads must be a single well-formed JSON object; VEX uploads must be a valid OpenVEX document — see below)
- `403` — `AUTH_ENABLED` is not `true` on this instance
- `413` — Body exceeds `MAX_UPLOAD_SIZE_MB` or `MAX_DOCUMENT_SIZE_MB`
- `429` — All concurrent upload slots are occupied; retry after the `Retry-After` value
- `409` — Identical SBOM content is still queued and has not been ingested yet
- `500` — Storage (S3 or local) or ingestion-queue failure
- `503` — No push-storage backend is configured (no `skipScan` S3 bucket, and `SBOM_DIR` isn't writable or is disabled with `SBOM_DIR_DISABLED=true`)

{{% alert title="Content validation" color="info" %}}
VEX uploads are validated with the same OpenVEX parser the worker uses (a `@context` or at least one `statements` entry must be present) before anything is written to disk or enqueued. SBOM uploads must be a **single, well-formed JSON object** — bare scalars, `null`, top-level arrays, concatenated documents, and trailing data after the document are all rejected with `400`. Beyond that the shape is not constrained: format detection (`bomFormat`/`spdxVersion`/in-toto `predicateType`) and full parsing (package/component extraction) still happen in the parsing worker, so an unrecognized-but-well-formed object is accepted here and resolved downstream.
{{% /alert %}}

**Example:**
```bash
curl -X POST http://localhost:8080/api/v1/sboms/upload \
  -H "X-API-Key: <api-key>" \
  -H "X-Filename: my-service.spdx.json" \
  --data-binary @my-service.spdx.json
```

Tagging the upload with all three ownership dimensions:
```bash
curl -X POST "http://localhost:8080/api/v1/sboms/upload?cluster=prod-eu&namespace=payments&project=payment-service" \
  -H "X-API-Key: <api-key>" \
  -H "X-Filename: my-service.spdx.json" \
  --data-binary @my-service.spdx.json
```

Setting provenance at upload time:
```bash
curl -X POST "http://localhost:8080/api/v1/sboms/upload?origin=ci" \
  -H "X-API-Key: <api-key>" \
  -H "X-Filename: my-service.spdx.json" \
  --data-binary @my-service.spdx.json
```
`origin` is optional and accepts `cluster-scan`, `ci`, `registry`, `vendor`, or
`manual`. It overrides the global `ORIGIN` default; unknown values are rejected.

Stating the source attribution from CI, where the pipeline knows the exact repo and commit (#332):
```bash
curl -X POST http://localhost:8080/api/v1/sboms/upload \
  -H "X-API-Key: <api-key>" \
  -H "X-Filename: my-service.spdx.json" \
  -H "X-Source-Repo: https://github.com/example-org/example-app" \
  -H "X-Source-Ref: ${GIT_COMMIT}" \
  --data-binary @my-service.spdx.json
```

---

### `GET /api/v1/sboms`

Paginated list of all ingested SBOMs.

**Document names:** `document_name` is the name stored at ingestion, also used by
the detail and other SBOM-related endpoints. Meaningful source names are preserved.
Empty or temporary names such as `tmp.ABC123xyz` fall back to a uniquely described
root package plus version (for example `example-org/widget v1.2.3`), then a source
label, finally `Unnamed SBOM`. See [the complete parser rules](/docs/development/parsers/#document-name-fallback).
Source bytes, hashes, SBOM IDs, and the original download are unchanged; the API
does not introduce a separate original-name field. Older rows retain their stored
names until re-processed. Project-scoped license exceptions match the exact resolved
`document_name`, including the version; old temporary names are not aliases.

**Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `page` | uint64 | 1 | Page number |
| `page_size` | uint64 | 50 | Items per page (max 500) |
| `search` | string | — | Filter by document name or source file (case-insensitive) |
| `digest` | string | — | Exact OCI SHA-256 digest filter |
| `image` | string | — | Image-reference prefix filter |
| `cluster` | string | — | Exact cluster filter (#459) |
| `workload_kind` | string | — | Runtime workload kind filter (#458); unknown kinds return `400` |
| `workload_name` | string | — | Exact workload name filter (#458) |
| `workload_uid` | string | — | Exact workload UID filter (#458); must be a UUID. Names repeat across kinds and recreated workloads, the UID does not. |

`workload_kind`, `workload_name` and `workload_uid` are omitted from list and detail items when unset.

**Response:** `200 OK`
```json
{
  "data": [
    {
      "sbom_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
      "source_file": "containerd-v1.7.2.spdx.json",
      "spdx_version": "SPDX-2.3",
      "document_name": "containerd-v1.7.2",
      "document_version": "1.7.2",
      "package_count": 245,
      "vuln_count": 12,
      "crypto_inspected": false,
      "crypto_asset_count": 0,
      "ingested_at": "2026-05-20T14:30:00Z",
      "source_repo": "https://github.com/containerd/containerd",
      "source_ref": "v1.7.2",
      "image_ref": "ghcr.io/containerd/containerd",
      "image_digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "cluster": "prod-eu",
      "namespace": "payments",
      "project": "payment-service"
    }
  ],
  "total": 142,
  "page": 1,
  "page_size": 50
}
```

### Image inventory

`GET /api/v1/images?page=1&page_size=50` lists distinct `(image_ref, image_digest)` pairs found on ingested SBOMs, with SBOM count, worst vulnerability severity, and first/last seen timestamps.
`GET /api/v1/images/{digest}?page=1&page_size=50` returns a paginated list of SBOMs associated with a digest;
`HEAD` on the same path returns `200` when known and `404` otherwise. The
digest path value must be `sha256:` followed by 64 lowercase hexadecimal
characters. SPDX and CycloneDX root OCI PURLs populate image identity
automatically; upload `?image=<ref>@sha256:<digest>` overrides the parsed value.
The detail response includes each SBOM's cluster, namespace, and project,
plus `origin`, `total`, `page`, and `page_size`. An unset origin is omitted.

`source_repo` / `source_ref` (#332) identify where the product's source lives — extracted from the document at ingest (SPDX root `downloadLocation` / vcs `ExternalRef`, then a `source: <kind>:<url>` entry in `creationInfo.creators`, then a repository-shaped `documentNamespace`; CycloneDX `metadata.component.externalReferences[type=vcs]` and `pedigree.commits[0].uid`), overridable via the upload headers or `PATCH /api/v1/sboms/{id}`. Both are omitted from the JSON when unknown.

`document_version` is the version of the product the document describes — SPDX root package `versionInfo` (the highest one when the document describes several roots; a placeholder such as `0.0.0` or `v0.0.0-unknown` counts as none), CycloneDX `metadata.component.version` — extracted at ingest and omitted when the document states none. Also returned by the detail endpoint.

`image_ref` and `image_digest` are populated from the root OCI PURL in SPDX/CycloneDX documents or overridden by the upload `image` parameter. They are omitted when no digest is available.

`cluster` / `namespace` / `project` (#177) are the three ownership dimensions the SBOM was tagged with at ingest (see [Ownership Data Model]({{< relref "/docs/architecture" >}}#ownership-data-model)). Each is omitted when unset, so single-instance deployments see the same payload as before. The same fields are returned by `GET /api/v1/clusters/{name}/sboms`.

`crypto_inspected` reports whether a crypto snapshot exists; when true,
`crypto_asset_count` counts declarations in its latest generation. A zero
count does not prove complete coverage, and a false inspection flag is not an
assertion that no cryptography exists. These fields are also returned by the
project, cluster and namespace SBOM list endpoints.

### `GET /api/v1/sboms/{id}/crypto`

Returns paginated cryptographic assets declared in one CycloneDX JSON document.
`page` defaults to 1 and `page_size` to 50 (maximum 500). The response contains
`inspected`, `data`, `total`, `page`, and `page_size`. Each asset includes its
document-local `ref`, `name`, selected `properties`, `used_by_refs` and
`quantum_class` (`quantum_vulnerable`, `quantum_reduced`, `pqc`, `hybrid`, or `unknown`).
`used_by_refs` lists direct dependency references and references from declared
certificate, protocol, cipher-suite, IKEv2 and related-material properties.
For CycloneDX 1.7 this includes `relatedCryptographicAssets` references in
certificate, protocol and related-material properties, and IKEv2 transform
`algorithm` references.
IKEv2 transforms expose only the standard fields for each transform type
(`name`, `keyLength`, `group`, and `algorithm` where applicable), plus `esn`;
legacy string references are retained. The same filtering applies to older
stored snapshots at read time.
`used_by_components`, when available, resolves direct references to names in
the same document only when the reference uniquely identifies a named component.
Older snapshots may lack names until reinspection; unresolved references remain
visible in `used_by_refs`. Extraction retains up to 128 references per asset
and 4,096 per document, and limits each reference to 1,024 bytes and each
resolved component name to 512 bytes. `used_by_truncated: true` means one or
more references or names were omitted or shortened; the visible list is
incomplete and must not be interpreted as the complete set of users.
For certificates, `signature_algorithm` is the name of the uniquely
referenced algorithm asset, when resolvable within the same document. It is
declared metadata, not cryptographic verification of a certificate. To keep
repeated cross-asset references bounded, this copied name is limited to 512
bytes; `signature_algorithm_truncated: true` marks an abbreviated value.
Certificate assets may also contain `certificate_evidence` with source-reported
`serial_number` and `sha256_fingerprint`, copied only from the corresponding
`x509:serial-number` and `x509:sha256-fingerprint` component properties.
`schema_serial_number` and `schema_fingerprint` (`alg` and `content`) come
instead from CycloneDX `certificateProperties.serialNumber` and `fingerprint`.
Both serials are retained when they disagree; neither is authoritative.
CycloneDX defines its fingerprint as a hash of the certificate excluding its
signature. The extension's fingerprint scope is unspecified and the two
fingerprints must not be treated as equivalent, even if both use SHA-256.
Serials are 1–40 hexadecimal characters. The extension fingerprint is 64
hexadecimal characters, contiguous or as 32 colon-separated octets. Schema
fingerprints require a CycloneDX hash algorithm and a contiguous hexadecimal
digest of the corresponding length. Missing, invalid or duplicated properties
are omitted. These are unverified claims, not evidence that certificates match
or are trusted. Existing snapshots retain previously captured extension values;
reinspection of the original document is needed to capture schema values.
Links involving duplicate component `bom-ref` values are omitted as ambiguous;
these references do not imply transitive or runtime use.

Document crypto responses can also contain source-reported provenance and TLS
endpoint probe metadata. This is separate from the asset classification:
`source` identifies the document timestamp, tool names and description;
`endpoints` associates source component references and names with explicit TLS
probe properties. A component name is not independently verified Kubernetes
ownership. Endpoint dependencies are document associations, not per-connection
observations.

The recognized property vocabulary is `tls:default:group`,
`tls:default:signature`, `tls:default:cipher-suite`,
`tls:tls1.2:group`, `tls:tls1.2:signature`,
`tls:tls1.2:cipher-suite`, `tls:tls1.3:accepted-groups` and
`tls:tls1.2:accepted-groups`. Default-probe values, TLS-1.2-probe values
and accepted groups remain separate; supported groups do not prove passive
runtime use. Missing values are unknown, not a negative TLS finding.
Duplicate properties are ambiguous, not a basis for a positive security
verdict. Other extension properties are not exposed by this extraction.
The response has optional `source: {timestamp, tools, description}` and
document-wide `endpoints` and `endpoints_truncated`, independent of the
requested asset page. Each endpoint contains `ref`, `name`, `default_probe`,
`tls12_probe`, `tls13_accepted_groups`, `tls12_accepted_groups`,
`ambiguous_properties`, `ambiguous_ref`, `dependency_refs` and
`dependency_refs_truncated` and optional `dependency_refs_status`. Each probe retains `group`, `signature` and
`cipher_suite`, plus `group_class` and `signature_class`. These role-specific
classes use the asset classification vocabulary but only recognize algorithms
appropriate to key exchange or authentication respectively. Missing,
unrecognized, wrong-role or ambiguous values produce `unknown`; a cipher-suite
name is never used to infer key exchange. They are computed when reading stored
evidence, so classification-only updates do not need reinspection. Previously
discarded endpoint properties still require reinspection to populate them.
Endpoint dependencies are omitted for missing, invalid or
duplicated component references.
`dependency_refs_status` is `complete` when a dependency record was reported
and all its references could be retained, `unreported` when no record exists,
and `incomplete` when the endpoint reference is ambiguous, the dependency
record lacks a `dependsOn` array, a target is missing, invalid or ambiguous, or
the limit was exceeded. A missing status in an older
snapshot means unknown, not complete or unreported. Duplicate identical target
references are deduplicated and do not alone make the list incomplete.
Reinspection is needed to populate this status for historical snapshots.
An empty list does not establish that no dependency was reported unless its
status is `complete`.

Extraction retains at most 1,000 endpoints and 4 MiB of serialized endpoint
data, with `endpoints_truncated` marking omitted records. Each endpoint retains
up to 256 unique, resolvable dependency references and marks omitted references
with `dependency_refs_truncated`. TLS property values are limited to 4,096
ASCII bytes, with up to 128 accepted-group tokens of at most 256 bytes each;
invalid or duplicated values are listed in `ambiguous_properties` rather
than selected. Source metadata is display-sanitized and bounded: timestamp
128 characters, description 4,096, and up to 32 tool names of 256 characters.
Tool names and timestamps are not identity or authenticity verification.
See the [TLS evidence guide](/docs/cryptography/#tls-scan-documents-what-the-evidence-means)
for the distinction between supported algorithms, probe negotiation and
recorded traffic. No handshake counts, peers or cleartext findings are
reconstructed from dependencies.

`inspected: false` means no crypto extraction was recorded for this document:
for example, it predates the feature or is not CycloneDX JSON. An inspected
document with no assets only means the document declared none; neither result
proves that a product uses no cryptography or is post-quantum secure.
Classifications are conservative indicators based on explicit algorithm names
or recognized classical curve fields; they do not establish runtime use.
CycloneDX 1.7 `algorithmProperties.ellipticCurve` is retained and its final
path segment is checked against the recognized classical curves.
The recognized ECDSA curve names include secp224r1, secp256r1, secp384r1 and
secp521r1, including the `ECDSA-secp…` names observed in CBOMkit output.
Recognized aliases also include the classical signature names
`SHA256withECDSA`, `SHA384withECDSA`, `SHA256withRSA` and
`RSASSA-PSS with SHA-256`, `RSA-PSS` and `SHA512withRSA`, and classical
`ffdhe2048`/`ffdhe3072` groups. Recognized PQC aliases include `Kyber512`,
`Kyber768` and `Kyber1024`; the explicit hybrid names
`X25519Kyber768Draft00` and `X25519Kyber768` remain hybrid even when a
classical curve is also declared.
TLS probe signatures additionally recognize the exact standard RSA-PSS-RSAE,
RSA-PSS-PSS (SHA-256/384/512), and RSA-PKCS1 (SHA-1/256/384/512)
signature-scheme names as quantum-vulnerable, never as groups.
`SecP384r1MLKEM1024` is an explicit recognized hybrid, not a classical-curve-only
algorithm. Unrecognized hybrid/PQC-marked names do not inherit a vulnerable
classification merely from a classical curve field; they remain unknown.
`quantum_reduced` identifies explicitly named AES-128, AES-128-GCM and SHA-256 as having
reduced theoretical quantum security margins; it does not assert a practical
break or equate them with quantum-vulnerable public-key algorithms.
An explicit recognized algorithm name takes precedence over its curve field;
a curve alone does not establish a hybrid. Key-material values are not included in the extracted assets.
Protocol assets may include `suite_indicators` for each declared cipher suite.
Their classes describe uniquely resolved algorithm references, not the whole
protocol. Missing, ambiguous and unrecognized references are counted separately.
Merely declaring both classical and PQC algorithms does not establish a hybrid
construction. Existing crypto snapshots need `-crypto-backfill -crypto-reinspect`
to acquire these indicators; their stored classifications can also become
stale when algorithm classification rules change.
The original document store, if enabled, still preserves the original bytes.
An invalid ID returns `400`; an unknown SBOM returns `404`.

### `GET /api/v1/projects/{name}/crypto`

Lists documents for a project and product version, defaulting to the latest
version using the same ordering as the project detail view. Select an older
version with `?version=`, and paginate with `?page=` and `?page_size=`. Each
entry reports its `sbom_id`, `source_file`, `version`, `cluster`, `namespace`,
`inspected` and `asset_count`. Documents remain separate: matching project and
version does not establish that they describe the same artifact or deployment.
Use the SBOM crypto endpoint to inspect each document's assets.

### `GET /api/v1/projects/{name}/crypto/history`

Returns paginated product-version rows grouped separately by cluster and namespace,
ordered by the latest document ingestion time rather than release order. Each row
contains `documents`, `inspected`, `with_assets`, `assets`, `quantum_vulnerable`,
`quantum_reduced`, `pqc`, `hybrid` and `unknown`. Uninspected documents have unknown coverage; the declaration counts are
not runtime or deployment counts. Unknown versions are retained as an empty string.
`page_size` is capped at 500.

### `GET /api/v1/crypto/inventory`

Returns a paginated, fleet-wide list of declared crypto assets and their
project, product version, document, source file, cluster and namespace.
`?class=quantum_vulnerable|quantum_reduced|pqc|hybrid|unknown` filters the conservative
algorithm classification; `?project=` selects an exact project name.
`?q=` searches asset names by case-insensitive literal substring (up to 200
Unicode characters). It also applies to the policy view and all three crypto
CSV exports. Coverage, summary and certificate endpoints reject non-empty
`class` or non-blank `q` with `400`; library views do not use these filters.
`primitive`, `parameter_set`, `protocol_version` and `cert_issuer` match the
corresponding declared field by case-insensitive literal substring, up to 200
characters each. Multiple asset filters are intersected; they apply to policy
and CSV exports too, but are rejected by coverage, summary and certificates.
`suite_class=quantum_vulnerable|quantum_reduced|pqc|hybrid|unresolved` selects
protocol assets with at least one matching suite indicator. `unresolved` also
includes suites without recognized references. These filters use persisted
document-local reference resolution, so historical snapshots need reinspection
after extractor changes. They are intersected with the other asset filters.
`sort=references` orders assets by the number of declared incoming references,
then document identity; the same order is used by CSV exports. Reference count
is a prioritization hint, not a count of deployed components or proof of use.
`?cluster=`, `?namespace=`, and `?tag=` select exact ownership and tag values.
By default only each project's latest product version within that scope is included.
`?historical=true` includes all versions. Pagination uses `page` and
`page_size` (maximum 500).
`?version=` selects an exact product version and overrides the latest-version
default; it can also be used with `historical=true`.

This endpoint contains declared assets only. An empty response does not imply
that a project has no cryptography, and declared algorithms do not prove
runtime use or post-quantum readiness. Use the project crypto endpoint to
distinguish uninspected documents from documents without declared assets.
The inventory page applies its exact-project selection to the inventory,
policy view, CSV exports, certificate view, library view, and document coverage.

### `GET /api/v1/crypto/coverage`

Returns document counts for the same latest-version selection as the inventory:
`documents`, `inspected`, `with_assets`, `without_assets`, and `uninspected`.
`?historical=true` counts documents across all versions. The `project`, `cluster`,
`version`, `namespace`, and `tag` filters match inventory selection. These are document
counts, not project counts or proof that inspection captured all cryptography.
Non-empty `class` and non-blank `q` are rejected with `400`, rather than changing the counts.

### `GET /api/v1/crypto/summary`

Returns declaration counts by `quantum_vulnerable`, `quantum_reduced`, `pqc`,
`hybrid`, and `unknown`, plus `total`, using the inventory's project,
version, ownership, tag, and historical selection. These count assets, not
projects, components, runtime usage, or complete cryptographic coverage.
Certificates and other non-algorithm assets currently count as unknown.
`primitives` contains up to ten most frequent declared algorithm primitive
names and their counts, including `(unspecified)` for missing values. Names
are limited to 200 characters; non-algorithm assets are excluded.
Pair this with coverage; no readiness percentage is inferred.
Non-empty `class` and non-blank `q` are rejected with `400`.

### `GET /api/v1/crypto/agility`

Accepts the same project, version, ownership, tag and historical selection as
summary; asset filters are rejected. Returns `suites`, `suites_pqc`,
`suites_hybrid`, `suites_unresolved`, `protocols_without_suite_indicators`,
`algorithms_without_function`, and up to 20 `functions` with the number of
distinct normalized algorithm names for each declared function. Suite counts may
overlap. A suite with no recognized references is unresolved; missing suite
indicators can also mean an older snapshot requires reinspection. Function names
are limited to 200 characters. Aggregation across documents is not evidence that
one deployment can switch algorithms, that PQC is configured, or that a
classical/PQC combination is hybrid.

### `GET /api/v1/crypto/certificates`

Lists declared certificates with parseable RFC 3339 expiration dates at or
before the requested horizon, including already-expired certificates.
`?expires_within=90d` is the default; whole days from `0d` to `36500d` are
accepted. `?project=` selects an exact project, `?historical=true` includes
older versions; `cluster`, `namespace` and `tag` have the inventory's scope
semantics, `version` selects an exact product version, and `page`/`page_size`
paginate the result. Non-empty `class` and non-blank `q` are rejected with `400`. The response has
the same shape as crypto inventory, ordered by expiration. Dates outside
the supported year range (1900–2261) and missing or invalid dates are
excluded, as are uninspected documents. A zero count is not evidence that
all certificates have been discovered or are valid.

### `GET /api/v1/crypto/libraries`

Lists SBOM package declarations matching the configured exact-PURL catalogue,
with project, product version, document, ownership, package PURL and version,
catalogue name, `pqc_capability`, `reason`, and `open_vulnerabilities`.
`project_count` is the number of distinct projects declaring the same
catalogue identity and package version in the current selection; rows remain
individual declarations, not merged artifacts. Empty package versions are
grouped as unknown, not as evidence of equal binaries.
The count uses the same SBOM-scoped, alias-aware VEX resolution as the SBOM
vulnerability view: only a `not_affected` statement suppresses a finding.
`?project=` selects an exact project; `?cluster=`, `?namespace=` and `?tag=`
restrict documents by exact ownership and tag. Latest versions are selected within the
filtered scope. `?version=` selects an exact product
version and overrides the latest-version default; `?historical=true` includes
all versions when `version` is absent. `page_size` is capped at 50.

The default catalogue includes the upstream OpenSSL 3.5.0 PQC threshold for
`pkg:conan/openssl` and
Bouncy Castle 1.79 for `pkg:maven/org.bouncycastle/bcprov-jdk18on` and
`pkg:maven/org.bouncycastle/bcprov-jdk15to18`; the latter artifact's
[published 1.79 jar](https://repo.maven.apache.org/maven2/org/bouncycastle/bcprov-jdk15to18/1.79/bcprov-jdk15to18-1.79.jar)
contains the ML-DSA implementation. These are
conservative confirmed versions, not necessarily the first PQC-capable releases.
Other entries without a reviewed threshold remain unknown.
Even a catalogued capability only describes upstream release features: a
specific build can disable algorithms, and the result does not prove that PQC
is used or configured. A package absent from the catalogue is not evidence
that it is non-cryptographic.

### `GET /api/v1/crypto/libraries/summary`

Returns paginated groups by exact catalogue identity (`match`) and declared
package version, with distinct `project_count` and `document_count` and an
`open_vulnerabilities` count of distinct document, vulnerability and PURL
associations after the same VEX evaluation as the individual-declaration
endpoint. It is not a fleet-wide unique CVE count. Duplicate declarations in
one document do not multiply findings; the same finding in two documents
counts twice. Multiple distinct PURLs in a group make its PQC capability
`unknown`; inspect individual declarations for details. An empty package
version is unknown and does not imply identical binaries. Filters and page
size match `/crypto/libraries`.

### `GET /api/v1/reports/crypto-inventory`

Streams all inventory rows as CSV, using the same `project`, `version`, `class`, `q`, `cluster`, `namespace`, `tag`, and
`historical` filters as the inventory endpoint. The export is not limited to
the current page. Spreadsheet-formula prefixes in document-provided fields are
escaped. It lists declared assets only and is not a readiness assessment.
All three crypto CSV exports abort the HTTP response if a database read or
write fails mid-stream. A successful status may already have been sent: clients
must detect failed or incomplete downloads and discard partial CSV files rather
than treating them as complete.

### `GET /api/v1/crypto/policy`

Evaluates the declared assets selected by the same `project`, `version`, `class`, `q`, `cluster`, `namespace`, `tag`,
`historical`, `page`, and `page_size` parameters as the crypto inventory.
The response contains the same inventory fields and `policy_present`, plus a
`findings` array per asset. Findings identify a `rule_id` when applicable and
have a `status` of `allowed`, `violation`, `warning`, `deprecated`, `exception`,
or `unknown`, with an optional `reason` and `sunset`. Multiple matching rules produce multiple findings; an
`allowed` finding does not override a violation or an unknown finding.
When missing or invalid metadata prevents assessing a potentially applicable
restrictive rule, it produces an `unknown` finding even if another rule allows
the asset.
Unmatched assets are `unknown`. A missing or malformed certificate expiry is
unknown; an expired certificate is a violation independent of other rules.

Rules, sunsets, exception expirations and certificate expirations are evaluated
at request time, not ingest time. An invalid policy returns `500`; an
unavailable source without a previously loaded version returns `503`. An
absent local policy is reported as `policy_present: false`, not approval.
Policy findings cover declared assets only and do not establish completeness
or runtime use. [Configure the policy](/docs/deployment/#crypto-policy).

### `GET /api/v1/reports/crypto-policy`

Streams policy findings as CSV for all inventory rows selected by `project`,
`version`, `class`, `q`, `cluster`, `namespace`, `tag` and `historical`. Each matching finding has its own row. Document and
policy strings are spreadsheet-formula escaped. This uses one policy snapshot
and evaluation time per export.

### `GET /api/v1/reports/crypto-migration`

Streams declared inventory assets with a conservative review action per
classification, declared primitive, parameter set, and direct `used_by_count`.
Reference counts are document-local and are not counts of runtime uses.
It accepts the inventory's `project`, `version`, `class`, `q`, `cluster`, `namespace`, `tag`, and
`historical` filters and is not a deployment assessment or an automated
migration plan; uninspected documents and undeclared cryptography are absent.

### `GET /api/v1/sboms/{id}/detail`

Detailed SBOM information including vulnerability severity breakdown.

**Path Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `id` | UUID | SBOM identifier |

**Response:** `200 OK`
```json
{
  "sbom_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
  "source_file": "containerd-v1.7.2.spdx.json",
  "spdx_version": "SPDX-2.3",
  "document_name": "containerd-v1.7.2",
  "package_count": 245,
  "vuln_count": 12,
  "ingested_at": "2026-05-20T14:30:00Z",
  "source_repo": "https://github.com/containerd/containerd",
  "source_ref": "v1.7.2",
  "critical_vulns": 1,
  "high_vulns": 3,
  "medium_vulns": 6,
  "low_vulns": 2,
  "scope_breakdown": {
    "direct":     { "total": 4, "critical": 1, "high": 1, "medium": 2, "low": 0 },
    "transitive": { "total": 8, "critical": 0, "high": 2, "medium": 4, "low": 2 }
  }
}
```

`scope_breakdown` splits the severity counts by dependency scope (`root`, `direct`, `transitive`, `unknown` — same vocabulary as the `scope` filter). Scopes without findings are omitted; the field is absent on an SBOM without vulnerabilities.

**Errors:**
- `400` — Invalid UUID format


### `PATCH /api/v1/sboms/{id}`

Sets or clears `source_repo` / `source_ref` and `tags` on an existing SBOM (#332, #636) — the manual escape hatch for documents whose automatic extraction yielded nothing (Syft `dir:` scans, `pkg:generic` roots, monorepos) or whose metadata (owning team, environment, support tier) changes after ingestion. Requires `AUTH_ENABLED=true`, like the upload endpoint: an unauthenticated PATCH would let anyone redirect triage tooling to arbitrary repositories or alter project groupings.

**Path Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `id` | UUID | SBOM identifier |

**Body:** JSON with one, two, or all three fields. This is a true PATCH — an **absent** field keeps its current value, an explicit `""` clears `source_repo`/`source_ref`, and an explicit `[]` clears the SBOM's custom tags:

```json
{
  "source_repo": "https://github.com/example-org/example-app",
  "source_ref": "v1.2.3",
  "tags": ["owner-b", "production"]
}
```

`source_repo` must be a plain `http(s)` URL without credentials; `source_ref` a git ref without whitespace (max 256 chars); `tags` an array of grouping labels without commas (each max 64 chars, max 32 tags). Values are normalised before storage exactly like extracted ones (`.git` suffix stripped, inline `@ref` split off, tags trimmed, lowercased, and deduplicated), so the stored form is identical regardless of how it arrived. Custom tags merge with any instance-wide `TAGS` configuration.

**Response:** `200 OK` with the resulting attribution:
```json
{
  "sbom_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
  "source_repo": "https://github.com/example-org/example-app",
  "source_ref": "v1.2.3",
  "tags": [
    "owner-b",
    "production"
  ]
}
```

**Errors:**
- `400` — Invalid UUID, invalid JSON, empty body object, tag containing commas, or a value that fails validation
- `403` — `AUTH_ENABLED` is not `true` on this instance
- `404` — No SBOM with this ID

**Example** — pin the repo for an SBOM whose extraction failed, keeping whatever ref is already stored:
```bash
curl -X PATCH http://localhost:8080/api/v1/sboms/a1b2c3d4-e5f6-7890-abcd-ef1234567890 \
  -H "X-API-Key: <api-key>" \
  -H "Content-Type: application/json" \
  -d '{"source_repo": "https://github.com/example-org/example-app"}'
```

### `GET /api/v1/sboms/{id}/download`

Download the original SBOM JSON file. Streams the file from S3 or local filesystem depending on ingestion source.

**Path Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `id` | UUID | SBOM identifier |

**Response:** `200 OK` — Binary stream with `Content-Disposition: attachment`

| Header | Value |
|--------|-------|
| `Content-Type` | `application/json` |
| `Content-Disposition` | `attachment; filename=<original-filename>` |

**Errors:**
- `400` — Invalid UUID format
- `404` — SBOM not found or source file no longer available in storage
- `503` — S3 not configured (source is S3 but API Gateway has no S3 credentials)

**Example:**
```bash
curl -O -J \
  http://localhost:8080/api/v1/sboms/a1b2c3d4-e5f6-7890-abcd-ef1234567890/download
```

### `GET /api/v1/sboms/{id}/vulnerabilities`

All vulnerabilities found in a specific SBOM, including the effective VEX statement.

**Row semantics (#335):** exactly **one row per `(vuln_id, purl)`**. When several VEX statements have been ingested for the pair (e.g. an automated `under_investigation` draft followed by a human `not_affected`), the statement with the newest `vex_timestamp` wins — the same OpenVEX conflict rule BOMHort applies for dashboard scoring. Clients never need to dedupe or re-implement OpenVEX semantics. A statement matches a finding by `vuln_id` **or** any OSV alias (migration `019` — a statement about the CVE covers the finding stored under its GHSA id), and a statement stored product-wide (`product_purl = '*'`, i.e. the OpenVEX product carried no subcomponents) covers every component of the SBOM.

**Path Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `id` | UUID | SBOM identifier |

**Query Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `scope` | string | all | Only `root`, `direct`, `transitive` or `unknown` findings (see [Dependency scope](#dependency-scope)) |
| `reachability` | string | all | Filter by reachability evidence: `reachable`, `not_reachable`, or `unknown` (#535) |
| `exploit` | string | all | `available`: only findings with [public exploit code](#exploit-code) |
| `cwe` | string | all | Only findings of this weakness class, e.g. `CWE-79` (#409). Case-insensitive; normalised to `CWE-<number>`. |
| `source` | string | all | Filter by advisory source: `private`, `osv`, or an advisory feed name |
| `min_cvss` | number | — | Keep only findings with `cvss_score >= min_cvss` (`0`–`10`, #408) |
| `sort` | string | `severity` | Sort order: `severity` (default), `cvss_score` (highest CVSS first, #408) or `epss_score` (highest [EPSS](#epss) first, unscored last, #64) |

**Response:** `200 OK`
```json
[
  {
    "vuln_id": "GHSA-xyz-abc-123",
    "cve_id": "CVE-2023-44487",
    "aliases": ["CVE-2023-44487", "GO-2023-2102"],
    "cwe_ids": ["CWE-755"],
    "severity": "HIGH",
    "cvss_score": 7.5,
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
    "cvss_version": "3.1",
    "purl": "pkg:golang/golang.org/x/net@v0.17.0",
    "summary": "HTTP/2 rapid reset vulnerability",
    "fixed_version": "v0.23.0",
    "source_file": "containerd-v1.7.2.spdx.json",
    "discovered_at": "2026-05-18T09:00:00Z",
    "advisory_source": "osv",
    "dependency_scope": "transitive",
    "dependency_depth": 3,
    "vex_status": "not_affected",
    "vex_justification": "vulnerable_code_not_present",
    "vex_action_statement": "Upgrade to v0.33.0",
    "vex_impact_statement": "The vulnerable function is not called in our usage.",
    "vex_action_statement_timestamp": "2026-05-15T02:00:00Z",
    "vex_timestamp": "2026-09-01T12:00:00Z",
    "vex_statement_id": "b3f1c2d4-5678-90ab-cdef-1234567890ab",
    "vex_author": "Example Org Security Team",
    "vex_tooling": "VEXViper/0.1.0",
    "reachability": "not_reachable",
    "evidence_source": "govulncheck v1.1.3",
    "evidence_ref": "build-482",
    "evidence_at": "2026-09-01T12:05:00Z",
    "exploit_available": false
  }
]
```

`vex_justification`, `vex_timestamp`, `vex_statement_id`, `vex_author` and `vex_tooling` describe the **winning** statement and are omitted (like `vex_status`) when no VEX statement covers the pair. `vex_author`/`vex_tooling` carry the provenance captured by migration `017` (#334) and are empty for statements ingested before it. `vex_action_statement` and `vex_impact_statement` are the winning statement's remediation record (#413) — "we know, here is what we do about it" — and `vex_action_statement_timestamp` is the OpenVEX `action_statement_timestamp`, the time that statement was issued; both remediation fields and the timestamp are omitted for statements without them and for rows ingested before migration `036`. `vex_timestamp` enables re-triage policies such as "re-open `under_investigation` older than 30 days" without paging through `/api/v1/vex/statements`. `cwe_ids` are the weakness classes of the flaw (#409), read from OSV `database_specific.cwe_ids` (migration `035` backfilled existing rows from the stored OSV documents) and omitted for findings without CWEs. `cvss_score`, `cvss_vector`, and `cvss_version` (`3.0`, `3.1`, `4.0`) carry the highest-version CVSS rating from OSV (#408; migration `038` backfills CVSS 3.x scores and all vectors/versions from stored `osv_json`, while CVSS 4.0 scores and updated severity buckets appear after the next `cve-refresher` run or `make backfill-cvss`) and are omitted when unknown. `reachability` (`reachable`, `not_reachable`, or `unknown`), `evidence_source`, `evidence_ref`, and `evidence_at` carry the reachability evidence (#535).


### `POST /api/v1/sboms/{id}/evidence`

Ingests reachability evidence for an SBOM (#535). Accepts raw `govulncheck -json` output in either newline-delimited JSON or JSON array format. Requires authentication (`AUTH_ENABLED=true`). Payloads must contain valid scanner configuration (`scanner_name = "govulncheck"`) and at least one finding.

Evidence is classified and applied per `(vuln_id, purl)` pair:
- Findings represented in the report with an execution trace (`finding.trace` non-empty) are marked `reachable`.
- Findings represented in the report without a call trace are marked `not_reachable`.
- Unreported findings (such as non-Go components or packages not covered in the report) remain untouched in their existing state.

**Path Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `id` | UUID | SBOM identifier |

**Query Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `ref` | string | empty | Optional audit reference, commit hash, or CI job URL |

**Headers:**

| Header | Description |
|--------|-------------|
| `Content-Type` | `application/json` |
| `X-Evidence-Ref` | Optional fallback for `ref` when omitted from query parameters |

**Response:** `200 OK`
```json
{
  "sbom_id": "6f2b525a-fbde-5b43-aa92-ac06a3f7220d",
  "tool": "govulncheck v1.1.3",
  "ref": "build-482",
  "total_findings": 8,
  "reachable": 2,
  "not_reachable": 6,
  "timestamp": "2026-11-11T14:00:00Z"
}
```


### `GET /api/v1/sboms/{id}/vex`

VEX statements affecting one SBOM (#350): every statement **scoped to it**, newest first. Unscoped statements (`sbom_id = ''`, product unresolvable at ingest) are not returned — they apply to no SBOM.

**Path Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `id` | UUID | SBOM identifier |

**Query Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `format` | string | Optional. `openvex` returns the SBOM's effective decisions as one OpenVEX document instead of the listing — see [OpenVEX export](#openvex-export). Any other value → `400`. |

**Response:** `200 OK` — array of `VEXStatementItem` (same shape as `/api/v1/vex/statements`, including provenance from #334). Every row carries this SBOM's `sbom_id`.

**Why scoping matters:** a VEX statement asserts a vulnerability status **for a product**. `vulnerable_code_not_in_execute_path` is a reachability claim about one product — another project with the identical library version may be exploitable. A statement therefore only suppresses findings in its own SBOM; a statement whose product could not be resolved suppresses nothing at all — there is no global/fleet-wide VEX scope. (If the product's SBOM simply had not been ingested yet, the VEX rescue pass scopes the statement as soon as it arrives.)


### `GET /api/v1/sboms/{id}/licenses`

License breakdown for a specific SBOM, grouped by license ID with package lists.

**Path Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `id` | UUID | SBOM identifier |

**Response:** `200 OK`
```json
[
  {
    "license_id": "Apache-2.0",
    "category": "permissive",
    "package_count": 120,
    "packages": ["github.com/containerd/containerd", "..."],
    "exempted_packages": [],
    "exemption_reason": ""
  },
  {
    "license_id": "GPL-2.0-only",
    "category": "copyleft",
    "package_count": 2,
    "packages": ["github.com/some/gpl-lib"],
    "exempted_packages": ["github.com/some/gpl-lib"],
    "exemption_reason": "System library, not linked",
    "package_scopes": { "github.com/some/gpl-lib": "transitive" }
  }
]
```

`package_scopes` maps each listed package (from `packages` and `exempted_packages`) to its [dependency scope](#dependency-scope). Packages whose scope is `unknown` are left out of the map, and the map itself is omitted when no package has a recorded depth — a client reads a missing key as `unknown`.

### `GET /api/v1/sboms/{id}/notices`

Generates an attribution and copyright NOTICE text document for an SBOM (#530). Aggregates package licenses, discovered copyright attributions from ClearlyDefined, and canonical full SPDX license texts. All packages in the SBOM are retained in the document; packages without upstream copyright statements are explicitly noted for manual review.

**Path Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `id` | UUID | SBOM identifier |

**Response:** `200 OK` with `Content-Type: text/plain; charset=utf-8` and `Content-Disposition: attachment; filename="<document_name>-NOTICE.txt"`

### `GET /api/v1/sboms/{id}/dependencies`

Dependency tree reconstructed as a flat array with parent→child index references.

**Path Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `id` | UUID | SBOM identifier |

**Response:** `200 OK`
```json
[
  {
    "index": 0,
    "spdx_id": "SPDXRef-Package-containerd",
    "name": "containerd",
    "version": "1.7.2",
    "purl": "pkg:golang/github.com/containerd/containerd@v1.7.2",
    "license": "Apache-2.0",
    "license_source": "declared",
    "dependency_scope": "root",
    "dependency_depth": 0,
    "children": [1, 2, 3]
  },
  {
    "index": 1,
    "spdx_id": "SPDXRef-Package-runc",
    "name": "runc",
    "version": "1.1.12",
    "purl": "pkg:golang/github.com/opencontainers/runc@v1.1.12",
    "license": "Apache-2.0",
    "license_source": "github",
    "dependency_scope": "direct",
    "dependency_depth": 1,
    "children": [4, 5]
  }
]
```

The UI reconstructs the tree by following `children` indices. Root nodes are those not referenced as children by any other node. `dependency_scope` / `dependency_depth` are the stored [dependency scope](#dependency-scope) of each node — a package reachable through several paths carries the shortest.

`license_source` says where `license` came from (`declared`, `github`, `npm`, `nuget`, `depsdev`, `packagist`, `pypi`, optionally with `+latest` / `+normalized`) or, when the license is still unknown, why (`first-party`, `not-published`, `no-license-upstream`, `no-purl`, `unsupported-ecosystem`, `unresolved`). It is omitted for SBOMs ingested before BOMHort recorded it. See [License Resolution](/docs/license-resolution/).

An SBOM that exists but has no package rows yet (for example while it is being ingested) returns `200` with `[]`.

**Errors:**
- `400` — `id` is not a UUID
- `404` — No SBOM with this ID

---

## Vulnerabilities

### `GET /api/v1/vulnerabilities`

Paginated list of all discovered vulnerabilities across all SBOMs. Each item carries `cve_id` and `aliases` next to `vuln_id` (see [Vulnerability ids and aliases](#vulnerability-ids)) and `advisory_source` / `advisory_status` (see [Advisory source and status](#advisory-source)).

**Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `page` | uint64 | 1 | Page number |
| `page_size` | uint64 | 50 | Items per page (max 500) |
| `scope` | string | all | Only `root`, `direct`, `transitive` or `unknown` findings (see [Dependency scope](#dependency-scope)) |
| `cluster` | string | — | Only findings of SBOMs in these clusters |
| `namespace` | string | — | Only findings of SBOMs in these namespaces |
| `project` | string | — | Only findings of these projects (the project name `GET /api/v1/projects` lists) |
| `parent` | string | — | Only findings of the projects grouped under these parents (`GET /api/v1/projects?group_by=parent`), the parent itself included |
| `tag` | string | — | Only findings of SBOMs carrying any of these tags |
| `reachability` | string | all | Filter by reachability evidence: `reachable`, `not_reachable`, or `unknown` (#535) |
| `exploit` | string | — | `available`: only findings with [public exploit code](#exploit-code) |
| `cwe` | string | all | Only findings of this weakness class, e.g. `CWE-79` (#409). Case-insensitive; normalised to `CWE-<number>`. |
| `source` | string | all | Filter by advisory source: `private`, `osv`, or configured advisory feed name (#515) |
| `min_cvss` | number | — | Keep only findings with `cvss_score >= min_cvss` (`0`–`10`, #408) |
| `sort` | string | `severity` | Sort order: `severity` (default), `cvss_score` (highest CVSS first, #408) or `epss_score` (highest [EPSS](#epss) first, unscored last, #64) |
| `status` | string | all | Filter by derived SLA status: `open`, `in_progress`, `mitigated`, `fixed`, `not_affected`, or `overdue` (#411). `mitigated` is accepted but never produced yet. |

The ownership filters (#459) take comma-separated values: values within one parameter are ORed, parameters are ANDed (`?cluster=prod-eu,prod-us&tag=sandbox` = SBOMs in either cluster that carry `sandbox`). Ownership is read from the SBOM, so it matches the project and fleet views. A value longer than 200 characters is a `400`.

**Response:** `200 OK` — `PaginatedResponse<VulnerabilityListItem>`

```json
{
  "data": [
    {
    "vuln_id": "GO-2024-3333",
    "cve_id": "CVE-2024-45338",
    "aliases": ["CVE-2024-45338", "GHSA-w32m-9786-jp63"],
    "cwe_ids": ["CWE-776"],
    "severity": "CRITICAL",
    "cvss_score": 9.8,
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "cvss_version": "3.1",
      "purl": "pkg:golang/golang.org/x/net@v0.21.0",
      "summary": "Denial of service in net/http",
      "fixed_version": "v0.23.0",
      "source_file": "etcd-v3.5.12.spdx.json",
      "discovered_at": "2026-05-15T00:00:00Z",
      "advisory_source": "osv",
      "dependency_scope": "direct",
      "dependency_depth": 1,
      "vex_status": "",
      "exploit_available": false
    },
    {
      "vuln_id": "GHSA-abcd-1234-wxyz",
      "cve_id": "CVE-2026-11295",
      "aliases": ["CGA-xxxw-cg6p-cxxg", "CVE-2026-11295"],
      "severity": "HIGH",
      "purl": "pkg:apk/wolfi/libxml2@2.12.0-r0?arch=x86_64",
      "summary": "Heap overflow in libxml2",
      "fixed_version": "",
      "source_file": "base-image.spdx.json",
      "discovered_at": "2026-11-02T02:00:00Z",
      "advisory_source": "wolfi",
      "advisory_status": "pending_upstream_fix",
      "advisory_components": [
        {"purl": "pkg:apk/wolfi/libxml2", "location": "/usr/lib/libxml2.so.2", "architecture": "x86_64"}
      ],
      "dependency_scope": "transitive",
      "dependency_depth": 2,
      "vex_status": "",
      "exploit_available": false
    }
  ],
  "total": 892,
  "page": 1,
  "page_size": 50
}
```

### `GET /api/v1/vulnerabilities/{id}/affected-projects`

All projects affected by a specific vulnerability, including transitive dependency information. The id may be any name of the flaw (#412): the stored `vuln_id` or any of its OSV aliases, so a CVE finds findings stored under their GHSA or GO id. An id no finding knows returns `[]`.

**Path Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `id` | string | Vulnerability ID or any alias (CVE, GHSA, GO-*, PYSEC-*, etc.) |

The [ownership filters](#get-apiv1vulnerabilities) (`cluster`, `namespace`, `project`, `parent`, `tag`, #459) narrow the result to matching SBOMs.

**Response:** `200 OK`
```json
[
  {
    "sbom_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
    "source_file": "etcd-v3.5.12.spdx.json",
    "document_name": "etcd-v3.5.12",
    "cluster": "prod-eu",
    "namespace": "kube-system",
    "purl": "pkg:golang/golang.org/x/net@v0.21.0",
    "package_name": "golang.org/x/net",
    "version": "v0.21.0",
    "severity": "CRITICAL",
    "vex_status": "",
    "is_direct": false,
    "dependency_scope": "transitive",
    "dependency_depth": 4
  }
]
```

`is_direct` is kept for compatibility and is `true` exactly when `dependency_scope` is `direct` (a `root` finding — the described product itself is vulnerable — is reported as `false`); new clients should read `dependency_scope`, which also distinguishes `unknown` from `transitive`.

**Errors:**
- `400` — Invalid vulnerability ID format

---

## Reports

### `GET /api/v1/reports/vulnerabilities`

Every finding of [`GET /api/v1/vulnerabilities`](#get-apiv1vulnerabilities) as a file download for auditors (#266). Same query, same rows, same order — no pagination, every finding with its VEX status (like the JSON listing, there is no "effective only" filter; filter on the `vex_status` column). The rows are streamed from the database straight into the response, so the export works on instances with hundreds of thousands of findings without the gateway holding them in memory. The API gateway's [query limits](/docs/deployment/#query-limits) apply to it like to any other request.

**Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `format` | string | ✅ | `csv`. The only format today; anything else is a `400`. |
| `scope` | string | — | Only `root`, `direct`, `transitive` or `unknown` findings (see [Dependency scope](#dependency-scope)) |
| `cluster` | string | — | Only findings of SBOMs in these clusters |
| `namespace` | string | — | Only findings of SBOMs in these namespaces |
| `project` | string | — | Only findings of these projects (the project name `GET /api/v1/projects` lists) |
| `parent` | string | — | Only findings of the projects grouped under these parents (`GET /api/v1/projects?group_by=parent`), the parent itself included |
| `tag` | string | — | Only findings of SBOMs carrying any of these tags |
| `reachability` | string | all | Filter by reachability evidence: `reachable`, `not_reachable`, or `unknown` (#535) |
| `exploit` | string | — | `available`: only findings with [public exploit code](#exploit-code) |
| `cwe` | string | all | Only findings of this weakness class, e.g. `CWE-79` (#409). Case-insensitive; normalised to `CWE-<number>`. |
| `source` | string | all | Filter by advisory source: `private`, `osv`, or configured advisory feed name (#515) |
| `min_cvss` | number | — | Keep only findings with `cvss_score >= min_cvss` (`0`–`10`, #408) |
| `sort` | string | `severity` | Sort order: `severity` (default), `cvss_score` (highest CVSS first, #408) or `epss_score` (highest [EPSS](#epss) first, unscored last, #64) |
| `status` | string | all | Filter by derived SLA status: `open`, `in_progress`, `mitigated`, `fixed`, `not_affected`, or `overdue` (#411). `mitigated` is accepted but never produced yet. |

The ownership filters work as on the JSON listing.

A legacy `vex_filter` parameter is ignored, as on the JSON listing.

**Response:** `200 OK`, `Content-Type: text/csv; charset=utf-8`, `Content-Disposition: attachment; filename=bomhort-vulnerabilities-<YYYY-MM-DD>.csv` (UTC date).

```csv
cve_id,vuln_id,aliases,severity,purl,summary,fixed_version,source_file,discovered_at,dependency_scope,dependency_depth,remediation_status,reachability,evidence_source,evidence_ref,evidence_at,exploit_available,exploit_sources,action_statement,action_statement_timestamp,vex_author,cvss_score,cvss_vector,cvss_version,sla_status,due_date,days_remaining,epss_score,epss_percentile,epss_date,epss_model_version,kev_listed,kev_date_added,kev_due_date,kev_ransomware,kev_sources
CVE-2024-45338,GO-2024-3333,CVE-2024-45338;GHSA-w32m-9786-jp63,HIGH,pkg:golang/golang.org/x/net@v0.21.0,Non-linear parsing of case-insensitive content,v0.33.0,etcd-v3.5.12.spdx.json,2026-05-15T00:00:00Z,transitive,3,not_affected,,,,,false,,Upgrade to v0.33.0,2026-05-15T02:00:00Z,Example Org Security Team,7.5,CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H,3.1,not_affected,,,0.01072,0.66308,2026-12-09,v2026.06.15,false,,,false,
```

- `cve_id` comes first because that is the id audit questionnaires ask for. It is empty when the flaw has no CVE (see [Vulnerability ids and aliases](#vulnerability-ids)). `aliases` are `;`-joined.
- `dependency_depth` is empty when unknown.
- `exploit_available` is `true` or `false`; `exploit_sources` is `;`-joined and empty when no [public exploit code](#exploit-code) is known.
- `remediation_status`, `action_statement`, `action_statement_timestamp` and `vex_author` carry the winning VEX statement's remediation record (#413) — what is being done, decided when, by whom. `action_statement_timestamp` is empty for statements ingested before migration `036` or produced without the OpenVEX timestamp.
- `cvss_score`, `cvss_vector` and `cvss_version` carry the highest-version CVSS rating from OSV (#408) and are empty when unknown.
- `sla_status`, `due_date`, and `days_remaining` carry the policy-derived remediation SLA status and target deadline (#411). `due_date` and `days_remaining` are empty when the clock is paused or `discovered_at` is missing.
- `epss_score`, `epss_percentile`, `epss_date` and `epss_model_version` carry the finding's [EPSS score](#epss) and are empty when it has none.
- `kev_listed`, `kev_date_added`, `kev_due_date`, `kev_ransomware` and `kev_sources` carry the [CISA KEV](#cisa-kev) status (#410).
- Cells starting with `=`, `+`, `-`, `@`, tab or carriage return get a leading `'`, so a spreadsheet shows them as text instead of running them as formulas (CSV injection). Summaries come from OSV, and PURLs and file names come from uploaded SBOMs, so the export cannot trust them.
- The status line goes out before the first row. If the database fails mid-export, the file is cut short and the gateway logs `vulnerability report truncated`. A query that fails up front returns `500` with a JSON error and no file.

**Errors:**
- `400` — Missing or unsupported `format`, invalid `scope` or invalid `exploit`
- `500` — The query failed before any row was sent

---

## Licenses

### `GET /api/v1/licenses/compliance`

Aggregated license compliance overview across all projects, with exemption details.

**Query parameters:**
| Param | Description |
|-------|-------------|
| `license` | Return only this license id, **with** its `affected_sboms`. Without it the list omits `affected_sboms` (on a 19k-SBOM instance they were 27 MB; the UI fetches them per license on expand). |

**Response:** `200 OK`
```json
[
  {
    "license_id": "GPL-3.0-only",
    "category": "copyleft",
    "package_count": 5,
    "sbom_count": 3,
    "non_compliant_packages": ["github.com/some/gpl3-lib"],
    "exempted_packages": ["github.com/some/gpl3-lib"],
    "exemption_reason": "Build tool only, not distributed",
    "affected_sboms": [
      {
        "sbom_id": "a1b2c3d4-...",
        "document_name": "my-project-v1.0"
      }
    ]
  }
]
```

`category` is one of `permissive`, `copyleft`, `unapproved` (a declared license that is not on the policy allow-list, e.g. `LicenseRef-…`, `BSD`, `Public Domain`) or `unknown` (no license information, `NOASSERTION` / `NONE`). Why a license is unknown is answered by `GET /api/v1/licenses/sources` below; the rules are on the [License Resolution](/docs/license-resolution/) page.

### `GET /api/v1/licenses/sources`

How every package across all SBOMs got its license — or why it has none. One row per distinct `license_source` value (see [License Resolution](/docs/license-resolution/)), most frequent first. Packages from SBOMs ingested before sources were recorded are counted as `unrecorded`.

**Response:** `200 OK`
```json
[
  {
    "source": "declared",
    "origin": "declared",
    "modifiers": [],
    "resolved": true,
    "package_count": 251204,
    "sbom_count": 498,
    "examples": ["golang.org/x/sys", "github.com/stretchr/testify"]
  },
  {
    "source": "depsdev+latest",
    "origin": "depsdev",
    "modifiers": ["latest"],
    "resolved": true,
    "package_count": 812,
    "sbom_count": 37,
    "examples": ["org.apache.commons:commons-pool2"]
  },
  {
    "source": "not-published",
    "origin": "not-published",
    "modifiers": [],
    "resolved": false,
    "package_count": 242,
    "sbom_count": 19,
    "examples": ["athenz-zms", "internal-ui"]
  }
]
```

### `GET /api/v1/licenses/discrepancies`

List components where automated license scans (such as ClearlyDefined) discovered licenses differing from the component's declared license (#530). Declared licenses remain authoritative for compliance evaluation.

**Query parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `sbom_id` | UUID | - | Filter discrepancies to a specific SBOM |
| `project` | string | - | Filter discrepancies by project name |
| `cluster` | string | - | Filter discrepancies by cluster |
| `namespace` | string | - | Filter discrepancies by namespace |
| `page` | uint64 | 1 | Page number (1-based) |
| `page_size` | uint64 | 100 | Items per page (max 500) |

**Response:** `200 OK`
```json
[
  {
    "sbom_id": "a1b2c3d4-0000-0000-0000-000000000001",
    "document_name": "payment-service",
    "project": "payment-service",
    "cluster": "prod-eu",
    "namespace": "payments",
    "package_name": "example-lib",
    "package_version": "1.0.0",
    "purl": "pkg:npm/example-lib@1.0.0",
    "declared_license": "MIT",
    "discovered_license": "GPL-2.0-only",
    "source": "clearlydefined"
  }
]
```

### `GET /api/v1/projects`

Paginated list of projects. A project is its configured `project` label when set, otherwise derived from the source path or document name. Each project aggregates its SBOMs (versions), total packages, and vulnerability counts.

**Query parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `page` | integer | 1 | Page number |
| `page_size` | integer | 50 | Items per page (max 500) |
| `search` | string | — | Filter projects by name (case-insensitive substring; wildcards `%` and `_` are matched literally) |
| `tag` | string | — | Only projects carrying this grouping label |
| `group_by` | string | — | `parent`: list parents with their member projects instead (see below) |

`tag` narrows *which* projects are listed; it never merges them. Filtering by
`sandbox-applications` returns each sandbox project as its own entry, with its
own version count. Values are normalised (trimmed, lowercased), so `tag=Platform`
matches data stored as `platform`.

Each project carries `parent` and `parent_source` when it belongs to a parent
(see [Project groups](#project-groups)); both are omitted otherwise.

**Response:** `200 OK`
```json
{
  "data": [
    {
      "project_name": "k2s",
      "sbom_count": 3,
      "package_count": 1847,
      "vuln_count": 23,
      "latest_ingested": "2026-05-28T14:30:00Z",
      "latest_sbom_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
      "tags": ["sandbox-applications"]
    }
  ],
  "total": 142,
  "page": 1,
  "page_size": 50
}
```

#### `GET /api/v1/projects?group_by=parent`

The same listing grouped by parent and paged by group: one row per parent with
its member projects, and one row per project that has no parent (a group of
one, `project_count: 1`, `sources: []`). `search` matches the group name or any
member name; `tag` restricts the members. Any other `group_by` value is `400`.

`package_count` and `vuln_count` of a group are de-duplicated across every SBOM
of every member — not the sum of the members' counts. `members` lists the
parent project first when the parent is itself a project (`is_project: true`),
then the others by name. `sources` are the distinct `parent_source` values of
the members; `owner` is the owner the automatic grouping used.

```json
{
  "data": [
    {
      "name": "argo",
      "is_project": true,
      "project_count": 3,
      "sbom_count": 32,
      "package_count": 2104,
      "vuln_count": 1388,
      "latest_ingested": "2026-10-01T11:55:31Z",
      "tags": [],
      "sources": ["repo"],
      "owner": "argoproj",
      "members": [
        { "project_name": "argo", "sbom_count": 8, "...": "..." },
        { "project_name": "argo-cd/argo-rollouts", "parent": "argo", "parent_source": "repo", "...": "..." },
        { "project_name": "argo-cd/argo-workflows", "parent": "argo", "parent_source": "repo", "...": "..." }
      ]
    }
  ],
  "total": 18,
  "page": 1,
  "page_size": 50
}
```

#### Project groups

A project's parent (product) is resolved when the API is queried, over all
projects, so a changed mapping file or bucket config takes effect without
re-ingesting. First match wins:

| # | Source (`parent_source`) | How |
|---|---|---|
| 1 | `config` | The mapping file `PROJECT_GROUPS_FILE` (Helm `projectGroups`), see [Ownership]({{< relref "/docs/ownership" >}}#parent-projects) |
| 2 | `explicit` | Assigned at ingest: bucket `"parent"`, the `parent` path-layout token, `?parent=` on upload, `PARENT` |
| 3 | `tag` | A tag that is the name of another project (layout `tag/project`) |
| 4 | `repo` | Owner of `source_repo` on any forge (GitLab subgroups and Azure DevOps projects kept) |
| 5 | `document` | Owner in a document name of the form `owner/repo version` |
| 6 | `purl` | Namespace of the root package URL: maven groupId, npm scope, Go module owner |
| 7 | `supplier` | Supplier / manufacturer of the root component |

Sources 4–7 only group when it is unambiguous: projects sharing an owner form a
family; if exactly one of them is a top-level project (no `/` in its name), it
becomes the parent of the others. Without one, the family is grouped under the
owner's name from two members on. With several, nothing is grouped — a shared
owner such as `kubernetes-sigs` would otherwise lump unrelated projects
together; the mapping file decides there. Nothing is grouped by similar names.

---

### `GET /api/v1/tags`

Every grouping label in use, with how many SBOMs and how many distinct projects carry it. Returns `[]` on an instance that tags nothing — clients should read that as "this deployment does not group projects" and hide the affordance rather than showing an empty control.

`project_count` is usually the more meaningful figure: tags group projects, so 312 SBOMs across 41 sandbox applications reads as 41, not 312.

**Response:** `200 OK`
```json
[
  { "tag": "graduated", "sbom_count": 89, "project_count": 12 },
  { "tag": "sandbox-applications", "sbom_count": 312, "project_count": 41 }
]
```

See [Fleet Views]({{< relref "/docs/ownership" >}}) for how tags are configured and how they differ from the `cluster`/`namespace`/`project` dimensions.

---

### `GET /api/v1/projects/{name}`

One project as a unit. All counts are **de-duplicated across the project's
SBOMs** (versions): `package_count` is distinct components, `vuln_count` is
distinct `(vulnerability, package)` pairs, bucketed under the highest severity
seen. `license_breakdown` is summed over SBOMs (per-SBOM category counts have
no component identity) and answers "what does this project ship under" as a
proportion. `scope_breakdown` splits the de-duplicated findings by dependency
scope (a pair seen at several depths counts under its shallowest), so a project
can see how much of its noise is transitive. `parents` are the entries of `tags` that are themselves project
names; sub-projects are `GET /api/v1/projects?tag={name}`.

The UI's project page renders this as its **Overview** tab — the dashboard
scoped to one project: KPI cards, severity and license donuts, and the VEX
split derived from the vulnerability rows below.

A `name` containing `/` (the `org/project` fallback shape) is sent
percent-encoded. `404` when no SBOM resolves to that name.

**Response:** `200 OK`
```json
{
  "project_name": "notification-hub",
  "tags": ["platform"],
  "parents": [],
  "related_project_count": 0,
  "sbom_count": 1,
  "package_count": 12,
  "vuln_count": 0,
  "critical_vulns": 0, "high_vulns": 0, "medium_vulns": 0, "low_vulns": 0,
  "scope_breakdown": {},
  "latest_ingested": "2026-09-24T20:03:40Z",
  "latest_version": "2.3.0",
  "latest_sbom_id": "8ca2efd4-9b83-5b93-a013-d53b7ddc54a9",
  "clusters": ["prod-eu"],
  "namespaces": ["platform"],
  "license_breakdown": { "permissive": 7, "copyleft": 3, "unapproved": 1, "unknown": 1 },
  "parent": "platform-suite",
  "parent_source": "repo",
  "parent_owner": "acme-platform",
  "children": []
}
```

`parent` / `parent_source` / `parent_owner` are the resolved parent (see
[Project groups](#project-groups)); omitted when the project has none.
`children` are the projects whose resolved parent is this one. The tag-based
`parents` above are unchanged and still shown.

### `GET /api/v1/projects/{name}/sboms`

The project's SBOMs (versions), newest first. Same row shape and `page` /
`page_size` parameters as `GET /api/v1/sboms`.

### `GET /api/v1/projects/{name}/vulnerabilities`

One row per distinct `(vuln_id, purl)` across every SBOM of the project, with
`affected_sboms` (in how many versions it occurs) and the effective VEX status:
among all statements scoped to any of the project's SBOMs that cover the pair,
the newest wins. Same row shape as `GET /api/v1/vulnerabilities`; not paginated.
`dependency_scope` is the shallowest depth the package has in any of the
project's SBOMs. Accepts `?scope=`, `?exploit=available`, `?source=` (e.g. `private` or `osv`), `?min_cvss=`, and `?sort=cvss_score` or `?sort=epss_score` like `GET /api/v1/vulnerabilities`.

### `GET /api/v1/projects/{name}/vex`

The effective VEX decisions of every SBOM (version) of a project as one OpenVEX document — see [OpenVEX export](#openvex-export). Each decision stays under its own version's product: a `not_affected` for 1.2 says nothing about 1.1.

**Path Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `name` | string | Project name, URL-encoded |

**Query Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `format` | string | Optional; `openvex` is the only format and the default. Any other value → `400`. |

**Response:** `200 OK`, `Content-Type: application/json`, `Content-Disposition: attachment; filename="project-<name>.openvex.json"`. `404` when the project has no SBOMs.

#### OpenVEX export {#openvex-export}

Both export routes (#533) return an [OpenVEX v0.2.0](https://github.com/openvex/spec) document that scanners such as `trivy --vex` or `grype --vex` consume directly, and that BOMHort itself accepts again on `POST /api/v1/sboms/upload`:

- **Which decisions:** for every finding, the decision the vulnerability view shows for it — the newest statement scoped to the SBOM whose vulnerability is the finding's id or one of its aliases, and whose component is the finding's purl or the whole product. It is exported for the finding's id and purl. Statements that match no finding (a vulnerability BOMHort has not detected) are exported as stated, the newest per vulnerability and component. Unscoped statements apply to no SBOM and are not exported.
- **Product:** each statement's product `@id` is `urn:uuid:<sbom_id>`, which names exactly one SBOM and resolves back to it on upload (an SBOM's document namespace does not: CycloneDX revisions share their `serialNumber`). `identifiers.purl` carries the SBOM's root purl, when known, for consumers that match products by purl. A component statement lists the component purl under `subcomponents`; a product-wide one has none.
- **Fields:** status, justification, impact and action statement, `action_statement_timestamp` (when known, #413), `status_notes` and the statement's timestamp are passed through; `vulnerability.aliases` lists the other ids of the flaw (GHSA ↔ CVE). OpenVEX requires an action statement for `affected` and a justification or impact statement for `not_affected`; a stored decision without one is exported with a sentence saying none was recorded. A status OpenVEX does not define is left out.
- **Provenance:** OpenVEX records `author`, `role` and `tooling` per document. They are kept when every statement shares them; otherwise `author` is `BOMHort` and the others are left out. The per-statement values remain in the JSON listing.
- **Stable output:** statements are sorted, and `timestamp` is the newest statement's — for an export without decisions, the newest ingest time of the exported SBOMs. `@id` is derived from everything else in the document, provenance included, so exporting unchanged data yields the same bytes and any change yields a new `@id`.

Re-uploading an export changes no finding's status. It does add duplicate statement rows, which #336 (idempotent VEX upload) will avoid. The document is unsigned; CSAF output, signing and OCI publishing are planned separately.

### `GET /api/v1/projects/{name}/packages`

Distinct components across the project's SBOMs, most exposed first
(`vuln_count` desc, then `sbom_count` desc). Paginated; `search` matches name
or PURL.

**Response:** `200 OK`
```json
{
  "data": [
    { "name": "github.com/example/and-with-copyleft", "version": "v3.2.0",
      "purl": "pkg:golang/github.com/example/and-with-copyleft@v3.2.0",
      "sbom_count": 1, "vuln_count": 0 }
  ],
  "total": 12, "page": 1, "page_size": 50
}
```

### `GET /api/v1/projects/{name}/notices`

Generates an attribution and copyright NOTICE text document across the latest version of a project (or a specific version requested via `?version=`) (#530).

**Path Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `name` | string | Project name |

**Query Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `version` | string | latest | Project version (release / document version) |

**Response:** `200 OK` with `Content-Type: text/plain; charset=utf-8` and `Content-Disposition: attachment; filename="<project>-<version>-NOTICE.txt"`

---

### `GET /api/v1/badges/projects/{name}/vulnerabilities.svg`

Status badge for repository READMEs showing vulnerability counts by severity (`0 C · 2 H · 7 M · 11 L`), colored by the worst non-zero bucket (critical: red, high: orange, medium: yellow, low: grey, clean: green). Cached in-process for 1 hour (`Cache-Control: max-age=3600`).

Optional query parameter:
- `version`: target a specific `document_version` instead of the latest version.

**Response:** `200 OK`, `Content-Type: image/svg+xml`

---

### `GET /api/v1/badges/projects/{name}/licenses.svg`

Status badge for repository READMEs showing license compliance status (`compliant` in green, `N violations` in red, or `N unknown` in grey). Cached in-process for 1 hour (`Cache-Control: max-age=3600`).

Optional query parameter:
- `version`: target a specific `document_version` instead of the latest version.

**Response:** `200 OK`, `Content-Type: image/svg+xml`

> **Note on Authentication (`BADGES_PUBLIC`):**
> When `AUTH_ENABLED=true` on the API Gateway, badges require an API key or bearer token like all other REST endpoints. Setting `BADGES_PUBLIC=true` deliberately exempts these two badge endpoints from authentication to enable embedding them in public READMEs. This is an intentional public disclosure of aggregate counts only; no package details or document names beyond the project name in the URL are exposed.

---

### `GET /api/v1/projects/license-compliance`

Projects with copyleft, unapproved or unknown license packages (filtered by active exceptions). `unapproved_count` counts packages whose declared license is not on the policy allow-list; `unknown_count` counts packages without license information.

**Response:** `200 OK`
```json
[
  {
    "sbom_id": "a1b2c3d4-...",
    "source_file": "my-project.spdx.json",
    "document_name": "my-project-v2.1",
    "copyleft_count": 3,
    "unapproved_count": 2,
    "unknown_count": 1,
    "violating_licenses": ["LGPL-2.1-only", "CC0-1.0", "NOASSERTION"],
    "non_compliant_packages": ["github.com/some/lgpl-lib", "github.com/unknown/pkg"],
    "package_scopes": { "github.com/some/lgpl-lib": "direct", "github.com/unknown/pkg": "transitive" }
  }
]
```

`package_scopes` gives each non-compliant package its [dependency scope](#dependency-scope); `unknown` packages are left out, a missing key reads as `unknown`.

The full listing carries every non-compliant package name of every SBOM and grows with the instance; on a large fleet it is tens of megabytes. Clients that only need the numbers should ask for the summary.

**Query parameters:**

| Parameter | Description |
|---|---|
| `summary` | `true` returns one summary per SBOM instead: the counts and licenses as above, the package lists reduced to `non_compliant_package_count` (equal to the length of `non_compliant_packages` in the full listing), `direct_count` and `transitive_count`. Root packages and packages without a recorded depth are in neither. The server reads the SBOMs in batches, so memory does not grow with the instance. The UI's License Compliance page uses this form. |
| `search` | With `summary=true`: keep only SBOMs whose project, document name or source file contains the term (case-insensitive). The UI's `/license-compliance?search=` uses it; on a large instance the unfiltered summary is several MB. |

**Response (`?summary=true`):** `200 OK`
```json
[
  {
    "sbom_id": "a1b2c3d4-...",
    "source_file": "my-project.spdx.json",
    "document_name": "my-project-v2.1",
    "copyleft_count": 3,
    "unapproved_count": 2,
    "unknown_count": 1,
    "violating_licenses": ["LGPL-2.1-only", "CC0-1.0", "NOASSERTION"],
    "non_compliant_package_count": 2,
    "direct_count": 1,
    "transitive_count": 1
  }
]
```

### `GET /api/v1/license-exceptions`

Configured license exception document (read-only, loaded from the configured
file, URL or S3 object and reloaded every `EXCEPTIONS_REFRESH_INTERVAL`).
Includes pending/revoked rules for inspection; only `approved` and `allowlisted`
rules affect checks.
By default both arrays are empty. No CNCF approvals are automatically loaded.

**Response:** `200 OK`
```json
{
  "version": "1.0.0",
  "lastUpdated": "",
  "blanketExceptions": [],
  "exceptions": [
    {
      "id": "example-review-required",
      "package": "example.org/team/library",
      "license": "MPL-2.0",
      "project": "my-sbom-document-name",
      "status": "pending",
      "approvedDate": "",
      "comment": "Example only; requires organization approval"
    }
  ]
}
```

Field names are **camelCase**, and `package` is a package name, not a PURL prefix
or glob. A package rule retains its package restriction even when `project` is
empty or `"*"`. Otherwise `project` matches the exact SBOM document name.

**Configuration errors** (also on `GET /api/v1/projects/license-compliance`):
`500 Internal Server Error` when the current exceptions document is malformed —
even if an earlier version loaded, so a broken edit is never hidden behind stale
rules. `503 Service Unavailable` when no version could be read yet (unreadable
file, unreachable or missing remote source); once one has loaded, a later
outage keeps serving it. Missing optional files return an empty document. An
existing empty primary file takes precedence over any fallback file. Stored
compliance results follow configuration changes automatically: the workers
re-check them in the background ([Retroactive application](/docs/license-exceptions/#retroactive-application)).

### `GET /api/v1/private-vulnerabilities`

Configured active private vulnerability advisories (read-only, loaded from the configured
`PRIVATE_VULNERABILITIES_FILE` or `PRIVATE_VULNERABILITIES_SOURCE` in OSV schema and
reloaded every `PRIVATE_VULNERABILITIES_REFRESH_INTERVAL`).

Advisory entries use the OSV format with IDs matching `^[A-Za-z0-9._-]{1,100}$` (e.g.
`BOMHORT-2024-001`, `ORG-SEC-123`) and never public OSV prefixes such as `CVE-`, `GHSA-`,
`PYSEC-`, `GO-`, `RUSTSEC-`, `MAL-`, or `DSA-`. Entries with `withdrawn` set are excluded
from active evaluation and from this endpoint. Both `parsing-worker` (even when `SKIP_OSV=true`)
and `cve-refresher` evaluate private advisories; `cve-refresher` closes removed or withdrawn
findings (including when the local file is removed) and propagates summary, severity, fixed
version, and alias updates.

**Response:** `200 OK`
```json
[
  {
    "id": "BOMHORT-2024-001",
    "summary": "Internal flaw in custom authentication middleware",
    "details": "A timing vulnerability exists in internal token verification.",
    "references": [
      {
        "type": "ADVISORY",
        "url": "https://security.example.com/advisories/BOMHORT-2024-001"
      }
    ],
    "affected": [
      {
        "package": {
          "name": "internal-auth",
          "ecosystem": "npm",
          "purl": "pkg:npm/internal-auth"
        },
        "ranges": [
          {
            "type": "SEMVER",
            "events": [
              {"introduced": "0"},
              {"fixed": "2.1.0"}
            ]
          }
        ]
      }
    ]
  }
]
```

**Configuration errors:** `500 Internal Server Error` when the configured
private-vulnerabilities document is invalid or malformed (even if an earlier
version loaded); `503 Service Unavailable` when no valid version has been read yet.

### `GET /api/v1/license-policy`

Active license classification policy (permissive vs. copyleft lists) and the
mode used to fold compound SPDX expressions (`strict` | `permissive-wins` |
`off`; see [Deployment → License Policy](/docs/deployment/#4-license-policy)).

**Response:** `200 OK`
```json
{
  "permissive": [
    "MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "Unlicense", "0BSD"
  ],
  "copyleft": [
    "GPL-2.0-only", "GPL-3.0-only", "LGPL-2.1-only", "AGPL-3.0-only", "MPL-2.0"
  ],
  "expressionMode": "strict"
}
```

### `GET /api/v1/remediation-policy`

Active remediation SLA policy used to derive `sla_status`, `due_date`, and `days_remaining` on vulnerability listings (`GET /api/v1/vulnerabilities`, `GET /api/v1/sboms/{id}/vulnerabilities`, `GET /api/v1/projects/{name}/vulnerabilities`, and CSV exports) and `overdue_count` / `due_within_7d_count` on `GET /api/v1/stats/dashboard` and `GET /api/v1/projects/{name}`. Due dates are policy-derived targets computed at query time from `discovered_at` and effective VEX status, not per-finding commitments.

`GET /api/v1/vulnerabilities` and `GET /api/v1/reports/vulnerabilities?format=csv` accept `?status=open|in_progress|mitigated|fixed|not_affected|overdue` (`400` on invalid values). Note: `mitigated` is accepted as a filter value for forward compatibility but is not produced yet, and `kev_overrides_sla` is reserved and has no effect yet until KEV data (#410) is integrated.

| Field | Endpoint(s) | Description |
|-------|-------------|-------------|
| `sla_status` | Vulnerability listings, CSV export | Derived SLA status: `open`, `in_progress`, `fixed`, `not_affected`, or `overdue`. |
| `due_date` | Vulnerability listings, CSV export | Policy-derived target date (`YYYY-MM-DD`); omitted when paused or `discovered_at` is missing. |
| `days_remaining` | Vulnerability listings, CSV export | Whole days until `due_date` (negative when overdue); omitted when paused. |
| `overdue_count` | Dashboard stats, Project detail | Count of findings whose derived `sla_status` is `overdue`. |
| `due_within_7d_count` | Dashboard stats, Project detail | Count of active (`open` / `in_progress`) findings due within the next 7 days. |

**Response:** `200 OK`
```json
{
  "description": "Default remediation SLA policy. Due dates are derived at query time from discovered_at and effective VEX status.",
  "sla_days": {
    "critical": 14,
    "high": 30,
    "medium": 90,
    "low": 180
  },
  "kev_overrides_sla": true,
  "clock_starts_at": "discovered_at",
  "paused_by_vex_status": ["not_affected", "fixed"],
  "under_investigation_grace_days": 7
}
```

---

## VEX (Vulnerability Exploitability eXchange)

### `GET /api/v1/vex/statements`

Paginated list of all ingested VEX statements with affected SBOM cross-references.

**Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `page` | uint64 | 1 | Page number |
| `page_size` | uint64 | 50 | Items per page (max 500) |

**Response:** `200 OK` — `PaginatedResponse<VEXStatementItem>`

```json
{
  "data": [
    {
      "vex_id": "https://example.com/vex/2024-001",
      "document_id": "https://openvex.dev/docs/example/v1",
      "source_file": "golang-common.openvex.json",
      "product_purl": "pkg:golang/golang.org/x/net",
      "vuln_id": "CVE-2024-45338",
      "cve_id": "CVE-2024-45338",
      "aliases": ["GHSA-w32m-9786-jp63", "GO-2024-3333"],
      "status": "not_affected",
      "justification": "vulnerable_code_not_present",
      "impact_statement": "The vulnerable HTTP/2 code path is not used",
      "action_statement": "",
      "vex_timestamp": "2024-12-01T00:00:00Z",
      "ingested_at": "2026-05-20T14:30:00Z",
      "sbom_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
      "author": "Example Org Security Team",
      "role": "automated vulnerability triage",
      "tooling": "VEXViper/0.1.0",
      "status_notes": "confidence=0.94; vulnerable symbol not reachable",
      "affected_sboms": [
        {
          "sbom_id": "a1b2c3d4-...",
          "document_name": "etcd-v3.5.12"
        }
      ]
    }
  ],
  "total": 42,
  "page": 1,
  "page_size": 50
}
```

`sbom_id` (#350) marks the SBOM the statement is scoped to; it is omitted for **unscoped** statements, whose product could not be resolved at ingest — those suppress findings in no SBOM. Unscoped statements are not permanently inert: the persisted product `@id` (`product_ref`, migration `020`) lets the parsing worker re-resolve and scope them after each later SBOM ingest (**VEX rescue**). `author`, `role`, `tooling` and `status_notes` (#334) carry the statement's provenance, taken from the OpenVEX document (`author`/`role`/`tooling`) and statement (`status_notes`) at ingest. All four are omitted when the source document does not set them — including every statement ingested before migration `017`. Automated producers (VEXViper, #338) set `tooling` and write confidence + reasoning into `status_notes`; a `role`/`tooling`-based automated-vs-human badge and a `?vex_source=` filter follow in Phase 3.

---

## Packages

### `GET /api/v1/packages/search`

Search packages by name across all ingested SBOMs.

**Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `q` | string | ✅ | Search query (case-insensitive substring match) |
| `page` | uint64 | — | Page number (default 1) |
| `page_size` | uint64 | — | Items per page (default 50, max 500) |

**Response:** `200 OK`
```json
{
  "total_results": 15,
  "items": [
    {
      "package_name": "golang.org/x/crypto",
      "purl": "pkg:golang/golang.org/x/crypto",
      "project_count": 87,
      "versions": ["v0.21.0", "v0.22.0", "v0.23.0"],
      "projects": [
        {
          "project_name": "etcd-v3.5.12",
          "version": "v0.21.0",
          "sbom_id": "a1b2c3d4-..."
        }
      ]
    }
  ],
  "page": 1,
  "page_size": 50,
  "query": "crypto"
}
```

**Errors:**
- `400` — Missing required query parameter `q`

### `GET /api/v1/packages/detail`

Detailed information about a specific package, listing all projects that use it.

**Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `name` | string | ✅ | Exact package name |
| `page` | uint64 | — | Page number (default 1) |
| `page_size` | uint64 | — | Items per page (default 50, max 500) |

**Response:** `200 OK`
```json
{
  "package_name": "golang.org/x/crypto",
  "total_projects": 87,
  "projects": [
    {
      "project_name": "etcd-v3.5.12",
      "version": "v0.21.0",
      "sbom_id": "a1b2c3d4-..."
    }
  ],
  "page": 1,
  "page_size": 50
}
```

**Errors:**
- `400` — Missing required query parameter `name`

---

## Global Search

### `GET /api/v1/search`

Faceted search across packages, projects, vulnerabilities, and licenses in a single request. Powers the navbar typeahead and the `/search` results page in the UI.

**Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `q` | string | ✅ | Search query, minimum 2 characters (case-insensitive substring match) |
| `limit` | uint64 | — | Max results per facet (default 5, max 50) |

Vulnerabilities match on the vulnerability ID, any of its OSV aliases (#412) and the summary text; each result carries `cve_id` and `aliases`. Projects match on the derived project key (`org/repo` for S3 sources, document name otherwise).

**Response:** `200 OK`
```json
{
  "query": "grpc",
  "packages": [
    {
      "package_name": "google.golang.org/grpc",
      "purl": "pkg:golang/google.golang.org/grpc@v1.60.0",
      "project_count": 87
    }
  ],
  "total_packages": 3,
  "projects": [
    {
      "project_name": "grpc/grpc-go",
      "sbom_count": 4,
      "latest_sbom_id": "a1b2c3d4-..."
    }
  ],
  "total_projects": 1,
  "vulnerabilities": [
    {
      "vuln_id": "GHSA-abcd-efgh-ijkl",
      "cve_id": "CVE-2024-9999",
      "aliases": ["CVE-2024-9999"],
      "severity": "HIGH",
      "summary": "gRPC denial of service",
      "affected_sboms": 7
    }
  ],
  "total_vulnerabilities": 1,
  "licenses": [
    {
      "license_id": "Apache-2.0",
      "category": "permissive",
      "sbom_count": 100
    }
  ],
  "total_licenses": 1
}
```

Facet arrays are always present (empty when no matches). Each facet returns at most `limit` items; the `total_*` fields report the full match counts.

**Errors:**
- `400` — Query parameter `q` missing or shorter than 2 characters

### `GET /api/v1/packages/archived`

Packages whose upstream GitHub repository has been archived (supply-chain risk
indicator). One row per (SBOM, package) pair, so a dependency shared by five
projects appears five times — group by `repo` client-side.

Only repositories that something in the corpus still depends on are reported.
`archived_repos_count` in [dashboard stats](#get-apiv1statsdashboard) counts the
distinct `repo` values of exactly this endpoint, so the banner and the list can
never disagree.

**Query parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `sbom_id` | UUID | Only rows of this SBOM. Use it when you need the archived packages of one document — the unscoped list is corpus-wide (~100k rows on a large instance) and is served to one caller at a time. |

**Response:** `200 OK`
```json
[
  {
    "sbom_id": "6f2b525a-fbde-5b43-aa92-ac06a3f7220d",
    "source_file": "k2s/k2s-0.3.0.spdx.json",
    "project_name": "k2s",
    "project_version": "0.3.0",
    "package_name": "gopkg.in/yaml.v3",
    "package_purl": "pkg:golang/gopkg.in/yaml.v3@v3.0.1",
    "repo": "go-yaml/yaml",
    "last_pushed": "2025-04-01T17:00:11Z",
    "stars": 7019
  }
]
```

Returns `[]` when nothing is affected, never `null`.

**Errors:**
- `400` — `sbom_id` is not a UUID

{{% alert title="Import path ≠ repository" color="info" %}}
`repo` is the GitHub repository, which frequently has no textual relationship
to the package: `gopkg.in/yaml.v3` lives in `go-yaml/yaml`, `k8s.io/client-go`
in `kubernetes/client-go`, `google.golang.org/grpc` in `grpc/grpc-go`. The
mapping is maintained in `internal/github` and applied on both the ingest and
the query side — do not try to derive one from the other by string matching.
{{% /alert %}}

### `GET /api/v1/packages/archived/repos`

The same findings grouped by archived repository and paginated. This is what
the *Archived Packages* UI page uses: pagination happens over repositories
**before** any package rows are read, so one page costs a bounded amount of
memory regardless of how many SBOMs depend on `json-iterator/go`.

Repositories are ordered by `stars` descending, then by name. Each repository
lists every SBOM that depends on it exactly once, without the package names
(use the flat endpoint with `sbom_id` for those).

**Query parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `page` | int | 1 | 1-based page over repositories |
| `page_size` | int | 20 | Repositories per page, max 500 |

**Response:** `200 OK`
```json
{
  "data": [
    {
      "repo": "go-yaml/yaml",
      "stars": 7019,
      "last_pushed": "2025-04-01T17:00:11Z",
      "sboms": [
        {
          "sbom_id": "6f2b525a-fbde-5b43-aa92-ac06a3f7220d",
          "project_name": "k2s",
          "project_version": "0.3.0"
        }
      ]
    }
  ],
  "total": 91,
  "page": 1,
  "page_size": 20
}
```

`total` is the number of distinct archived repositories, identical to
`archived_repos_count` in dashboard stats. A page past the end returns an
empty `data` array with the same `total`.

---

## Clusters

### `GET /api/v1/clusters`

List all known clusters with summary statistics. Returns an array of clusters sorted by SBOM count (descending).

**Response:** `200 OK`
```json
[
  {
    "name": "production",
    "sbom_count": 85,
    "package_count": 12400,
    "vuln_count": 423,
    "last_ingested": "2026-06-01T14:30:00Z"
  },
  {
    "name": "staging",
    "sbom_count": 42,
    "package_count": 6100,
    "vuln_count": 198,
    "last_ingested": "2026-06-01T12:00:00Z"
  }
]
```

{{% alert title="Note" color="info" %}}
Clusters with `name: ""` represent SBOMs ingested before multi-cluster support was enabled (migration 012). They appear as an empty string in the listing.
{{% /alert %}}

### `GET /api/v1/clusters/{name}/stats`

Per-cluster dashboard statistics including severity breakdown and license distribution.

**Path Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `name` | string | Cluster name (max 200 chars) |

**Response:** `200 OK`
```json
{
  "cluster": "production",
  "total_sboms": 85,
  "total_packages": 12400,
  "total_vulnerabilities": 423,
  "critical_vulns": 12,
  "high_vulns": 89,
  "medium_vulns": 210,
  "low_vulns": 112,
  "license_breakdown": {
    "permissive": 9800,
    "copyleft": 340,
    "unapproved": 410,
    "unknown": 1850
  },
  "last_ingested": "2026-06-01T14:30:00Z"
}
```

**Error Responses:**
- `400 Bad Request` — cluster name empty or exceeds 200 characters
- `404 Not Found` — no SBOMs exist for this cluster

### `GET /api/v1/clusters/{name}/vulnerabilities`

[`GET /api/v1/vulnerabilities`](#get-apiv1vulnerabilities) with `cluster` set to `{name}` (#459). Takes the same parameters; `page`, `page_size`, `scope` and the other ownership filters narrow it further. `?cluster=` on this route is a `400` (the path already names the cluster). An unknown cluster returns an empty page, not a `404`.

### `GET /api/v1/clusters/{name}/sboms`

Paginated list of SBOMs for a specific cluster.

**Path Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `name` | string | Cluster name (max 200 chars) |

**Query Parameters:** Standard pagination (`page`, `page_size`)

**Response:** `200 OK` — Standard `PaginatedResponse[SBOMListItem]`
```json
{
  "data": [
    {
      "sbom_id": "550e8400-e29b-41d4-a716-446655440000",
      "source_file": "s3://platform-sboms/containerd/v1.7.spdx.json",
      "spdx_version": "SPDX-2.3",
      "document_name": "containerd-v1.7",
      "package_count": 245,
      "vuln_count": 12,
      "ingested_at": "2026-06-01T14:30:00Z"
    }
  ],
  "total": 85,
  "page": 1,
  "page_size": 50
}
```

---

## Namespaces

Namespaces are the second ownership dimension (#138). Unlike a cluster name, a
**namespace name is only unique within a cluster** — `payments` commonly exists
in `prod-eu`, `prod-us` and `staging` at the same time. Every namespace endpoint
therefore accepts an optional `cluster` query parameter:

| `cluster` | Meaning |
|-----------|---------|
| omitted / blank | Aggregate this namespace across the whole fleet |
| `prod-eu` | Only the `prod-eu` slice of this namespace |

See [Fleet Views]({{< relref "/docs/ownership" >}}) for the configuration side
and a runnable example.

### `GET /api/v1/namespaces`

List all known namespaces with summary statistics, sorted by SBOM count
(descending).

**Query Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `cluster` | string | Optional cluster scope (max 200 chars) |

**Response:** `200 OK`
```json
[
  {
    "name": "payments",
    "cluster_count": 3,
    "sbom_count": 4,
    "package_count": 14,
    "vuln_count": 89,
    "last_ingested": "2026-09-18T07:06:19Z"
  },
  {
    "name": "search",
    "cluster_count": 1,
    "sbom_count": 1,
    "package_count": 4,
    "vuln_count": 34,
    "last_ingested": "2026-09-18T07:06:16Z"
  }
]
```

`cluster_count` is the number of distinct clusters this namespace appears in —
the fastest way to spot a name that is reused by several teams. When the listing
is filtered, each item additionally echoes the `cluster` it was scoped to.

**Error Responses:**
- `400 Bad Request` — `cluster` exceeds 200 characters

### `GET /api/v1/namespaces/{name}/stats`

Per-namespace statistics including severity breakdown and license distribution.
Mirrors the shape of `GET /api/v1/clusters/{name}/stats`, plus the list of
clusters the namespace spans.

**Path Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `name` | string | Namespace name (max 200 chars) |

**Query Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `cluster` | string | Optional cluster scope (max 200 chars) |

**Response:** `200 OK`
```json
{
  "namespace": "payments",
  "cluster": "staging",
  "clusters": ["staging"],
  "total_sboms": 1,
  "total_packages": 4,
  "total_vulnerabilities": 18,
  "critical_vulns": 0,
  "high_vulns": 1,
  "medium_vulns": 5,
  "low_vulns": 12,
  "license_breakdown": { "permissive": 3 },
  "last_ingested": "2026-09-18T07:06:15Z"
}
```

**Error Responses:**
- `400 Bad Request` — namespace name empty or either value exceeds 200 characters
- `404 Not Found` — no SBOMs exist for this namespace (in this scope)

### `GET /api/v1/namespaces/{name}/vulnerabilities`

[`GET /api/v1/vulnerabilities`](#get-apiv1vulnerabilities) with `namespace` set to `{name}` (#459). Add `?cluster=` to scope it to the namespace of one cluster; without it the namespace is aggregated across the fleet. Takes the same parameters as the listing. An unknown namespace returns an empty page.

### `GET /api/v1/namespaces/{name}/sboms`

Paginated list of SBOMs in a namespace.

**Query Parameters:** `cluster` plus standard pagination (`page`, `page_size`)

**Response:** `200 OK` — Standard `PaginatedResponse[SBOMListItem]`. Each item
carries its `cluster`, `namespace` and `project`.

---

## Fleet

### `GET /api/v1/fleet`

The complete `cluster → namespace → project` hierarchy in a single response.
This is what the UI's Fleet tree renders; fetching it per cluster would turn a
50-cluster fleet into 50 round trips on page load.

**Response:** `200 OK`
```json
[
  {
    "name": "prod-eu",
    "sbom_count": 4,
    "vuln_count": 116,
    "namespaces": [
      {
        "name": "payments",
        "sbom_count": 2,
        "vuln_count": 41,
        "projects": [
          { "name": "ledger", "sbom_count": 1, "vuln_count": 15, "last_ingested": "2026-09-18T07:06:18Z" },
          { "name": "payment-api", "sbom_count": 1, "vuln_count": 26, "last_ingested": "2026-09-18T07:06:13Z" }
        ]
      }
    ]
  }
]
```

Cluster and namespace counts are the sums of their children. An empty `name` at
any level means that dimension is **unassigned** for those SBOMs — it is
returned rather than hidden, because a large unassigned bucket is the clearest
signal that ingestion labelling is not configured.

---

## Transparency Exchange API

The [TEA endpoints](/docs/tea/) expose immutable numbered collection and VEX
artifact revisions. Collection and VEX publication returns `503` when the
configured snapshot store is disabled or unavailable.

## Security Headers

All responses include:

| Header | Value |
|--------|-------|
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `DENY` |
| `Content-Security-Policy` | `default-src 'none'; frame-ancestors 'none'` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=()` |

## CORS

Configured via environment variables for cross-origin web clients and dashboards (#136):

| Environment Variable | Default | Description |
|---|---|---|
| `CORS_ALLOWED_ORIGINS` | `*` | Comma-separated list of allowed origins (e.g. `https://dashboard.example.com`). Set to specific origins in production. |
| `CORS_ALLOWED_METHODS` | _(route defaults)_ | Comma-separated allowed HTTP methods (e.g. `GET,POST,PATCH,OPTIONS`). When unset, defaults to route-scoped methods: `GET, HEAD, OPTIONS`, with `POST` on upload/evidence endpoints and `PATCH` on `/api/v1/sboms/{id}`. Setting this replaces the defaults globally across all routes. |
| `CORS_ALLOWED_HEADERS` | `Content-Type, Authorization, X-Service-Token, X-API-Key, X-Filename, X-Evidence-Ref, X-Request-ID` | Comma-separated list of allowed request headers. Setting this replaces the defaults globally. |
| `CORS_ALLOW_CREDENTIALS` | `false` | When `true`, emits `Access-Control-Allow-Credentials: true` for matched origins. Per W3C CORS specifications, credentials are never sent with wildcard `*` origins. |
| `CORS_MAX_AGE` | `86400` | Preflight cache duration in seconds (`Access-Control-Max-Age`). Set to `0` to disable preflight caching. |

{{% alert title="Important" color="info" %}}
Configuring `CORS_ALLOWED_METHODS` or `CORS_ALLOWED_HEADERS` **replaces** the built-in defaults globally rather than appending to them:
- If `CORS_ALLOWED_METHODS` is set to `GET,POST,OPTIONS`, browser `PATCH` requests to `/api/v1/sboms/{id}` will be blocked by CORS preflight. Include `PATCH` if browser clients need to update SBOM metadata.
- If `CORS_ALLOWED_HEADERS` is configured with a custom header list that omits `X-API-Key` or `Authorization`, authenticated browser requests using those headers will be rejected during preflight.
{{% /alert %}}

---

## Headless Mode

When deployed with `ui.enabled: false` in Helm values, BOMHort runs as a pure API service:

- All endpoints above remain available
- No UI container is deployed
- No Nginx, no static file serving
- Ideal for CI/CD integrations, custom dashboards, or aggregation by external tools

```yaml
# values-headless.yaml
ui:
  enabled: false

apiGateway:
  ingress:
    enabled: true
    hosts:
      - sbom-api.internal.example.com
```

---

## Usage Examples

### curl

```bash
# Get dashboard overview
curl -s http://localhost:8080/api/v1/stats/dashboard | jq .

# Search SBOMs
curl -s "http://localhost:8080/api/v1/sboms?search=containerd&page_size=10" | jq .

# Get vulnerabilities (all findings, each with its VEX status attached)
curl -s "http://localhost:8080/api/v1/vulnerabilities?page_size=100" | jq .

# Check which projects are affected by a CVE
curl -s http://localhost:8080/api/v1/vulnerabilities/CVE-2024-45338/affected-projects | jq .

# Search packages
curl -s "http://localhost:8080/api/v1/packages/search?q=crypto" | jq .
```

### CI/CD Integration (GitHub Actions)

```yaml
- name: Check for critical vulnerabilities
  run: |
    CRITICAL=$(curl -sf "$BOMHORT_URL/api/v1/stats/dashboard" | jq '.critical_vulns')
    if [ "$CRITICAL" -gt 0 ]; then
      echo "::error::$CRITICAL critical vulnerabilities detected"
      exit 1
    fi
```
