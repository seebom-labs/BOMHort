---
title: "Getting Started"
linkTitle: "Getting Started"
type: docs
weight: 1
description: >
  Quick start guide for running BOMHort locally or on Kubernetes.
---

<img src="/images/dashboard-screenshot.png" alt="BOMHort Dashboard" style="width: 100%; border-radius: 8px; border: 1px solid var(--sb-border); margin-bottom: 2rem;">

{{% alert title="Project rename" color="info" %}}
BOMHort is the new project name (formerly known as SeeBOM). Details: [Why we renamed SeeBOM to BOMHort](/docs/getting-started/rename/).
{{% /alert %}}

## Prerequisites

| Tool | Minimum Version |
|------|----------------|
| Docker + Docker Compose | v2.20+ |
| Go | 1.26+ (only for local dev) — `backend/go.mod` pins `go 1.26.9` |
| Node.js | 22+ (only for local dev) |

## Option A: Full Stack via Docker Compose (Recommended)

```bash
# 1. Clone the repo
git clone https://github.com/seebom-labs/BOMHort.git && cd BOMHort

# 2. Place your SBOM files in the sboms/ directory
#    Supported formats: SPDX JSON, CycloneDX JSON, in-toto attestation envelopes
#    (format is auto-detected — any .json file works)
#    Included examples: _example.spdx.json, _example-intoto.spdx.json,
#              _example.cdx.json, _example-violations.spdx.json, _example.openvex.json

# 3. Start everything
make dev

# Or without make:
docker compose up --build -d
```

This starts:
- **ClickHouse** on `localhost:9000` (TCP) / `localhost:8123` (HTTP)
- **API Gateway** on `localhost:8080`
- **Ingestion Watcher** (runs once, scans `sboms/` for new files)
- **Parsing Worker** (processes queued SBOM/VEX files)
- **Angular UI** on `localhost:8090`

Open **http://localhost:8090** in your browser.

## Option B: Local Kubernetes (Kind)

Deploy the full stack to a local [Kind](https://kind.sigs.k8s.io/) cluster:

```bash
# 1. Copy secrets template and fill in your values
cp examples/kind/secrets.env.example local/secrets.env
vi local/secrets.env

# 2. Deploy (builds images, loads into Kind, installs via Helm)
make kind-up

# UI: http://localhost:8090   API: http://localhost:8080/healthz
```

## Option C: Local Development (Hot Reload)

```bash
# 1. Start only ClickHouse
make ch-only

# 2. Run the migrations (first time only)
make ch-migrate

# 3. In separate terminals:
make api      # API Gateway
make ingest   # Ingestion Watcher (once)
make worker   # Parsing Worker
make ui-dev   # Angular dev server (http://localhost:4200)
```

## Configuration (`.env`)

Copy `.env.example` to `.env` and adjust:

```bash
cp .env.example .env
```

| Variable | Default | Description |
|----------|---------|-------------|
| `S3_BUCKETS` | *(empty)* | JSON array of S3 bucket configs (recommended) |
| `S3_BUCKET` | *(empty)* | Single S3 bucket name (alternative) |
| `SBOM_SOURCE_DIR` | `./sboms` | Path to local SBOM files |
| `SBOM_LIMIT` | `0` | Max SBOMs to enqueue (`0` = unlimited) |
| `SBOM_IGNORE_PREFIX` | `_` | Skip local files starting with this prefix |
| `WORKER_REPLICAS` | `1` | Number of parallel workers. Keep `1`: only Kubernetes serialises claims across workers |
| `WORKER_BATCH_SIZE` | `50` | Jobs per polling cycle |
| `SKIP_OSV` | `false` | Skip vulnerability lookups for fast ingestion |
| `SKIP_GITHUB_RESOLVE` | `false` | Skip GitHub license resolution |
| `GITHUB_TOKEN` | *(empty)* | GitHub PAT (increases rate limit to 5000 req/h) |
| `SKIP_NPM_RESOLVE` | `false` | Skip npm registry license resolution |
| `SKIP_NUGET_RESOLVE` | `false` | Skip NuGet license resolution |
| `SKIP_DEPSDEV_RESOLVE` | `false` | Skip deps.dev fallback license resolution |
| `SKIP_PACKAGIST_RESOLVE` | `false` | Skip Packagist (Composer) license resolution |
| `SKIP_PYPI_RESOLVE` | `false` | Skip PyPI license resolution |
| `CLICKHOUSE_MAX_EXECUTION_TIME` | `30` | API gateway only: seconds one ClickHouse query may run (`0` = unset). See [Deployment → Query limits](/docs/deployment/#query-limits) |
| `CLICKHOUSE_MAX_MEMORY_USAGE` | `0` | API gateway only: bytes one ClickHouse query may allocate (`0` = unset; Helm default 512 MiB) |
| `CLICKHOUSE_MAX_THREADS` | `0` | API gateway only: threads per ClickHouse query (`0` = server default) |
| `LICENSE_EXPRESSION_MODE` | *(empty → `strict`)* | Classification of compound SPDX expressions: `strict`, `permissive-wins` or `off`. See [Deployment → License Policy](/docs/deployment/#4-license-policy) |
| `EXCEPTIONS_SOURCE` | *(empty)* | License exceptions from an `https://` URL or `s3://bucket/key` instead of `EXCEPTIONS_FILE` (token: `EXCEPTIONS_SOURCE_TOKEN`). See [License Exceptions](/docs/license-exceptions/#exceptions-from-outside-the-cluster-source) |
| `EXCEPTIONS_REFRESH_INTERVAL` | `60s` | How often the exceptions are re-read; changes are re-applied to stored results automatically (`0` = only at startup) |
| `PRIVATE_VULNERABILITIES_SOURCE` | *(empty)* | Private advisories from an `https://` URL or `s3://bucket/key` instead of `PRIVATE_VULNERABILITIES_FILE` (token: `PRIVATE_VULNERABILITIES_SOURCE_TOKEN`). See [Private Vulnerabilities](/docs/private-vulnerabilities/) |
| `PRIVATE_VULNERABILITIES_REFRESH_INTERVAL` | `60s` | How often private vulnerability advisories are re-read (`0` = only at startup) |

{{% alert title="Recommended: Set GITHUB_TOKEN" color="warning" %}}
Without a GitHub token, license resolution is limited to **60 requests per hour** — most container-image SBOMs will have many packages stuck as `NOASSERTION`. Create a [Personal Access Token (classic)](https://github.com/settings/tokens) with **no scopes** and set it in your `.env` file. See [FAQ: Should I use a GitHub token?](/docs/faq/#should-i-use-a-github-token) for details.
{{% /alert %}}

## CI Integration

To push SBOMs from your GitHub Actions workflows, use the first-party composite action:

```yaml
name: CI
on: [push]

jobs:
  upload-sbom:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      # (Optional) Generate your SBOM here with Syft / cdxgen / bom

      - name: Upload SBOM to BOMHort
        uses: seebom-labs/BOMHort/.github/actions/upload-sbom@v1
        with:
          url: 'https://bomhort.example.com'
          token: ${{ secrets.BOMHORT_UPLOAD_TOKEN }}
          sbom: 'build/app.spdx.json'
          cluster: 'prod-eu'
          namespace: 'payments'
          tags: 'production,backend'
```

> **Pin the action version.** Use a full commit SHA or release tag instead of `@main`, which can change without notice. This example pins to the current action revision; update the pin deliberately when upgrading.

### Pull Request Gating with SARIF Export

To gate pull requests on vulnerability findings and upload a SARIF 2.1.0 report directly into GitHub Advanced Security / Code Scanning:

```yaml
      - name: Upload SBOM and gate on findings
        id: bomhort
        uses: seebom-labs/BOMHort/.github/actions/upload-sbom@v1
        with:
          url: 'https://bomhort.example.com'
          token: ${{ secrets.BOMHORT_UPLOAD_TOKEN }}
          sbom: 'build/app.spdx.json'
          wait: 'true'
          fail-on: 'high'
          sarif: 'bomhort-findings.sarif'

      - name: Upload SARIF report to GitHub
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: 'bomhort-findings.sarif'
```

### GitLab CI

For GitLab CI, include the reusable template `hack/ci/gitlab-upload.yml` to mirror the same upload inputs and security posture:

```yaml
include:
  - remote: 'https://raw.githubusercontent.com/seebom-labs/BOMHort/main/hack/ci/gitlab-upload.yml'

upload-sbom:
  extends: .bomhort-upload-sbom
  variables:
    BOMHORT_URL: 'https://bomhort.example.com'
    BOMHORT_TOKEN: $BOMHORT_UPLOAD_TOKEN
    BOMHORT_SBOM: 'build/app.spdx.json'
    BOMHORT_CLUSTER: 'prod-eu'
    BOMHORT_NAMESPACE: 'payments'
```
