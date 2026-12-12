# BOMHort – Local Kind Deployment

Deploy BOMHort to a local [Kind](https://kind.sigs.k8s.io/) cluster for development and testing.

## Prerequisites

- [Kind](https://kind.sigs.k8s.io/) ≥ v0.20
- [kubectl](https://kubernetes.io/docs/tasks/tools/)
- [Helm](https://helm.sh/docs/intro/install/) ≥ 3.12
- Docker (or Podman with Docker compat)

## Setup

Steps 1 and 2 are optional: without them `make kind-up` deploys with
[`values-kind.yaml`](values-kind.yaml) and the ClickHouse password `bomhort`.
Everything under `local/` is git-ignored.

### 1. Create secrets (optional)

```bash
mkdir -p local && cp examples/kind/secrets.env.example local/secrets.env
vi local/secrets.env
```

Fill in:
- `CLICKHOUSE_PASSWORD` — pick any password for local dev
- `GITHUB_TOKEN` — (optional) GitHub PAT for license resolution (increases rate limit from 60 → 5000 req/h)
- `S3_ACCESS_KEY` / `S3_SECRET_KEY` — (optional) for private S3 buckets

### 2. Configure SBOM source (optional)

Copy `values-kind.yaml` to `local/values-local.yaml` and set your S3 bucket(s); it is used instead of `values-kind.yaml` when present:

```yaml
s3:
  buckets: '[{"name":"my-org-sboms","region":"us-east-1"}]'
```

Without S3, the chart creates an empty PVC; copy SBOMs into it or enable `gitSync` for a small repo.

### 3. Deploy

```bash
make kind-up
```

This runs [`hack/kind/setup.sh`](../../hack/kind/setup.sh), which is safe to re-run. It will:
1. Create a Kind cluster named `bomhort` (see [`kind-config.yaml`](kind-config.yaml)); it does not touch other Kind clusters
2. Install a pinned release of the [Altinity ClickHouse Operator](https://github.com/Altinity/clickhouse-operator)
3. Build the images, load them into Kind and deploy BOMHort via Helm with [`values-kind.yaml`](values-kind.yaml) (or `local/values-local.yaml`)
4. If S3 is configured: Ingestion Watcher streams SBOMs from your buckets
5. If S3 is not configured: the Ingestion Watcher scans the (initially empty) PVC

#### Testing a published release candidate

`make kind-up` deploys images built from your working tree. To test what was actually published — chart and images from GHCR, nothing built locally — upgrade the running installation to the RC:

```bash
make kind-deploy-release VERSION=0.8.0-rc.1
# an RC published by a fork:
make kind-deploy-release VERSION=0.8.0-rc.1 RELEASE_REPO=<owner>/<repo>
```

This uses `local/values-local.yaml` if present, otherwise [`values-kind.yaml`](values-kind.yaml), with the image tag and pull policy pointed at the release. Because it upgrades in place, it also exercises the upgrade path.

### 4. Access

| Service | URL |
|---------|-----|
| UI | http://localhost:8090 |
| API | http://localhost:8080/healthz |

### 5. Monitor

```bash
# Watch pods
kubectl get pods -n bomhort -w

# Check ingestion progress
curl -s http://localhost:8080/api/v1/stats/dashboard | jq .total_sboms

# Worker logs
kubectl logs -n bomhort -l app.kubernetes.io/component=parsing-worker --tail=20
```

### 6. Re-ingest (without re-downloading)

If you change the license policy or want to re-process all SBOMs:

```bash
make kind-reingest
```

This truncates all data tables and re-queues all SBOMs from the PVC.

### 7. Tear down

```bash
make kind-down
```

## File Reference

| File | Description |
|------|-------------|
| `kind-config.yaml` | Kind cluster config (maps the UI/API NodePorts to localhost:8090/8080) |
| `values-kind.yaml` | Helm values for Kind (smaller resources, NodePort, PVC fallback) |
| `secrets.env.example` | Template for the optional `local/secrets.env` (NEVER commit the real file) |

## Architecture (Kind)

```
                    ┌─────────────────────┐
                    │  S3 Buckets (AWS,   │
                    │  MinIO, GCS)        │
                    │  ← default source   │
                    └────────┬────────────┘
                             │ s3://
┌────────────────────────────┼────────────────────────────────┐
│  Kind Cluster (bomhort)     │                                │
│                            ▼                                │
│  ┌──────────┐  ┌───────────────┐  ┌──────────────────┐     │
│  │ ClickHouse│  │Parsing Workers│  │  API Gateway     │     │
│  │ (Operator)│  │  (2 replicas) │  │  :8080 → :30081  │     │
│  └──────────┘  └───────────────┘  └──────────────────┘     │
│                                                             │
│  ┌──────────┐  ┌───────────────┐  ┌──────────────────┐     │
│  │ Ingestion│  │  CVE Refresher│  │  UI (Angular)    │     │
│  │ Watcher  │  │  (CronJob)    │  │  :8090 → :30080  │     │
│  │ (CronJob)│  └───────────────┘  └──────────────────┘     │
│  └──────────┘                                               │
│                                                             │
│  ┌─────────────────────────────────────────────────────┐   │
│  │  PVC: bomhort-sbom-data (optional, fallback only)   │   │
│  └─────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────┘
     :8090 (UI)          :8080 (API)
       ↕                    ↕
    localhost             localhost
```

