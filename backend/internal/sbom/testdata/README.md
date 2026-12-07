# SBOM Scanner Fixtures (`alpine:3.20`)

These fixtures were generated with real scanner binaries against `alpine:3.20` (for `#461`).

## Tool Versions & Commands

### `waybill` (`0.20.0`)

Generates `waybill_alpine_cdx_1_6.cdx.json` (CycloneDX 1.6), `waybill_alpine_spdx_2_3.spdx.json` (SPDX 2.3), and `waybill_alpine_spdx_3_0_1.spdx.json` (SPDX 3.0.1 JSON-LD) with all 6 producer identifiers (`k8s_cluster`, `k8s_namespace`, `k8s_workload_kind`, `k8s_workload_name`, `k8s_workload_uid`, and auto-detected `image`):

```sh
waybill sbom scan \
  --image alpine:3.20 \
  --image-src remote \
  --format cyclonedx-json,spdx-2.3-json,spdx-3-json \
  --output cyclonedx-json=waybill_alpine_cdx_1_6.cdx.json \
  --output spdx-2.3-json=waybill_alpine_spdx_2_3.spdx.json \
  --output spdx-3-json=waybill_alpine_spdx_3_0_1.spdx.json \
  --id k8s_cluster=prod-eu-1 \
  --id k8s_namespace=payments \
  --id k8s_workload_kind=Deployment \
  --id k8s_workload_name=checkout-api \
  --id k8s_workload_uid=11111111-2222-3333-4444-555555555555
```

### `syft` (`1.57.2`)

Generates `syft_alpine_cdx_1_6.cdx.json` (CycloneDX 1.6):

```sh
syft registry:alpine:3.20 -o cyclonedx-json@1.6=syft_alpine_cdx_1_6.cdx.json
```

### `trivy` (`0.77.0`)

Generates `trivy_alpine_cdx_1_7.cdx.json` (CycloneDX 1.7):

```sh
trivy image --format cyclonedx --output trivy_alpine_cdx_1_7.cdx.json alpine:3.20
```
