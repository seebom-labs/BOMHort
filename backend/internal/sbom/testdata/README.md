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

# OS and Go image fixtures (`#720`)

These fixtures are real scanner output for three images, saved byte for byte. Each image is pinned by the digest of its linux/amd64 manifest.

| Image | Digest | Files |
|---|---|---|
| `debian:12-slim` | `sha256:311f7a192fd9a92b165a86b32fa3aae9005b11849bfb1db2d4fd784559ee464f` | `syft_debian_cdx_1_6.cdx.json`, `trivy_debian_cdx_1_7.cdx.json` |
| `redhat/ubi9-minimal` | `sha256:ad46a275b07f104fed21342bb7c84928d966aaf1d3dd280e384f734b6db8ad8d` | `syft_ubi9_cdx_1_6.cdx.json`, `trivy_ubi9_cdx_1_7.cdx.json` |
| `traefik/whoami:v1.11.0` | `sha256:4f90b33ddca9c4d4f06527070d6e503b16d71016edea036842be2a84e60c91cb` | `syft_whoami_cdx_1_6.cdx.json`, `syft_whoami_spdx_2_3.spdx.json`, `trivy_whoami_cdx_1_7.cdx.json` |

`SYFT_FILE_METADATA_SELECTION=none` keeps file components out of the syft CycloneDX output. The Debian file drops from 1.0 MB to 221 kB. The syft SPDX documents still list every file the OS packages own: 2.1 MB for Debian and 0.97 MB for UBI. Those two are left out until the size limit question on #720 is answered. The whoami image has a syft SPDX file.

## Tool Versions & Commands

### `syft` (`1.57.2`)

```sh
export SYFT_FILE_METADATA_SELECTION=none
syft registry:docker.io/library/debian@sha256:311f7a192fd9a92b165a86b32fa3aae9005b11849bfb1db2d4fd784559ee464f -q \
  -o cyclonedx-json@1.6=syft_debian_cdx_1_6.cdx.json
syft registry:docker.io/redhat/ubi9-minimal@sha256:ad46a275b07f104fed21342bb7c84928d966aaf1d3dd280e384f734b6db8ad8d -q \
  -o cyclonedx-json@1.6=syft_ubi9_cdx_1_6.cdx.json
syft registry:docker.io/traefik/whoami@sha256:4f90b33ddca9c4d4f06527070d6e503b16d71016edea036842be2a84e60c91cb -q \
  -o cyclonedx-json@1.6=syft_whoami_cdx_1_6.cdx.json \
  -o spdx-json@2.3=syft_whoami_spdx_2_3.spdx.json
```

### `trivy` (`0.77.0`)

```sh
trivy image --quiet --image-src remote --format cyclonedx --output trivy_debian_cdx_1_7.cdx.json \
  docker.io/library/debian@sha256:311f7a192fd9a92b165a86b32fa3aae9005b11849bfb1db2d4fd784559ee464f
trivy image --quiet --image-src remote --format cyclonedx --output trivy_ubi9_cdx_1_7.cdx.json \
  docker.io/redhat/ubi9-minimal@sha256:ad46a275b07f104fed21342bb7c84928d966aaf1d3dd280e384f734b6db8ad8d
trivy image --quiet --image-src remote --format cyclonedx --output trivy_whoami_cdx_1_7.cdx.json \
  docker.io/traefik/whoami@sha256:4f90b33ddca9c4d4f06527070d6e503b16d71016edea036842be2a84e60c91cb
```

## Differences between the tools

The two scanners write some PURLs differently. The fixtures keep both forms.

- Debian epoch: syft puts it in the version (`bsdutils@1:2.38.1-5+deb12u3`). Trivy writes `epoch=1` as a qualifier.
- RPM epoch: both write `epoch=` as a qualifier.
- RPM distro: syft writes `distro=rhel-9.9`, trivy `distro=redhat-9.9`.
- Go standard library: syft writes `pkg:golang/stdlib@1.24.1`, trivy `pkg:golang/stdlib@v1.24.1`.
