# Prometheus runtime correlation on K3s

This example joins what a running Prometheus actually does with the SBOM and
the BOMHort findings of its image. It uses the public bob-daemon, BOMHort
`0.8.1` and the official Prometheus chart `31.3.1` (Prometheus `v3.17.0`).

```mermaid
flowchart TB
  K3s[Disposable K3s] --> Daemon[public bob-daemon]
  K3s --> BOMHort[BOMHort + ClickHouse]
  K3s --> Prometheus[Prometheus v3.17.0]
  Prometheus --> Learn[bobctl learn<br/>functional-tests.yaml]
  Learn --> Profile[learned RuntimeProfile<br/>image digest, execs, opens]
  Daemon --> SBOM[SBOM bob-daemon generated<br/>for the same image digest]
  SBOM --> Convert[sbomsyft_to_spdx.py<br/>SPDX with per-package file locations]
  Convert --> BOMHort
  BOMHort --> Findings[findings of the uploaded SBOM]
  Profile --> Correlate[bobctl correlate]
  Convert --> Correlate
  Findings --> Correlate
  Correlate --> Result[executed / mapped / opened / not-observed<br/>per package, with its findings]
```

## Steps

The `Public bob-daemon` workflow runs the example on a GitHub-hosted runner:

1. Install K3s with the official installer, then `make bob-daemon-install`.
2. Install the ClickHouse operator and the published BOMHort release, with
   `gitSync.enabled=false` so that uploaded SBOMs are parsed.
3. Install Prometheus with the official chart.
4. `bobctl learn --require-complete` with `functional-tests.yaml`, then export
   the `prometheus-server` container's learned RuntimeProfile.
5. Take the SBOM bob-daemon generated for the profile's image digest (an
   `SBOMSyft` object in the `honey` namespace) and write it as SPDX with each
   package's image file locations (`sbomsyft_to_spdx.py`).
6. Upload that SBOM to BOMHort, look it up by image digest and download its
   findings.
7. `bobctl correlate` with the profile, the SBOM and the findings.

The SBOM has to describe the image: `bobctl correlate` places a package by the
files it occupies in the image, which a source-release SBOM does not name.

## Result

The modules compiled into `/bin/prometheus` come out `executed` (the evidence
path is `/usr/bin/prometheus` after the `/bin` symlink is resolved). The same
modules compiled into `/bin/promtool`, and busybox, come out `not-observed`:
present in the image, not run by this workload. `not-observed` is not evidence
that a component is unreachable or safe.

The workflow artifact holds the learned profile, the SBOM, the BOMHort
findings, `correlate.json` and `correlate.md`; the job summary shows
`correlate.md`. To list the executed packages that carry findings:

```bash
jq '.packages[] | select(.use == "executed" and (.vulnerabilities | length > 0))' correlate.json
```

Run the converter's unit tests with:

```bash
python3 -B -m unittest discover -s examples/runtime/prometheus -p 'test_*.py' -v
```
