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

## Stack-trace evidence (optional, needs Pixie)

`/bin/prometheus` is one statically linked Go binary, so file-level evidence
names the same file for all 244 modules in it. Stack traces sampled while
Prometheus runs tell them apart: `stack_evidence.py` maps every sampled frame to
its Go module and package and grades each finding by the affected packages and
functions that the Go vulnerability database lists for it:

| level | meaning |
|---|---|
| function | a listed affected function was on CPU |
| package | an affected package was on CPU, its listed functions were not |
| module | the module was on CPU, its affected packages were not |
| not-seen | linked into the binary, never on CPU |

The listed functions include exported entry points that reach the flaw, so a
listed function on CPU means the affected path is in use, not that the flaw was
triggered. Sampling sees on-CPU code during the capture window only.

This step does not run in CI: the stacks come from the Pixie Edge Module (PEM),
which today needs the whole Pixie stack and an API key.

To run it by hand:

1. Install Pixie as in the [k8sstormcenter/soc installer](https://github.com/k8sstormcenter/soc/tree/lts#install)
   (Vizier `0.14.19-anc10-bpf7`), with these PEM settings: stack-trace sample
   period 2 ms (container argument
   `--stirling_profiler_stack_trace_sample_period_ms=2`, default 11 ms) and
   profiler table update period 6 s (environment `PL_PROFILER_UPDATE_PERIOD=6`,
   default 30 s; at 2 ms the default period fails to allocate the stack map).
2. Run Prometheus and its load as in the workflow, for about 10 minutes.
3. Right after the load, export the pod's stacks; PEM keeps a bounded window:

   ```bash
   px run -c <cluster-id> -f examples/runtime/prometheus/stacks.pxl -o json > stacks.json
   ```

4. Grade the findings with the image SBOM and the BOMHort findings of the
   workflow artifact:

   ```bash
   python3 examples/runtime/prometheus/stack_evidence.py --stacks stacks.json --syft image.syft.json --binary /bin/prometheus --findings result/bomhort-findings.json --summary stack-evidence.md
   ```

Backlog: rerun this with a standalone PEM (no Vizier control plane, no cloud,
no API key) once one exists, and add it to the workflow.
