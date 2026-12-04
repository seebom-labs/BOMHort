---
title: "Local OSV Scanning"
linkTitle: "Local OSV Scanning"
type: docs
weight: 7
description: >
  Evaluate packages against downloaded OSV exports instead of api.osv.dev, so
  your inventory never leaves the installation: what it guarantees, how to
  run it with Docker Compose and Kubernetes, and where its limits are.
---

By default BOMHort sends every package URL, with its exact version, to
[api.osv.dev](https://osv.dev) during ingestion and again in the daily CVE
refresh. That list says what you run and what is still unpatched, and some
organisations cannot hand it to a third party.

With `OSV_MODE=local` the same evaluation runs against a **snapshot** of OSV's
published exports. No package URL or version is sent anywhere. This is the
first, smaller step towards the full mirror in
[#60](https://github.com/seebom-labs/BOMHort/issues/60); see
[#547](https://github.com/seebom-labs/BOMHort/issues/547) for the scope.

## What it guarantees

- **No API fallback.** In local mode nothing asks api.osv.dev, also not for
  advisory details or for the severity of advisory-feed findings. A missing
  or broken snapshot stops the evaluation; it is never replaced by a query.
- **No download during lookups.** Exports are fetched by one sync step of the
  CVE refresher, scheduled like the refresher itself. Ingesting an SBOM only
  reads the snapshot.
- **One snapshot per run.** An ingestion job or a refresh run evaluates
  against one immutable snapshot, queries and advisory details alike. A sync
  that finishes in the middle of a run is picked up by the next one.
- **Never a clean result for something that was not checked.** A package that
  could not be evaluated is reported as incomplete with a reason, and a
  refresh run that left any package unevaluated is recorded as `incomplete`,
  not `completed`.

What a download does reveal is the **selection of ecosystems**: fetching
`Debian/all.zip` and `npm/all.zip` tells the bucket's operator that you have
Debian and npm packages, though not which ones or in which versions. To avoid
even that, take the global export (`OSV_SNAPSHOT_ECOSYSTEMS=all`, about 3 GB),
or provision the exports yourself from an internal mirror.

Local mode covers vulnerability data only. See [Other outbound
lookups](#other-outbound-lookups) for what else contacts the internet and how
to switch it off.

## How it works

1. The **cve-refresher** syncs the snapshot before it refreshes. For each
   export it downloads `{ecosystem}/all.zip` into a staging directory, enforces
   the download and uncompressed size limits, reads every record (which
   checks each zip entry's CRC) and requires each to parse as an OSV record
   with an id. It then builds a package index and records the files, their
   SHA-256, record counts and the time in a manifest.
2. Only a sync where every export passed is **activated**, with one atomic
   rename of `current.json`. A sync that fails in any way, whether a timeout,
   a truncated download, an oversized or malformed archive, or an ecosystem
   the source does not have, keeps the active snapshot and records the error.
3. An export that did not change is not downloaded or validated again
   (conditional request with the stored ETag, else the SHA-256 decides). If
   nothing changed the snapshot stays and the sync counts as a success, so an
   unchanged upstream never makes the installation look stale.
4. The **parsing worker** and the **refresher** evaluate against the active
   snapshot. Every file is checked against the manifest when the snapshot is
   opened; a snapshot that was changed or truncated afterwards is unusable,
   not partially read.
5. The refresher records the run's **coverage**: how many package URLs it
   checked and how many it could not fully evaluate, by reason. The API and
   the dashboard show it together with the snapshot's age.

Withdrawn advisories never produce new findings. Findings that are already
stored are left alone when an advisory is later modified or withdrawn: that
lifecycle is [#511](https://github.com/seebom-labs/BOMHort/issues/511), and
excluding withdrawn records from new matches does not solve it.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `OSV_MODE` | `remote` | `remote` asks api.osv.dev; `local` evaluates against the snapshot. |
| `OSV_SNAPSHOT_DIR` | `./osv-snapshots` | The snapshot directory (Compose: the shared volume at `/data/osv`). |
| `OSV_SNAPSHOT_SOURCE` | `https://osv-vulnerabilities.storage.googleapis.com` | Where exports are read from: osv.dev's bucket, an `https://` mirror with the same layout, or a `file://` directory. Plain `http://` is refused, also as a redirect target. |
| `OSV_SNAPSHOT_ECOSYSTEMS` | *(empty)* | OSV export names, comma-separated (`Debian,Alpine,npm`). Empty: the ones the stored package URLs need. `all`: the global export. |
| `OSV_SNAPSHOT_MAX_AGE` | `48h` | The snapshot is reported stale after this long without a successful sync. |
| `OSV_SNAPSHOT_MAX_DOWNLOAD_MB` | `4096` | Largest export a sync downloads. |
| `OSV_SNAPSHOT_MAX_UNCOMPRESSED_MB` | `32768` | Largest uncompressed size of one export's records. |
| `OSV_SNAPSHOT_S3_BUCKET` | *(empty)* | S3 bucket the refresher publishes snapshots to and every other component pulls them from. Must be one of `S3_BUCKETS`. Required on Kubernetes. Write access here is control over findings, see [Kubernetes](#kubernetes). |
| `OSV_SNAPSHOT_S3_PREFIX` | `_bomhort/osv-snapshots/` | Key prefix in that bucket. `_bomhort/` is skipped by the ingestion watcher. |

With the empty default for `OSV_SNAPSHOT_ECOSYSTEMS` a fresh installation has
nothing to sync: SBOMs ingested before the first refresh are stored with their
packages reported as `ecosystem-not-in-snapshot`, and the next refresh
downloads what they need and evaluates them. Name the ecosystems explicitly to
have packages evaluated at ingestion from the start.

## Docker Compose

```bash
# .env
OSV_MODE=local
OSV_SNAPSHOT_ECOSYSTEMS=Debian,Alpine,npm   # optional
```

```bash
make dev-restart     # workers and gateway pick up OSV_MODE
make cve-refresh     # first sync, then a refresh against it
```

The refresher writes the snapshot into the `osv_snapshots` volume; the parsing
worker and the API gateway mount it read-only. Until the first sync has
activated a snapshot, ingestion jobs are deferred (`Deferred …: no usable OSV
snapshot`) and retried every five minutes. They are not stored with an empty
result.

**Without network access**, place the exports in `OSV_SNAPSHOT_IMPORT_DIR`
(default `./osv-import`) in the bucket's layout and point the source at it:

```text
osv-import/
  Debian/all.zip
  Alpine/all.zip
  npm/all.zip
```

```bash
OSV_SNAPSHOT_SOURCE=file:///data/osv-import
```

Provisioned exports go through exactly the same validation and activation.

## Kubernetes

The parsing workers, the API gateway and the refresher's CronJob pods share no
filesystem, and a node-local `ReadWriteOnce` volume would not reach all of
them. In Kubernetes the snapshot therefore travels through S3: the refresher
publishes it to `osv.snapshot.s3Bucket` (files first, the pointer last), and
every pod pulls the published snapshot into its own directory before it
evaluates, checking each file against the manifest. The chart refuses
`osv.mode: local` without a bucket.

```yaml
s3:
  buckets: '[{"name":"bomhort-data","endpoint":"minio.storage:9000","usePathStyle":true,"useSSL":false}]'
osv:
  mode: local
  snapshot:
    s3Bucket: bomhort-data
    ecosystems: [Debian, Alpine, npm]   # [] derives them, [all] is the global export
```

**Write access to the snapshot is control over findings.** The pods trust
what is published under `osv.snapshot.s3Prefix`: they check each file against
the manifest's hashes, but whoever can write there can also write a manifest
that matches. Anyone with write access to that prefix can hide findings or
add false ones. Because the bucket must be one of `s3.buckets`, this includes
whoever uploads SBOMs to it. Use a separate bucket for the snapshot, or a
bucket policy that allows writes under the prefix only with BOMHort's own
credentials, not with the ones your pipelines use to upload SBOMs.

Each pod keeps its copy in its container filesystem (`osv.snapshot.dir`,
`/tmp/bomhort-osv`), so size the ephemeral storage of the parsing workers and
the CronJob for it: about the size of the exports. After switching, run the
refresher once instead of waiting for its schedule:

```bash
kubectl create job --from=cronjob/<release>-cve-refresher osv-first-sync
```

For air-gapped clusters, mirror the exports to an internal `https://` location
with the bucket's layout and set `osv.snapshot.source`. The chart does not
mount a volume into the CronJob for `file://` exports.

## Matching

Packages are matched against the snapshot by OSV ecosystem, release and
package name, with the OSV range algorithm (`introduced`, `fixed`,
`last_affected`, `limit`) and the explicit `versions` lists. The version
orders are the ones the [advisory feeds](../advisory-feeds/) use: SemVer for
`SEMVER` ranges of every ecosystem, and the distributions' own order (dpkg,
apk, rpm, with epochs) for their `ECOSYSTEM` ranges.

| PURL (as Syft writes it) | Looked up as |
|---|---|
| `pkg:deb/debian/libssl3@3.0.11-1~deb12u2?upstream=openssl&distro=debian-12.7` | `Debian:12`, source package `openssl`, version `3.0.11-1~deb12u2` |
| `pkg:deb/debian/libfoo1@1.2-3+b1?upstream=foo@1.2-3&distro=bookworm` | `Debian` release `bookworm`, `foo`, source version `1.2-3` |
| `pkg:deb/ubuntu/libc6@2.39-0ubuntu8.3?upstream=glibc&distro=ubuntu-24.04` | `Ubuntu:24.04:LTS`, `glibc` (Ubuntu Pro and FIPS streams are not matched) |
| `pkg:apk/alpine/libcrypto3@3.1.4-r0?upstream=openssl&distro=alpine-3.19.1` | `Alpine:v3.19`, origin package `openssl` |
| `pkg:rpm/rocky/openssl-libs@3.0.7-27.el9?epoch=1&distro=rocky-9.4` | `Rocky Linux:9`, `openssl-libs`, version `1:3.0.7-27.el9` |
| `pkg:rpm/almalinux/bash@5.1.8-9.el9?distro=almalinux-9.4` | `AlmaLinux:9`, `bash` |
| `pkg:npm/…`, `pkg:golang/…`, `pkg:cargo/…`, `pkg:pypi/…`, `pkg:maven/…`, `pkg:nuget/…`, `pkg:gem/…`, `pkg:composer/…`, `pkg:hex/…`, `pkg:pub/…`, `pkg:swift/…` | The language ecosystem of the same name |

Debian, Ubuntu and Alpine publish their advisories per source package, which
is why a binary package is looked up by the source name in Syft's `upstream`
qualifier. An rpm epoch in the `epoch` qualifier is folded into the version.

### Incomplete reasons

A package that cannot be fully evaluated is counted under one of these
reasons. It may still have findings: a version one advisory shows affected is
reported even if another advisory for the same package could not be read.

| Reason | Meaning |
|---|---|
| `unsupported-ecosystem` | The package URL maps to no OSV export BOMHort evaluates: `pkg:generic`, `pkg:oci`, a distribution without a mapping. |
| `unsupported-identity` | The distribution scopes advisories by identity a package URL does not carry. Red Hat names a product variant and repository stream (`Red Hat:rhel_e4s:8.8::appstream`); picking one would be a guess. |
| `vendor-build` | A distro package whose version carries a vendor repository's marker: PGDG (`15.3-1.pgdg120+1`) or MariaDB (`1:10.11.6+maria~deb12`). The distribution's advisories describe its own build of that name, and the vendor's version sorts after the distribution's fixed versions, so matching would report it as fixed. |
| `missing-release` | A distro package without a `distro` qualifier, a release the snapshot has no records for (Alpine edge, a Debian not yet released), or a codename where the records give only a number. |
| `missing-version` / `invalid-version` | No version, or one that cannot be read in the ecosystem's syntax. |
| `unsupported-range` | An advisory names the package with a range BOMHort cannot evaluate: a `GIT` range (commit graph), or an `ECOSYSTEM` range of an ecosystem without a version comparator. Today that is PyPI, Maven, NuGet, RubyGems and Packagist. A version listed explicitly in the advisory is still matched. |
| `ecosystem-not-in-snapshot` | The package's ecosystem is not in the active snapshot. `coverage.missing_ecosystems` names it. |

## Status

`GET /api/v1/osv/status` ([API reference](../api-reference/#get-apiv1osvstatus))
reports the mode, the active snapshot, the last sync, the snapshot's age and
the coverage of the last refresh. It sits behind the normal API
authentication and names no package; `/livez` and `/readyz` do not depend on
it. The dashboard shows the same state in a strip under the description:
missing snapshot and failed sync in red, stale snapshot and incomplete
evaluation in amber.

The refresher's `cve_refresh_log` rows are `completed`, `incomplete` or
`failed`. A refresh whose sync failed still runs against the last valid
snapshot, and the CronJob then fails, so the failed update is visible.

## Other outbound lookups

Local mode does not make every BOMHort integration offline. These still
contact the internet unless switched off:

| Lookup | Sends | Switch |
|---|---|---|
| GitHub license resolution | Repository owner and name of packages without a license | `SKIP_GITHUB_RESOLVE=true` |
| npm, NuGet, deps.dev, Packagist, PyPI license resolution | Package name and version | `SKIP_NPM_RESOLVE`, `SKIP_NUGET_RESOLVE`, `SKIP_DEPSDEV_RESOLVE`, `SKIP_PACKAGIST_RESOLVE`, `SKIP_PYPI_RESOLVE` (`=true`) |
| ClearlyDefined license resolution and discrepancy check | Package coordinates and version | `SKIP_CLEARLYDEFINED_RESOLVE=true` |
| Advisory feeds (`ADVISORY_SOURCES`) | Nothing about your packages: the refresher fetches each feed's whole index | Leave empty, or use `s3://` / `file://` feeds |
| Public exploit-code index | Nothing about your packages: three whole index files | `SKIP_EXPLOIT_REFS=true`, or mirror them |
| OSV snapshot sync | The selected ecosystem names, unless the global export or a mirror is used | `OSV_SNAPSHOT_ECOSYSTEMS=all`, or an internal `OSV_SNAPSHOT_SOURCE` |

`PRIVATE_PACKAGE_PREFIXES` keeps named internal packages away from the license
resolvers, but only the switches above stop the lookups altogether.

## Resource use

Measured on an Apple M-series laptop with the Debian, Alpine, Rocky Linux,
AlmaLinux, Packagist and npm exports of 2026-11-27 (326 MB of archives,
340,455 records):

| Step | Time | Peak memory (RSS) |
|---|---|---|
| Sync and validate all six exports | 9.1 s | 290 MB |
| Sync with nothing changed | 1.0 s | |
| Open the snapshot (verifying every file) | 0.6–0.7 s | 150 MB held while open |
| Evaluate 43 package URLs across the six ecosystems, including Debian's `linux` (9,194 advisories) | 0.7 s | |
| The same 43, repeated to 2,150 in one batch | 2.3 s | 348 MB (snapshot included) |

npm alone is 212 MB of archive and a 19 MB index; the global export and
Ubuntu (847 MB) were not measured. Treat these numbers as an order of
magnitude for sizing, not a promise: measure with your own ecosystems before
setting memory limits.

## Limitations

- **Language ecosystems with their own version syntax.** PyPI, Maven, NuGet,
  RubyGems and Packagist publish `ECOSYSTEM` ranges BOMHort has no comparator
  for yet, so their packages are mostly reported as `unsupported-range`. A
  comparator library (`osv-scalibr/semantic`) is the candidate; adding it is a
  maintainer decision.
- **Red Hat** is reported as `unsupported-identity`; AlmaLinux and Rocky Linux
  are matched.
- **Vendor packages without a version marker.** PGDG and MariaDB builds are
  reported as `vendor-build`, but nginx.org's `nginx 1.31.9-1~bookworm` looks
  like Debian's own `nginx` and is matched against Debian's records. Telling
  those apart needs the distribution's own source index, which is planned as
  a follow-up (see [#547](https://github.com/seebom-labs/BOMHort/issues/547)).
- **Per-SBOM coverage** is logged by the parsing worker and counted by the
  refresher, but not stored per SBOM or package; that is
  [#634](https://github.com/seebom-labs/BOMHort/issues/634).
- **Full syncs only.** Every changed export is downloaded whole; incremental
  sync via `modified_id.csv` belongs to [#60](https://github.com/seebom-labs/BOMHort/issues/60).
