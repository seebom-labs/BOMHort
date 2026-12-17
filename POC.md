# PoC: Security-Hardened Dependency Intelligence Probe

Standalone prototype on branch `poc/hardened-enrichment-probe` (no edits to existing packages, ClickHouse schemas, or Helm manifests; zero new dependencies in `backend/go.mod`).

## Motivation from Codebase Analysis (`main` @ `2e304a8`)

Inspecting BOMHort across the worker/resolver, ClickHouse/refresher, API/MCP, and UI/Helm layers surfaced concrete gaps ahead of Dependency Intelligence (`#481`, `#489`, `#509`, `#510`, `#516`, `#529`):

1. **Unprotected outbound fetches & SSRF vectors:**
   - `backend/internal/nuget/resolver.go` follows external JSON `catalogURL` values with only an `http://`/`https://` prefix check, allowing plain HTTP downgrades and arbitrary internal/metadata hosts.
   - `npm`, `nuget`, `pypi`, `packagist`, `depsdev`, `clearlydefined`, `github`, `osv`, and `advisory.Fetcher` lack `CheckRedirect` and post-DNS IP controls (`net.Dialer.Control`), unlike `internal/rulesource`, `internal/kev`, and `internal/exploit`.
   - `internal/osv/client.go` reads HTTP responses without an `io.LimitReader` byte cap and builds `/v1/vulns/<id>` paths without `url.PathEscape`.
2. **Cache integrity & freshness distortion (`#481`, `#489`):**
   - `persistRegistryCaches` in `cmd/parsing-worker/registry_resolvers.go` re-writes every resolver's entire in-memory map on every SBOM job, resetting `fetched_at = now()` and discarding persistence errors.
   - `internal/github/resolver.go` preloads `github_repo_metadata` with empty `SPDXID` and returns it before checking `licenseCache`, wiping cached GitHub licenses across restarts.
   - `clearlydefined.Resolver` stores JSON blobs inside `registry_license_cache.spdx_id` (`LowCardinality(String)`) and emits unescaped external `Parties` into `/notices`.
3. **Dropped SBOM checksums & discarded upstream fields (`#509`, `#516`, `#529`):**
   - `internal/spdx`, `internal/cyclonedx`, and `internal/protobomparser` omit package `checksums`/`hashes` even though fixtures like `trivy_alpine_cdx_1_7.cdx.json` and `waybill_alpine_spdx_2_3.spdx.json` carry them.
   - `internal/depsdev`, `npm`, `pypi`, `nuget`, and `packagist` already fetch `isDefault`, `publishedAt`, `isDeprecated`, `slsaProvenances`, and registry digests, then discard them.

## What This PoC Implements

- `backend/internal/enrichmentprobe/fetchguard.go`:
  - `ValidateURL` & `NewHardenedClient`: strict `https://` allowlist (configurable only for local `httptest`), `net.Dialer.Control` rejecting loopback, RFC1918, link-local (`169.254.169.254`), CGNAT, multicast, and unspecified IPs, cross-origin header/userinfo stripping, `https->http` downgrade prevention, `MaxRedirects` enforcement, `ReadBoundedJSON` (`maxBytes+1` exact overflow detection via `ErrResponseTooLarge`), `ParseRetryAfter`, and `SanitizeRemoteText`.
- `backend/internal/enrichmentprobe/cache.go`:
  - `TTLCache`: rejects transient states (`failed`, `rate_limited`, `blocked_ssrf`, `not_evaluated`) so outages never poison the cache; preserves per-entry `FetchedAt` across `Preload` and transitions entries cleanly from `ok` to `stale`; tracks dirty keys for delta-only persistence.
  - `RateLimitTracker`: records non-blocking `Retry-After` deadlines per source.
- `backend/internal/enrichmentprobe/probe.go`:
  - Parses SBOMs via `internal/sbom`, extracts & normalizes SPDX/in-toto/CycloneDX checksums (`ExtractSBOMChecksums`, `NormalizeDigest`), enforces `clearlydefined.IsPrivatePackage` before any network call, computes non-guessing semver distances (`CompareSemverDistance`) and constant-time checksum comparisons (`CompareIntegrity`), and queries `deps.dev` (`DepsDevSource`) via `NewHardenedClient`.
- `backend/cmd/enrichment-probe/main.go`:
  - CLI runner supporting `-offline=true` (default) and `-offline=false` (live `deps.dev` query) plus `-json=true` and `-private-prefixes`.

## Verification & Observed Runs

```bash
cd backend
go vet ./internal/enrichmentprobe ./cmd/enrichment-probe
go test -race -v -count=1 ./internal/enrichmentprobe ./cmd/enrichment-probe
```

Sample CLI outputs observed locally:

- `internal/sbom/testdata/trivy_alpine_cdx_1_7.cdx.json` (`-offline=true`): 15 packages, `14/14` `apk` packages with extracted SBOM hashes (`WITH_HASH=14`), `1` missing PURL.
- `internal/sbom/testdata/waybill_alpine_spdx_2_3.spdx.json` (`-offline=true`): 16 packages, `14` packages with extracted SPDX checksums (`WITH_HASH=14`).
- `../sboms/_example.spdx.json` (`-offline=false`, live `https://api.deps.dev` via `NewHardenedClient`): `npm` `3/3` `ok`, `2` major versions behind (`express`, `debug`), `1` deprecated (`lodash@4.18.0`, `published_at: 2026-03-31T18:18:42Z`); `golang` `1` `no_record` (`example.com/app@1.0.0`).
- `../sboms/_example-intoto.spdx.json` (`-offline=false`): `golang` `10/10` `ok`, `apk` `2` `unsupported`, `none` `1` `no_purl`.
