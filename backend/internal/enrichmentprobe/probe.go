package enrichmentprobe

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	json "github.com/goccy/go-json"

	"github.com/seebom-labs/bomhort/backend/internal/clearlydefined"
	"github.com/seebom-labs/bomhort/backend/internal/depsdev"
	"github.com/seebom-labs/bomhort/backend/internal/purl"
	"github.com/seebom-labs/bomhort/backend/internal/ratelimit"
	"github.com/seebom-labs/bomhort/backend/internal/sbom"
)

// VersionDistance classifies how far behind upstream a package version is (#509).
type VersionDistance string

const (
	DistanceCurrent VersionDistance = "current"
	DistancePatch   VersionDistance = "patch"
	DistanceMinor   VersionDistance = "minor"
	DistanceMajor   VersionDistance = "major"
	DistanceUnknown VersionDistance = "unknown"
)

// IntegrityStatus classifies SBOM-vs-upstream checksum verification (#516).
type IntegrityStatus string

const (
	IntegrityVerified     IntegrityStatus = "verified"
	IntegrityMismatch     IntegrityStatus = "mismatch"
	IntegrityUnverifiable IntegrityStatus = "unverifiable"
	IntegrityNoSBOMHash   IntegrityStatus = "no_sbom_hash"
)

// Checksum holds a normalized algorithm name and digest value.
type Checksum struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"value"`
}

// PackageFacts stores normalized Dependency Intelligence signals for a package.
type PackageFacts struct {
	LatestVersion   string          `json:"latest_version,omitempty"`
	VersionDistance VersionDistance `json:"version_distance,omitempty"`
	PublishedAt     string          `json:"published_at,omitempty"`
	VersionStatus   string          `json:"version_status,omitempty"` // ok | deprecated | yanked | retracted
	Provenance      string          `json:"provenance,omitempty"`     // none | attested | slsa
	EOLStatus       string          `json:"eol_status,omitempty"`     // supported | security-only | eol | unknown
	EOLDate         string          `json:"eol_date,omitempty"`
	UpstreamHashes  []Checksum      `json:"upstream_hashes,omitempty"`
}

// PackageOutcome captures the per-package evaluation result for one source.
type PackageOutcome struct {
	Name          string          `json:"name"`
	Version       string          `json:"version,omitempty"`
	PURL          string          `json:"purl,omitempty"`
	Ecosystem     string          `json:"ecosystem,omitempty"`
	Source        string          `json:"source"`
	State         SignalState     `json:"state"`
	Reason        string          `json:"reason,omitempty"`
	FetchedAt     *time.Time      `json:"fetched_at,omitempty"`
	SBOMChecksums []Checksum      `json:"sbom_checksums,omitempty"`
	Integrity     IntegrityStatus `json:"integrity"`
	Facts         PackageFacts    `json:"facts,omitempty"`
	ErrorDetail   string          `json:"error_detail,omitempty"`
}

// EcosystemSummary summarizes coverage, freshness, and signal outcomes per source/ecosystem.
type EcosystemSummary struct {
	Source             string `json:"source"`
	Ecosystem          string `json:"ecosystem"`
	Total              int    `json:"total"`
	OK                 int    `json:"ok"`
	Stale              int    `json:"stale"`
	NoRecord           int    `json:"no_record"`
	Private            int    `json:"private"`
	NoPURL             int    `json:"no_purl"`
	Unsupported        int    `json:"unsupported"`
	RateLimited        int    `json:"rate_limited"`
	BlockedSSRF        int    `json:"blocked_ssrf"`
	Failed             int    `json:"failed"`
	WithSBOMHash       int    `json:"with_sbom_hash"`
	IntegrityVerified  int    `json:"integrity_verified"`
	IntegrityMismatch  int    `json:"integrity_mismatch"`
	OutdatedMajor      int    `json:"outdated_major"`
	DeprecatedOrYanked int    `json:"deprecated_or_yanked"`
	EOL                int    `json:"eol"`
	OldestAgeSeconds   int64  `json:"oldest_age_seconds"`
}

// SBOMReport holds the full probe analysis for a single SBOM document.
type SBOMReport struct {
	SourceFile   string             `json:"source_file"`
	SBOMName     string             `json:"sbom_name"`
	Format       string             `json:"format"`
	PackageCount int                `json:"package_count"`
	GeneratedAt  time.Time          `json:"generated_at"`
	Summaries    []EcosystemSummary `json:"summaries"`
	Outcomes     []PackageOutcome   `json:"outcomes"`
}

// ProbeSource abstracts an external or simulated enrichment backend.
type ProbeSource interface {
	Name() string
	Supports(ecosystem string) bool
	Fetch(ctx context.Context, rawPURL string, p purl.PURL) (facts PackageFacts, state SignalState, reason string, retryAfter time.Duration, err error)
}

// ProberConfig configures the enrichment prober.
type ProberConfig struct {
	PrivatePrefixes []string
	Offline         bool
	Now             func() time.Time
}

// Prober evaluates SBOM packages through privacy guards, anti-poisoning caches,
// rate-limit deadlines, and hardened HTTP fetchers.
type Prober struct {
	cfg     ProberConfig
	cache   *TTLCache
	limits  *RateLimitTracker
	sources []ProbeSource
}

// NewProber constructs a Prober with the provided cache, rate tracker, and sources.
func NewProber(cfg ProberConfig, cache *TTLCache, limits *RateLimitTracker, sources ...ProbeSource) *Prober {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cache == nil {
		cache = NewTTLCache(24 * time.Hour)
	}
	if limits == nil {
		limits = NewRateLimitTracker()
	}
	return &Prober{
		cfg:     cfg,
		cache:   cache,
		limits:  limits,
		sources: sources,
	}
}

// AnalyzeSBOM parses raw SBOM bytes via BOMHort's parser, extracts checksums
// that BOMHort currently drops (#516), and probes each configured source.
func (pr *Prober) AnalyzeSBOM(ctx context.Context, raw []byte, sourceFile string) (*SBOMReport, error) {
	parsed, err := sbom.Parse(bytes.NewReader(raw), sourceFile, "")
	if err != nil {
		return nil, err
	}
	checksumsByKey := ExtractSBOMChecksums(raw)
	now := pr.cfg.Now().UTC()

	report := &SBOMReport{
		SourceFile:   sourceFile,
		SBOMName:     parsed.SBOM.DocumentName,
		Format:       parsed.SBOM.SPDXVersion,
		PackageCount: len(parsed.Packages.PackageNames),
		GeneratedAt:  now,
	}

	summaryMap := make(map[string]*EcosystemSummary)
	for _, src := range pr.sources {
		for i, name := range parsed.Packages.PackageNames {
			ver := safeAt(parsed.Packages.PackageVersions, i)
			rawPURL := safeAt(parsed.Packages.PackagePURLs, i)
			pkgChecksums := lookupPackageChecksums(checksumsByKey, rawPURL, name, ver)

			outcome := pr.evaluateOne(ctx, src, name, ver, rawPURL, pkgChecksums, now)
			report.Outcomes = append(report.Outcomes, outcome)

			sumKey := src.Name() + "\x00" + outcome.Ecosystem
			sum, ok := summaryMap[sumKey]
			if !ok {
				sum = &EcosystemSummary{Source: src.Name(), Ecosystem: outcome.Ecosystem}
				summaryMap[sumKey] = sum
			}
			accumulateSummary(sum, outcome, now)
		}
	}

	keys := make([]string, 0, len(summaryMap))
	for k := range summaryMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		report.Summaries = append(report.Summaries, *summaryMap[k])
	}
	return report, nil
}

func (pr *Prober) evaluateOne(
	ctx context.Context,
	src ProbeSource,
	name, ver, rawPURL string,
	sbomChecksums []Checksum,
	now time.Time,
) PackageOutcome {
	out := PackageOutcome{
		Name:          name,
		Version:       ver,
		PURL:          rawPURL,
		Ecosystem:     "none",
		Source:        src.Name(),
		SBOMChecksums: sbomChecksums,
		Integrity:     IntegrityNoSBOMHash,
	}
	if len(sbomChecksums) > 0 {
		out.Integrity = IntegrityUnverifiable
	}

	if strings.TrimSpace(rawPURL) == "" {
		out.State = StateNotEvaluated
		out.Reason = "no_purl"
		return out
	}

	parsedPURL, ok := purl.Parse(rawPURL)
	if !ok {
		out.State = StateNotEvaluated
		out.Reason = "invalid_purl"
		return out
	}
	out.Ecosystem = parsedPURL.Type

	// Never send private or first-party coordinates to external sources.
	if clearlydefined.IsPrivatePackage(rawPURL, pr.cfg.PrivatePrefixes) {
		out.State = StatePrivate
		out.Reason = "private"
		return out
	}

	if !src.Supports(parsedPURL.Type) {
		out.State = StateUnsupported
		out.Reason = "unsupported_ecosystem"
		return out
	}

	cacheKey := src.Name() + "|" + parsedPURL.Key() + "@" + parsedPURL.Version
	if cached, found, stale := pr.cache.Get(cacheKey, now); found {
		out.State = cached.State
		out.Reason = cached.Reason
		out.Facts = cached.Data
		t := cached.FetchedAt
		out.FetchedAt = &t
		if out.Facts.LatestVersion != "" && out.Facts.VersionDistance == "" {
			out.Facts.VersionDistance = CompareSemverDistance(parsedPURL.Version, out.Facts.LatestVersion)
		}
		out.Integrity = CompareIntegrity(sbomChecksums, out.Facts.UpstreamHashes)
		if !stale || pr.cfg.Offline {
			if stale {
				out.State = StateStale
				out.Reason = "stale_cache"
			}
			return out
		}
	}

	if pr.cfg.Offline {
		out.State = StateNotEvaluated
		out.Reason = "offline"
		return out
	}

	if _, limited := pr.limits.Limited(src.Name(), now); limited {
		out.State = StateRateLimited
		out.Reason = "rate_limited"
		return out
	}

	if ctx.Err() != nil {
		out.State = StateFailed
		out.Reason = "canceled"
		return out
	}

	facts, state, reason, retryAfter, err := src.Fetch(ctx, rawPURL, parsedPURL)
	if retryAfter > 0 {
		pr.limits.SetDeadline(src.Name(), now.Add(retryAfter))
	}
	if err != nil {
		out.State = classifyFetchError(state, err)
		out.Reason = reason
		if out.Reason == "" {
			out.Reason = string(out.State)
		}
		out.ErrorDetail = SanitizeRemoteText(err.Error(), 200)
		return out
	}

	facts = sanitizeFacts(facts)
	if facts.LatestVersion != "" && (facts.VersionDistance == "" || facts.VersionDistance == DistanceUnknown) {
		facts.VersionDistance = CompareSemverDistance(parsedPURL.Version, facts.LatestVersion)
	}
	out.State = state
	out.Reason = reason
	out.Facts = facts
	out.Integrity = CompareIntegrity(sbomChecksums, facts.UpstreamHashes)
	fetched := now
	out.FetchedAt = &fetched

	// Only definite answers enter the persistent cache; transient failures stay out.
	pr.cache.Put(CacheEntry{
		Key:       cacheKey,
		Source:    src.Name(),
		State:     state,
		Reason:    reason,
		Data:      facts,
		FetchedAt: fetched,
	})
	return out
}

func classifyFetchError(hint SignalState, err error) SignalState {
	if errors.Is(err, ErrInvalidScheme) || errors.Is(err, ErrBlockedHost) || errors.Is(err, ErrBlockedIP) {
		return StateBlockedSSRF
	}
	if hint == StateRateLimited {
		return StateRateLimited
	}
	if hint != "" && !hint.CanCache() {
		return hint
	}
	return StateFailed
}

func sanitizeFacts(f PackageFacts) PackageFacts {
	f.LatestVersion = SanitizeRemoteText(f.LatestVersion, 128)
	f.PublishedAt = SanitizeRemoteText(f.PublishedAt, 64)
	f.VersionStatus = SanitizeRemoteText(f.VersionStatus, 32)
	f.Provenance = SanitizeRemoteText(f.Provenance, 32)
	f.EOLStatus = SanitizeRemoteText(f.EOLStatus, 32)
	f.EOLDate = SanitizeRemoteText(f.EOLDate, 32)
	return f
}

func accumulateSummary(sum *EcosystemSummary, out PackageOutcome, now time.Time) {
	sum.Total++
	switch out.State {
	case StateOK:
		sum.OK++
	case StateStale:
		sum.Stale++
	case StateNoRecord:
		sum.NoRecord++
	case StatePrivate:
		sum.Private++
	case StateUnsupported:
		sum.Unsupported++
	case StateRateLimited:
		sum.RateLimited++
	case StateBlockedSSRF:
		sum.BlockedSSRF++
	case StateFailed:
		sum.Failed++
	case StateNotEvaluated:
		if out.Reason == "no_purl" || out.Reason == "invalid_purl" {
			sum.NoPURL++
		}
	}
	if len(out.SBOMChecksums) > 0 {
		sum.WithSBOMHash++
	}
	if out.Integrity == IntegrityVerified {
		sum.IntegrityVerified++
	} else if out.Integrity == IntegrityMismatch {
		sum.IntegrityMismatch++
	}
	if out.Facts.VersionDistance == DistanceMajor {
		sum.OutdatedMajor++
	}
	if out.Facts.VersionStatus == "deprecated" || out.Facts.VersionStatus == "yanked" || out.Facts.VersionStatus == "retracted" {
		sum.DeprecatedOrYanked++
	}
	if out.Facts.EOLStatus == "eol" {
		sum.EOL++
	}
	if out.FetchedAt != nil && !out.FetchedAt.IsZero() {
		age := int64(now.Sub(*out.FetchedAt).Seconds())
		if age > sum.OldestAgeSeconds {
			sum.OldestAgeSeconds = age
		}
	}
}

// CompareSemverDistance compares two semantic versions without guessing on
// pre-releases, Go pseudo-versions, or non-semver tags (#509).
func CompareSemverDistance(current, latest string) VersionDistance {
	if current == "" || latest == "" {
		return DistanceUnknown
	}
	cur, okCur := parseSemver(current)
	lat, okLat := parseSemver(latest)
	if !okCur || !okLat {
		return DistanceUnknown
	}
	// Never downgrade or guess across pre-releases.
	if cur.pre != "" || lat.pre != "" {
		if cur.major == lat.major && cur.minor == lat.minor && cur.patch == lat.patch && cur.pre == lat.pre {
			return DistanceCurrent
		}
		return DistanceUnknown
	}
	if cur.major > lat.major ||
		(cur.major == lat.major && cur.minor > lat.minor) ||
		(cur.major == lat.major && cur.minor == lat.minor && cur.patch >= lat.patch) {
		return DistanceCurrent
	}
	if lat.major > cur.major {
		return DistanceMajor
	}
	if lat.minor > cur.minor {
		return DistanceMinor
	}
	if lat.patch > cur.patch {
		return DistancePatch
	}
	return DistanceCurrent
}

type semverParts struct {
	major, minor, patch int
	pre                 string
}

func parseSemver(raw string) (semverParts, bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	pre := ""
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		pre = s[idx+1:]
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return semverParts{}, false
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	pat, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || maj < 0 || min < 0 || pat < 0 {
		return semverParts{}, false
	}
	return semverParts{major: maj, minor: min, patch: pat, pre: pre}, true
}

// CompareIntegrity verifies SBOM-declared checksums against upstream registry
// digests (#516), returning IntegrityNoSBOMHash or IntegrityUnverifiable when
// comparison cannot be completed truthfully.
func CompareIntegrity(sbomChecksums, upstream []Checksum) IntegrityStatus {
	if len(sbomChecksums) == 0 {
		return IntegrityNoSBOMHash
	}
	if len(upstream) == 0 {
		return IntegrityUnverifiable
	}
	matchedAlgo := false
	for _, s := range sbomChecksums {
		sAlg, sVal := NormalizeDigest(s.Algorithm, s.Value)
		if sAlg == "" || sVal == "" {
			continue
		}
		for _, u := range upstream {
			uAlg, uVal := NormalizeDigest(u.Algorithm, u.Value)
			if uAlg != sAlg || uVal == "" {
				continue
			}
			matchedAlgo = true
			if subtle.ConstantTimeCompare([]byte(sVal), []byte(uVal)) != 1 {
				return IntegrityMismatch
			}
		}
	}
	if !matchedAlgo {
		return IntegrityUnverifiable
	}
	return IntegrityVerified
}

// NormalizeDigest canonicalizes algorithm names (e.g. SHA-256 -> sha256) and
// converts SRI base64 digests (e.g. sha512-<b64>) into lowercase hex when possible.
func NormalizeDigest(alg, val string) (string, string) {
	alg = strings.ToLower(strings.TrimSpace(alg))
	alg = strings.ReplaceAll(alg, "-", "")
	val = strings.TrimSpace(val)

	// Handle SRI format like "sha512-abcdef==" when passed directly.
	if idx := strings.IndexByte(val, '-'); idx > 0 {
		prefix := strings.ToLower(val[:idx])
		if prefix == "sha256" || prefix == "sha512" || prefix == "sha384" || prefix == "sha1" {
			if alg == "" || alg == prefix || alg == "sri" {
				alg = prefix
			}
			if raw, err := base64.StdEncoding.DecodeString(val[idx+1:]); err == nil {
				return alg, hex.EncodeToString(raw)
			}
		}
	}
	return alg, strings.ToLower(val)
}

// ExtractSBOMChecksums extracts package/component checksums from SPDX 2.3
// (plain or in-toto wrapped) and CycloneDX JSON documents, which BOMHort's core
// parsers currently discard (#516).
func ExtractSBOMChecksums(raw []byte) map[string][]Checksum {
	out := make(map[string][]Checksum)
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return out
	}

	var envelope struct {
		BomFormat   string          `json:"bomFormat"`
		SPDXVersion string          `json:"spdxVersion"`
		Predicate   json.RawMessage `json:"predicate"`
	}
	if err := json.Unmarshal(trimmed, &envelope); err != nil {
		return out
	}

	payload := trimmed
	if len(envelope.Predicate) > 0 && envelope.SPDXVersion == "" && envelope.BomFormat == "" {
		payload = envelope.Predicate
		_ = json.Unmarshal(payload, &envelope)
	}

	if envelope.SPDXVersion != "" {
		extractSPDXChecksums(payload, out)
	} else if envelope.BomFormat == "CycloneDX" {
		extractCDXChecksums(payload, out)
	}
	return out
}

func extractSPDXChecksums(payload []byte, out map[string][]Checksum) {
	var doc struct {
		Packages []struct {
			Name         string `json:"name"`
			VersionInfo  string `json:"versionInfo"`
			ExternalRefs []struct {
				ReferenceType    string `json:"referenceType"`
				ReferenceLocator string `json:"referenceLocator"`
			} `json:"externalRefs"`
			Checksums []struct {
				Algorithm     string `json:"algorithm"`
				ChecksumValue string `json:"checksumValue"`
			} `json:"checksums"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(payload, &doc); err != nil {
		return
	}
	for _, pkg := range doc.Packages {
		if len(pkg.Checksums) == 0 {
			continue
		}
		sums := make([]Checksum, 0, len(pkg.Checksums))
		for _, c := range pkg.Checksums {
			alg, val := NormalizeDigest(c.Algorithm, c.ChecksumValue)
			if alg != "" && val != "" {
				sums = append(sums, Checksum{Algorithm: alg, Value: val})
			}
		}
		if len(sums) == 0 {
			continue
		}
		for _, ref := range pkg.ExternalRefs {
			if ref.ReferenceType == "purl" && ref.ReferenceLocator != "" {
				out["purl:"+ref.ReferenceLocator] = sums
			}
		}
		out["nv:"+pkg.Name+"@"+pkg.VersionInfo] = sums
	}
}

type cdxCompHashView struct {
	Name       string            `json:"name"`
	Version    string            `json:"version"`
	PURL       string            `json:"purl"`
	Components []cdxCompHashView `json:"components"`
	Hashes     []struct {
		Alg     string `json:"alg"`
		Content string `json:"content"`
	} `json:"hashes"`
}

func extractCDXChecksums(payload []byte, out map[string][]Checksum) {
	var doc struct {
		Metadata struct {
			Component *cdxCompHashView `json:"component"`
		} `json:"metadata"`
		Components []cdxCompHashView `json:"components"`
	}
	if err := json.Unmarshal(payload, &doc); err != nil {
		return
	}
	var walk func(c cdxCompHashView)
	walk = func(c cdxCompHashView) {
		if len(c.Hashes) > 0 {
			sums := make([]Checksum, 0, len(c.Hashes))
			for _, h := range c.Hashes {
				alg, val := NormalizeDigest(h.Alg, h.Content)
				if alg != "" && val != "" {
					sums = append(sums, Checksum{Algorithm: alg, Value: val})
				}
			}
			if len(sums) > 0 {
				if c.PURL != "" {
					out["purl:"+c.PURL] = sums
				}
				out["nv:"+c.Name+"@"+c.Version] = sums
			}
		}
		for _, child := range c.Components {
			walk(child)
		}
	}
	if doc.Metadata.Component != nil {
		walk(*doc.Metadata.Component)
	}
	for _, c := range doc.Components {
		walk(c)
	}
}

func lookupPackageChecksums(byKey map[string][]Checksum, rawPURL, name, ver string) []Checksum {
	if rawPURL != "" {
		if sums, ok := byKey["purl:"+rawPURL]; ok {
			return sums
		}
	}
	return byKey["nv:"+name+"@"+ver]
}

func safeAt(items []string, idx int) string {
	if idx < 0 || idx >= len(items) {
		return ""
	}
	return items[idx]
}

// DepsDevSource queries deps.dev via NewHardenedClient for #509/#529 signals.
type DepsDevSource struct {
	baseURL string
	guard   GuardConfig
	client  *http.Client
	limiter *ratelimit.TokenBucket
	now     func() time.Time
}

// NewDepsDevSource builds a hardened deps.dev probe client.
func NewDepsDevSource(baseURL string, guard GuardConfig) *DepsDevSource {
	if baseURL == "" {
		baseURL = "https://api.deps.dev"
	}
	guard = guard.normalized()
	return &DepsDevSource{
		baseURL: strings.TrimRight(baseURL, "/"),
		guard:   guard,
		client:  NewHardenedClient(guard),
		limiter: ratelimit.NewTokenBucket(10, 5),
		now:     time.Now,
	}
}

// Name implements ProbeSource.
func (d *DepsDevSource) Name() string { return "deps.dev" }

// Supports implements ProbeSource for ecosystems covered by deps.dev.
func (d *DepsDevSource) Supports(ecosystem string) bool {
	switch strings.ToLower(ecosystem) {
	case "golang", "npm", "pypi", "maven", "cargo", "nuget":
		return true
	default:
		return false
	}
}

// Fetch queries package default version (#509) and version publication/provenance (#529).
func (d *DepsDevSource) Fetch(ctx context.Context, rawPURL string, p purl.PURL) (PackageFacts, SignalState, string, time.Duration, error) {
	if err := d.limiter.Wait(ctx); err != nil {
		return PackageFacts{}, StateFailed, "canceled", 0, err
	}
	sys := mapDepsDevSystem(p.Type)
	pkgName := depsDevPackageName(p)
	ver := p.Version
	if pv, ok := depsdev.ExtractPackageVersion(rawPURL); ok {
		sys = strings.ToLower(pv.System)
		pkgName = pv.Name
		ver = pv.Version
	} else if ver != "" {
		// Reject malformed or unsafe PURL names/versions caught by depsdev validation.
		return PackageFacts{}, StateNotEvaluated, "invalid_purl", 0, nil
	}
	if sys == "" || pkgName == "" {
		return PackageFacts{}, StateUnsupported, "unsupported_ecosystem", 0, nil
	}

	pkgURL := fmt.Sprintf("%s/v3/systems/%s/packages/%s", d.baseURL, sys, url.PathEscape(pkgName))
	if _, err := ValidateURL(pkgURL, d.guard); err != nil {
		return PackageFacts{}, StateBlockedSSRF, "blocked_ssrf", 0, err
	}

	var pkgResp struct {
		Versions []struct {
			VersionKey struct {
				Version string `json:"version"`
			} `json:"versionKey"`
			IsDefault bool `json:"isDefault"`
		} `json:"versions"`
	}
	state, reason, retry, err := d.getJSON(ctx, pkgURL, &pkgResp)
	if err != nil || state != StateOK {
		return PackageFacts{}, state, reason, retry, err
	}

	var facts PackageFacts
	for _, v := range pkgResp.Versions {
		if v.IsDefault {
			facts.LatestVersion = v.VersionKey.Version
			break
		}
	}
	if ver != "" {
		verURL := fmt.Sprintf("%s/v3/systems/%s/packages/%s/versions/%s",
			d.baseURL, sys, url.PathEscape(pkgName), url.PathEscape(ver))
		if _, err := ValidateURL(verURL, d.guard); err != nil {
			return PackageFacts{}, StateBlockedSSRF, "blocked_ssrf", 0, err
		}
		var verResp struct {
			PublishedAt     string `json:"publishedAt"`
			IsDeprecated    bool   `json:"isDeprecated"`
			SLSAProvenances []any  `json:"slsaProvenances"`
			Attestations    []any  `json:"attestations"`
		}
		vState, vReason, vRetry, vErr := d.getJSON(ctx, verURL, &verResp)
		if vErr != nil {
			return PackageFacts{}, vState, vReason, vRetry, vErr
		}
		if vState == StateOK {
			facts.PublishedAt = verResp.PublishedAt
			if verResp.IsDeprecated {
				facts.VersionStatus = "deprecated"
			} else {
				facts.VersionStatus = "ok"
			}
			switch {
			case len(verResp.SLSAProvenances) > 0:
				facts.Provenance = "slsa"
			case len(verResp.Attestations) > 0:
				facts.Provenance = "attested"
			default:
				facts.Provenance = "none"
			}
		}
	}
	return facts, StateOK, "", 0, nil
}

func (d *DepsDevSource) getJSON(ctx context.Context, targetURL string, dst any) (SignalState, string, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return StateFailed, "bad_request", 0, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "bomhort-enrichment-probe")

	resp, err := d.client.Do(req)
	if err != nil {
		return StateFailed, "transport_error", 0, err
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusNotFound:
		return StateNoRecord, "no_record", 0, nil
	case resp.StatusCode == http.StatusTooManyRequests:
		retry, _ := ParseRetryAfter(resp.Header.Get("Retry-After"), d.now())
		if retry == 0 {
			retry = 30 * time.Second
		}
		return StateRateLimited, "rate_limited", retry, fmt.Errorf("HTTP 429 from %s", targetURL)
	case resp.StatusCode != http.StatusOK:
		return StateFailed, fmt.Sprintf("http_%d", resp.StatusCode), 0, fmt.Errorf("unexpected HTTP %d", resp.StatusCode)
	}

	if err := ReadBoundedJSON(resp, d.guard.normalized().MaxResponseBytes, dst); err != nil {
		return StateFailed, "invalid_or_oversized_body", 0, err
	}
	return StateOK, "", 0, nil
}

func mapDepsDevSystem(eco string) string {
	switch strings.ToLower(eco) {
	case "golang":
		return "go"
	case "npm":
		return "npm"
	case "pypi":
		return "pypi"
	case "maven":
		return "maven"
	case "cargo":
		return "cargo"
	case "nuget":
		return "nuget"
	default:
		return ""
	}
}

func depsDevPackageName(p purl.PURL) string {
	if strings.EqualFold(p.Type, "maven") && p.Namespace != "" {
		return p.Namespace + ":" + p.Name
	}
	if p.Namespace != "" {
		return p.Namespace + "/" + p.Name
	}
	return p.Name
}
