// Package depsdev resolves unknown package licenses via the deps.dev API.
//
// deps.dev (Google Open Source Insights) exposes normalized SPDX license
// expressions for public package versions across several ecosystems. BOMHort
// uses it as a broad fallback after ecosystem-native resolvers have had a
// chance to resolve licenses first.
package depsdev

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	json "github.com/goccy/go-json"

	"github.com/seebom-labs/bomhort/backend/internal/license"
	"github.com/seebom-labs/bomhort/backend/internal/ratelimit"
)

const (
	// DefaultBaseURL is the public deps.dev API root.
	DefaultBaseURL = "https://api.deps.dev"

	defaultRate     = 2.0
	defaultBurst    = 4
	maxBatchSize    = 5000
	batchAPIVersion = "v3alpha"
	getAPIVersion   = "v3"

	// anyVersion stands in for the version in cache keys of purls that name
	// no usable version; those resolve via the package's default version.
	anyVersion = "*"

	// maxResponseSize bounds a deps.dev response (same cap as
	// rulesource.MaxSize). A larger body is cut off and fails to decode, so a
	// broken or hostile endpoint cannot make the worker allocate without
	// limit.
	maxResponseSize = 10 << 20
)

// Resolver resolves package licenses and look-alike packages via deps.dev.
type Resolver struct {
	baseURL    string
	httpClient *http.Client
	license.ResolverCache
	limiter *ratelimit.TokenBucket

	lookalikeMu    sync.RWMutex
	lookalikeCache map[string][]string
	newLookalikes  map[string][]string
}

// PackageVersion is the normalized deps.dev lookup key extracted from a purl.
type PackageVersion struct {
	System  string
	Name    string
	Version string
}

// NewResolver creates a resolver against the public deps.dev API.
func NewResolver() *Resolver {
	return NewResolverWithBaseURL(DefaultBaseURL)
}

// NewResolverWithBaseURL creates a resolver against a custom deps.dev API root.
func NewResolverWithBaseURL(baseURL string) *Resolver {
	return &Resolver{
		baseURL:        strings.TrimRight(baseURL, "/"),
		httpClient:     &http.Client{Timeout: 20 * time.Second},
		limiter:        ratelimit.NewTokenBucket(defaultRate, defaultBurst),
		lookalikeCache: make(map[string][]string),
		newLookalikes:  make(map[string][]string),
	}
}

// CacheKey returns the cache key for a deps.dev package version.
func CacheKey(pv PackageVersion) string {
	return pv.System + ":" + pv.Name + "@" + pv.Version
}

// Resolve returns the SPDX license expression for purl, or "" if deps.dev does
// not support the ecosystem or has no license data for it. A purl without a
// usable version ("pkg:pypi/requests", "…@unknown") resolves via the package's
// default (latest) version — licenses rarely change between versions, and a
// best guess beats NOASSERTION. Results, including negatives, are cached in
// memory.
func (r *Resolver) Resolve(ctx context.Context, purl string) string {
	pv, ok := extractPackage(purl)
	if !ok {
		return ""
	}
	if pv.Version != "" {
		return r.resolveOne(ctx, pv)
	}
	key := CacheKey(PackageVersion{System: pv.System, Name: pv.Name, Version: anyVersion})
	if lic, _, found := r.Load(key); found {
		return lic
	}
	v, reason := r.defaultVersion(ctx, pv)
	value := license.NegativeCacheValue(reason)
	if v != "" {
		value = r.resolveOneValue(ctx, PackageVersion{System: pv.System, Name: pv.Name, Version: v})
	}
	r.StoreValue(key, value)
	lic, _ := license.SplitCacheValue(value)
	return lic
}

// resolveOne resolves a single concrete package version, caching the result.
func (r *Resolver) resolveOne(ctx context.Context, pv PackageVersion) string {
	lic, _ := license.SplitCacheValue(r.resolveOneValue(ctx, pv))
	return lic
}

// resolveOneValue is resolveOne returning the cache encoding (license or
// negative marker with reason).
func (r *Resolver) resolveOneValue(ctx context.Context, pv PackageVersion) string {
	key := CacheKey(pv)
	if cached, found := r.LoadValue(key); found {
		return cached
	}

	if err := r.limiter.Wait(ctx); err != nil {
		return ""
	}

	value := r.fetchLicense(ctx, pv)
	r.StoreValue(key, value)
	if lic, _ := license.SplitCacheValue(value); lic != "" {
		log.Printf("  deps.dev license resolved: %s → %s", key, lic)
	}
	return value
}

// Explain reports, for a purl deps.dev covers, why it stayed unresolved (a
// license.Reason* value, "" when unknown) and whether the license is the
// default version's because the purl carries no usable version. handled is
// false for ecosystems deps.dev does not cover.
func (r *Resolver) Explain(purl string) (handled bool, reason string, latest bool) {
	pv, ok := extractPackage(purl)
	if !ok {
		return false, "", false
	}
	latest = pv.Version == ""
	if latest {
		pv.Version = anyVersion
	}
	return true, r.Reason(CacheKey(pv)), latest
}

// ResolveBatch returns SPDX license expressions for the provided purls. It uses
// deps.dev's v3alpha versionbatch endpoint for uncached package versions and
// falls back to per-version GETs for the versions a rejected batch request left
// unanswered (see fetchLicenseBatch).
func (r *Resolver) ResolveBatch(ctx context.Context, purls []string) map[string]string {
	out := make(map[string]string, len(purls))
	pending := make(map[string]PackageVersion)
	purlsByKey := make(map[string][]string)

	for _, purl := range purls {
		pv, ok := extractPackage(purl)
		if !ok {
			continue
		}
		if pv.Version == "" {
			pv.Version = anyVersion
		}
		key := CacheKey(pv)
		if lic, _, found := r.Load(key); found {
			out[purl] = lic
			continue
		}
		if _, seen := pending[key]; !seen {
			pending[key] = pv
		}
		purlsByKey[key] = append(purlsByKey[key], purl)
	}
	if len(pending) == 0 {
		return out
	}

	resolved := make(map[string]string, len(pending))
	// Versionless purls borrow the license of the package's default version.
	defaultOf := make(map[string]string) // wildcard key → concrete key
	items := make([]PackageVersion, 0, len(pending))
	queued := make(map[string]bool, len(pending))
	for key, pv := range pending {
		if pv.Version == anyVersion {
			continue
		}
		items = append(items, pv)
		queued[key] = true
	}
	for key, pv := range pending {
		if pv.Version != anyVersion {
			continue
		}
		version, reason := r.defaultVersion(ctx, pv)
		if version == "" {
			resolved[key] = license.NegativeCacheValue(reason)
			continue
		}
		concrete := PackageVersion{System: pv.System, Name: pv.Name, Version: version}
		ck := CacheKey(concrete)
		defaultOf[key] = ck
		if cached, found := r.LoadValue(ck); found {
			resolved[ck] = cached
			continue
		}
		if !queued[ck] {
			items = append(items, concrete)
			queued[ck] = true
		}
	}

	for start := 0; start < len(items); start += maxBatchSize {
		end := start + maxBatchSize
		if end > len(items) {
			end = len(items)
		}
		batch, fallBack := r.fetchLicenseBatch(ctx, items[start:end])
		for key, lic := range batch {
			resolved[key] = lic
		}
		if !fallBack {
			continue
		}
		for _, pv := range items[start:end] {
			if batch[CacheKey(pv)] != "" {
				continue
			}
			if err := r.limiter.Wait(ctx); err != nil {
				resolved[CacheKey(pv)] = ""
				continue
			}
			resolved[CacheKey(pv)] = r.fetchLicense(ctx, pv)
		}
	}

	for _, pv := range items {
		ck := CacheKey(pv)
		if _, isPending := pending[ck]; !isPending {
			r.StoreValue(ck, resolved[ck])
		}
	}
	for key := range pending {
		value := resolved[key]
		via := ""
		if ck, ok := defaultOf[key]; ok {
			value = resolved[ck]
			via = " (default version " + strings.TrimPrefix(ck, strings.TrimSuffix(key, anyVersion)) + ")"
		}
		r.StoreValue(key, value)
		lic, _ := license.SplitCacheValue(value)
		if lic != "" {
			log.Printf("  deps.dev license resolved: %s%s → %s", key, via, lic)
		}
		for _, purl := range purlsByKey[key] {
			out[purl] = lic
		}
	}
	return out
}

type packageResponse struct {
	Versions []struct {
		VersionKey versionKey `json:"versionKey"`
		IsDefault  bool       `json:"isDefault"`
	} `json:"versions"`
}

// defaultVersion returns the version deps.dev marks as the package's default
// (normally the latest release). When there is none, reason says why if
// deps.dev gave a definite answer (license.ReasonNotPublished on 404).
func (r *Resolver) defaultVersion(ctx context.Context, pv PackageVersion) (version, reason string) {
	if err := r.limiter.Wait(ctx); err != nil {
		return "", ""
	}
	u := fmt.Sprintf("%s/%s/systems/%s/packages/%s",
		r.baseURL, getAPIVersion, strings.ToLower(pv.System), url.PathEscape(pv.Name))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", ""
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "bomhort-license-resolver")
	resp, err := r.httpClient.Do(req)
	if err != nil {
		log.Printf("  deps.dev package request failed for %s: %v", pv.System+":"+pv.Name, err)
		return "", ""
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return "", license.ReasonNotPublished
	}
	if resp.StatusCode != http.StatusOK {
		return "", ""
	}
	var pr packageResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseSize)).Decode(&pr); err != nil {
		return "", ""
	}
	for _, v := range pr.Versions {
		if v.IsDefault {
			return v.VersionKey.Version, ""
		}
	}
	return "", ""
}

type versionResponse struct {
	Licenses       []string        `json:"licenses"`
	LicenseDetails []licenseDetail `json:"licenseDetails"`
}

// licenseDetail is one declared license: the raw text from the package
// metadata (POM <license><name>, PyPI classifier, …) and deps.dev's SPDX
// mapping of it, which is "non-standard" when deps.dev could not map it.
type licenseDetail struct {
	License string `json:"license"`
	SPDX    string `json:"spdx"`
}

// expression folds the response into one SPDX expression, preferring the
// per-license details over the flat licenses array.
func (v versionResponse) expression() string {
	if len(v.LicenseDetails) > 0 {
		return NormalizeLicenseDetails(v.LicenseDetails)
	}
	return NormalizeLicenses(v.Licenses)
}

type versionKey struct {
	System  string `json:"system"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type batchVersionRequest struct {
	VersionKey versionKey `json:"versionKey"`
}

type batchRequest struct {
	Requests  []batchVersionRequest `json:"requests"`
	PageToken string                `json:"pageToken,omitempty"`
}

type batchResponse struct {
	Responses []struct {
		Request struct {
			VersionKey versionKey `json:"versionKey"`
		} `json:"request"`
		// Version is null when deps.dev does not know the package version.
		Version *versionResponse `json:"version"`
	} `json:"responses"`
	NextPageToken string `json:"nextPageToken"`
}

// cacheValue encodes a version lookup: the license, or the reason there is
// none. deps.dev knowing the version but listing no license means the package
// metadata declares none.
func (v versionResponse) cacheValue() string {
	if lic := v.expression(); lic != "" {
		return lic
	}
	return license.NegativeCacheValue(license.ReasonNoLicenseUpstream)
}

// fetchLicense looks up one version and returns its cache encoding.
func (r *Resolver) fetchLicense(ctx context.Context, pv PackageVersion) string {
	if !validVersion(pv.Version) {
		return ""
	}
	u := fmt.Sprintf("%s/%s/systems/%s/packages/%s/versions/%s",
		r.baseURL, getAPIVersion, strings.ToLower(pv.System), url.PathEscape(pv.Name), url.PathEscape(pv.Version))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "bomhort-license-resolver")

	resp, err := r.httpClient.Do(req)
	if err != nil {
		log.Printf("  deps.dev request failed for %s: %v", CacheKey(pv), err)
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return license.NegativeCacheValue(license.ReasonNotPublished)
	}
	if resp.StatusCode != http.StatusOK {
		return ""
	}

	var vr versionResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseSize)).Decode(&vr); err != nil {
		return ""
	}
	return vr.cacheValue()
}

// fetchLicenseBatch looks versions up with one versionbatch request per page.
// resolved has an entry for every version: its cache encoding, or "" when
// deps.dev did not answer it. Answers from pages before a failure are kept.
//
// fallBack reports that the batch request itself was rejected (a 4xx other
// than 429) or its response could not be read, so the unanswered versions
// should be looked up one by one. It is false when deps.dev is unreachable,
// rate-limiting (429) or failing (5xx): a request per version would only
// repeat the failure, at the limiter's 2 requests a second. Those versions stay
// "" and are not cached, so they are retried on a later ingest.
func (r *Resolver) fetchLicenseBatch(ctx context.Context, versions []PackageVersion) (resolved map[string]string, fallBack bool) {
	resolved = make(map[string]string, len(versions))
	for _, pv := range versions {
		resolved[CacheKey(pv)] = ""
	}

	// Every page answers at least one request, so a batch needs at most
	// len(versions) pages. The cap and the repeated-token check keep a broken
	// or hostile server from paging forever; the versions it never answered
	// stay "" and are not cached, so they are retried on a later run.
	pageToken := ""
	for page := 1; page <= len(versions); page++ {
		reqs := make([]batchVersionRequest, 0, len(versions))
		for _, pv := range versions {
			reqs = append(reqs, batchVersionRequest{VersionKey: versionKey{System: pv.System, Name: pv.Name, Version: pv.Version}})
		}
		body, err := json.Marshal(batchRequest{Requests: reqs, PageToken: pageToken})
		if err != nil {
			return resolved, true
		}
		if err := r.limiter.Wait(ctx); err != nil {
			return resolved, false
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.baseURL+"/"+batchAPIVersion+"/versionbatch", bytes.NewReader(body))
		if err != nil {
			return resolved, true
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "bomhort-license-resolver")

		resp, err := r.httpClient.Do(req)
		if err != nil {
			log.Printf("  deps.dev batch request failed, leaving %d versions for a later ingest: %v", unanswered(resolved), err)
			return resolved, false
		}
		var br batchResponse
		decodeErr := json.NewDecoder(io.LimitReader(resp.Body, maxResponseSize)).Decode(&br)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= http.StatusInternalServerError {
			log.Printf("  deps.dev batch returned HTTP %d, leaving %d versions for a later ingest", resp.StatusCode, unanswered(resolved))
			return resolved, false
		}
		if resp.StatusCode != http.StatusOK || decodeErr != nil {
			return resolved, true
		}
		for _, item := range br.Responses {
			pv := PackageVersion{System: item.Request.VersionKey.System, Name: item.Request.VersionKey.Name, Version: item.Request.VersionKey.Version}
			if item.Version == nil {
				resolved[CacheKey(pv)] = license.NegativeCacheValue(license.ReasonNotPublished)
				continue
			}
			resolved[CacheKey(pv)] = item.Version.cacheValue()
		}
		if br.NextPageToken == "" {
			return resolved, false
		}
		if br.NextPageToken == pageToken {
			log.Printf("  deps.dev batch returned the same page token twice, stopping after %d pages", page)
			return resolved, false
		}
		pageToken = br.NextPageToken
	}
	log.Printf("  deps.dev batch did not finish within %d pages, stopping", len(versions))
	return resolved, false
}

// unanswered counts the versions of a batch deps.dev has not answered yet.
func unanswered(resolved map[string]string) int {
	n := 0
	for _, v := range resolved {
		if v == "" {
			n++
		}
	}
	return n
}

// NormalizeLicenseDetails turns deps.dev's per-license details into one SPDX
// expression. A detail deps.dev mapped is used as is. A "non-standard" one is
// recovered from its raw text: a recognisable spelling ("The MIT License",
// "Eclipse Public License - v 1.0") becomes its SPDX ID, anything else a
// LicenseRef, so the package keeps its declared license and is reported as
// unapproved rather than as NOASSERTION. Details without usable text (empty,
// "non-standard", a URL) are skipped. Several licenses are joined with AND:
// POMs list them without saying whether they are alternatives, and AND is
// the reading that never under-reports an obligation.
func NormalizeLicenseDetails(details []licenseDetail) string {
	parts := make([]string, 0, len(details))
	seen := make(map[string]bool, len(details))
	for _, d := range details {
		lic := cleanLicense(d.SPDX)
		if lic == "" {
			lic = recoverLicense(d.License)
		}
		if lic == "" || seen[lic] {
			continue
		}
		seen[lic] = true
		parts = append(parts, lic)
	}
	if len(parts) > 1 {
		for i, lic := range parts {
			parts[i] = license.ParenthesizeCompound(lic)
		}
	}
	return strings.Join(parts, " AND ")
}

// recoverLicense maps the raw license text of a non-standard detail.
func recoverLicense(raw string) string {
	return license.Recover(cleanLicense(raw))
}

// NormalizeLicenses converts deps.dev's licenses array into a single SPDX
// expression. Non-standard and empty values are treated as unresolved.
func NormalizeLicenses(licenses []string) string {
	parts := make([]string, 0, len(licenses))
	for _, lic := range licenses {
		lic = cleanLicense(lic)
		if lic == "" {
			return ""
		}
		parts = append(parts, lic)
	}
	if len(parts) > 1 {
		for i, lic := range parts {
			parts[i] = license.ParenthesizeCompound(lic)
		}
	}
	return strings.Join(parts, " AND ")
}

func cleanLicense(lic string) string {
	lic = strings.TrimSpace(lic)
	if lic == "" {
		return ""
	}
	upper := strings.ToUpper(lic)
	if upper == "NON-STANDARD" || upper == "NOASSERTION" || upper == "NONE" {
		return ""
	}
	return lic
}

// ExtractPackageVersion maps supported package URLs to deps.dev version keys.
func ExtractPackageVersion(purl string) (PackageVersion, bool) {
	pv, ok := extractPackage(purl)
	if !ok || pv.Version == "" {
		return PackageVersion{}, false
	}
	return pv, true
}

// ExtractPackage extracts the ecosystem and package name from a purl
// without requiring a valid version string.
func ExtractPackage(purl string) (PackageVersion, bool) {
	return extractPackage(purl)
}

// extractPackage is ExtractPackageVersion without the version requirement: a
// missing or placeholder version ("unknown", "${project.version}") yields an
// empty Version instead of a failure.
func extractPackage(purl string) (PackageVersion, bool) {
	const prefix = "pkg:"
	if !strings.HasPrefix(purl, prefix) {
		return PackageVersion{}, false
	}
	rest := purl[len(prefix):]
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 || slash == len(rest)-1 {
		return PackageVersion{}, false
	}
	typ := strings.ToLower(rest[:slash])
	packageAndVersion := rest[slash+1:]
	rawName, rawVersion := packageAndVersion, ""
	if at := strings.LastIndex(packageAndVersion, "@"); at > 0 {
		rawName, rawVersion = packageAndVersion[:at], packageAndVersion[at+1:]
	}
	name, ok := decodePath(rawName)
	if !ok || strings.Contains(name, "${") {
		return PackageVersion{}, false
	}
	version, ok := decodePath(rawVersion)
	if !ok {
		return PackageVersion{}, false
	}
	if isUnsafeVersion(version) {
		return PackageVersion{}, false
	}
	if isPlaceholderVersion(version) {
		version = ""
	}

	var system string
	switch typ {
	case "maven":
		parts := strings.Split(name, "/")
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return PackageVersion{}, false
		}
		name = parts[0] + ":" + parts[1]
		system = "MAVEN"
	case "pypi":
		if strings.Contains(name, "/") {
			return PackageVersion{}, false
		}
		name = normalizePyPIName(name)
		system = "PYPI"
	case "npm":
		if !validNPMName(name) {
			return PackageVersion{}, false
		}
		system = "NPM"
	case "golang":
		if strings.ContainsAny(name, " \\") || name == "" {
			return PackageVersion{}, false
		}
		system = "GO"
	case "cargo":
		if strings.Contains(name, "/") || name == "" {
			return PackageVersion{}, false
		}
		system = "CARGO"
	case "nuget":
		if strings.Contains(name, "/") || name == "" {
			return PackageVersion{}, false
		}
		name = strings.ToLower(name)
		system = "NUGET"
	default:
		return PackageVersion{}, false
	}
	if strings.Contains(name, "..") {
		return PackageVersion{}, false
	}
	return PackageVersion{System: system, Name: strings.TrimSpace(name), Version: strings.TrimSpace(version)}, true
}

func decodePath(s string) (string, bool) {
	decoded, err := url.PathUnescape(s)
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(decoded), true
}

func isUnsafeVersion(version string) bool {
	return version == "." || strings.Contains(version, "..") || strings.ContainsAny(version, "/\\")
}

func isPlaceholderVersion(version string) bool {
	version = strings.TrimSpace(version)
	if version == "" || strings.EqualFold(version, "unknown") || strings.Contains(version, "${") {
		return true
	}
	return strings.ContainsAny(version, " \t\r\n,")
}

func validVersion(version string) bool {
	if !license.ValidVersion(version) || strings.EqualFold(version, "unknown") || strings.Contains(version, ",") {
		return false
	}
	return true
}

func validNPMName(name string) bool {
	if name == "" || strings.Contains(name, "..") {
		return false
	}
	if strings.HasPrefix(name, "@") {
		return strings.Count(name, "/") == 1
	}
	return !strings.Contains(name, "/")
}

func normalizePyPIName(name string) string {
	name = strings.ToLower(name)
	var b strings.Builder
	lastDash := false
	for _, r := range name {
		if r == '-' || r == '_' || r == '.' {
			if !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
			continue
		}
		b.WriteRune(r)
		lastDash = false
	}
	return b.String()
}

// PreloadLookalikeCache populates the lookalike cache from ClickHouse.
func (r *Resolver) PreloadLookalikeCache(entries map[string][]string) {
	r.lookalikeMu.Lock()
	defer r.lookalikeMu.Unlock()
	if r.lookalikeCache == nil {
		r.lookalikeCache = make(map[string][]string, len(entries))
	}
	for k, v := range entries {
		if colon := strings.IndexByte(k, ':'); colon > 0 {
			k = strings.ToLower(strings.TrimSpace(k[:colon])) + ":" + strings.TrimSpace(k[colon+1:])
		}
		r.lookalikeCache[k] = v
	}
}

// LookalikeCacheEntries returns newly discovered lookalike cache entries to persist to ClickHouse.
func (r *Resolver) LookalikeCacheEntries() map[string][]string {
	r.lookalikeMu.Lock()
	defer r.lookalikeMu.Unlock()
	if len(r.newLookalikes) == 0 {
		return nil
	}
	out := make(map[string][]string, len(r.newLookalikes))
	for k, v := range r.newLookalikes {
		out[k] = v
	}
	r.newLookalikes = make(map[string][]string)
	return out
}

type similarlyNamedPackagesResponse struct {
	PackageKey struct {
		System string `json:"system"`
		Name   string `json:"name"`
	} `json:"packageKey"`
	Packages []struct {
		PackageKey struct {
			System string `json:"system"`
			Name   string `json:"name"`
		} `json:"packageKey"`
	} `json:"packages"`
}

// CachedSimilarlyNamedPackages returns cached look-alikes for the given package if present,
// including negative hits (empty slice). Returns (lookalikes, true) if cached, or (nil, false) if uncached.
func (r *Resolver) CachedSimilarlyNamedPackages(system, name string) ([]string, bool) {
	system = strings.ToLower(strings.TrimSpace(system))
	name = strings.TrimSpace(name)
	if system == "" || name == "" {
		return nil, false
	}
	cacheKey := system + ":" + name

	r.lookalikeMu.RLock()
	defer r.lookalikeMu.RUnlock()
	if cached, ok := r.lookalikeCache[cacheKey]; ok {
		return cached, true
	}
	return nil, false
}

// SimilarlyNamedPackages returns legitimate package names that the given package
// might be a look-alike / typosquat of, queried from the deps.dev v3alpha API.
// Results (including empty results) are cached in memory.
func (r *Resolver) SimilarlyNamedPackages(ctx context.Context, system, name string) []string {
	system = strings.ToLower(strings.TrimSpace(system))
	name = strings.TrimSpace(name)
	if system == "" || name == "" {
		return nil
	}
	cacheKey := system + ":" + name

	r.lookalikeMu.RLock()
	if cached, ok := r.lookalikeCache[cacheKey]; ok {
		r.lookalikeMu.RUnlock()
		return cached
	}
	r.lookalikeMu.RUnlock()

	if err := r.limiter.Wait(ctx); err != nil {
		return nil
	}

	u := fmt.Sprintf("%s/%s/systems/%s/packages/%s:similarlyNamedPackages",
		r.baseURL, batchAPIVersion, system, url.PathEscape(name))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "bomhort-lookalike-resolver")

	resp, err := r.httpClient.Do(req)
	if err != nil {
		log.Printf("  deps.dev similarlyNamedPackages request failed for %s:%s: %v", system, name, err)
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		r.lookalikeMu.Lock()
		r.lookalikeCache[cacheKey] = []string{}
		r.newLookalikes[cacheKey] = []string{}
		r.lookalikeMu.Unlock()
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil
	}

	const maxSimilarlyNamedResponseBytes = 2 * 1024 * 1024 // 2 MiB cap

	lr := io.LimitReader(resp.Body, maxSimilarlyNamedResponseBytes+1)
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil
	}
	if int64(len(data)) > maxSimilarlyNamedResponseBytes {
		log.Printf("WARNING: deps.dev similarlyNamedPackages response exceeded %d bytes for %s:%s", maxSimilarlyNamedResponseBytes, system, name)
		return nil
	}

	var sr similarlyNamedPackagesResponse
	if err := json.Unmarshal(data, &sr); err != nil {
		return nil
	}

	seen := make(map[string]bool)
	var lookalikes []string
	for _, p := range sr.Packages {
		pkgName := strings.TrimSpace(p.PackageKey.Name)
		if pkgName == "" || strings.EqualFold(pkgName, name) {
			continue
		}
		if !seen[pkgName] {
			seen[pkgName] = true
			lookalikes = append(lookalikes, pkgName)
		}
	}
	sort.Strings(lookalikes)
	if lookalikes == nil {
		lookalikes = []string{}
	}

	r.lookalikeMu.Lock()
	r.lookalikeCache[cacheKey] = lookalikes
	r.newLookalikes[cacheKey] = lookalikes
	r.lookalikeMu.Unlock()

	if len(lookalikes) > 0 {
		log.Printf("  deps.dev lookalike detected: %s:%s -> %v", system, name, lookalikes)
	}

	return lookalikes
}
