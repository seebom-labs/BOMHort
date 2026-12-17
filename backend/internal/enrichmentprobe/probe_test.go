package enrichmentprobe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	json "github.com/goccy/go-json"
)

func TestTTLCache_AntiPoisoningAndFreshnessPreservation(t *testing.T) {
	t.Parallel()

	baseTime := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	cache := NewTTLCache(24 * time.Hour)

	// Transient failures (429, 5xx, SSRF block) must never poison the cache (#481).
	for _, transient := range []SignalState{StateFailed, StateRateLimited, StateBlockedSSRF, StateNotEvaluated} {
		if cache.Put(CacheEntry{Key: "npm:lodash@4.17.21", State: transient, FetchedAt: baseTime}) {
			t.Fatalf("transient state %s must not enter cache", transient)
		}
	}
	if _, found, _ := cache.Get("npm:lodash@4.17.21", baseTime); found {
		t.Fatal("expected rejected transient states not to exist in cache")
	}

	// Preloaded entries must NOT become dirty and must preserve their original FetchedAt.
	preloadedAt := baseTime.Add(-20 * time.Hour)
	n := cache.Preload([]CacheEntry{
		{
			Key:       "deps.dev|npm/express@4.18.2",
			Source:    "deps.dev",
			State:     StateOK,
			FetchedAt: preloadedAt,
			Data:      PackageFacts{LatestVersion: "4.21.2"},
		},
		{
			// Legacy poisoned/failed row ignored on preload.
			Key:   "deps.dev|npm/bad@1.0.0",
			State: StateFailed,
		},
	})
	if n != 1 {
		t.Fatalf("Preload count = %d, want 1", n)
	}
	if dirty := cache.DirtyEntries(); len(dirty) != 0 {
		t.Fatalf("expected 0 dirty entries after Preload, got %d", len(dirty))
	}

	// Within TTL -> fresh ok; past 24h TTL -> stale while retaining original FetchedAt.
	e, found, stale := cache.Get("deps.dev|npm/express@4.18.2", baseTime)
	if !found || stale || e.State != StateOK || !e.FetchedAt.Equal(preloadedAt) {
		t.Fatalf("unexpected fresh cache lookup: found=%v stale=%v entry=%+v", found, stale, e)
	}
	e, found, stale = cache.Get("deps.dev|npm/express@4.18.2", baseTime.Add(5*time.Hour))
	if !found || !stale || e.State != StateStale || !e.FetchedAt.Equal(preloadedAt) {
		t.Fatalf("unexpected stale cache lookup: found=%v stale=%v entry=%+v", found, stale, e)
	}

	// Delta export tracks only newly stored entries.
	if !cache.Put(CacheEntry{Key: "deps.dev|npm/debug@2.6.9", State: StateNoRecord, FetchedAt: baseTime}) {
		t.Fatal("expected definite StateNoRecord to be cacheable")
	}
	if dirty := cache.DirtyEntries(); len(dirty) != 1 || dirty[0].Key != "deps.dev|npm/debug@2.6.9" {
		t.Fatalf("unexpected dirty delta entries: %+v", dirty)
	}
	cache.MarkClean([]string{"deps.dev|npm/debug@2.6.9"})
	if dirty := cache.DirtyEntries(); len(dirty) != 0 {
		t.Fatalf("expected 0 dirty entries after MarkClean, got %d", len(dirty))
	}
}

func TestCompareSemverDistanceAndIntegrity(t *testing.T) {
	t.Parallel()

	semCases := []struct {
		cur, lat string
		want     VersionDistance
	}{
		{"1.2.3", "1.2.3", DistanceCurrent},
		{"v1.2.3", "1.2.4", DistancePatch},
		{"1.2.3", "v1.3.0", DistanceMinor},
		{"1.2.3", "2.0.0", DistanceMajor},
		{"v2.1.0", "v1.9.0", DistanceCurrent},
		{"v0.0.0-20240101120000-abcdef123456", "v1.0.0", DistanceUnknown},
		{"1.2.3-rc.1", "1.2.3", DistanceUnknown},
		{"latest", "1.0.0", DistanceUnknown},
	}
	for _, tc := range semCases {
		if got := CompareSemverDistance(tc.cur, tc.lat); got != tc.want {
			t.Errorf("CompareSemverDistance(%q, %q) = %s, want %s", tc.cur, tc.lat, got, tc.want)
		}
	}

	// SRI base64 ("hello" sha256) vs lowercase hex match.
	hexHello := "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
	sriHello := "sha256-LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ="
	if got := CompareIntegrity([]Checksum{{Algorithm: "SHA-256", Value: hexHello}}, []Checksum{{Algorithm: "sri", Value: sriHello}}); got != IntegrityVerified {
		t.Fatalf("CompareIntegrity matching SRI/hex = %s, want verified", got)
	}
	if got := CompareIntegrity([]Checksum{{Algorithm: "SHA-256", Value: hexHello}}, []Checksum{{Algorithm: "sha256", Value: strings.Repeat("0", 64)}}); got != IntegrityMismatch {
		t.Fatalf("CompareIntegrity mismatch = %s, want mismatch", got)
	}
	if got := CompareIntegrity(nil, []Checksum{{Algorithm: "sha256", Value: hexHello}}); got != IntegrityNoSBOMHash {
		t.Fatalf("CompareIntegrity empty sbom = %s, want no_sbom_hash", got)
	}
	if got := CompareIntegrity([]Checksum{{Algorithm: "SHA-256", Value: hexHello}}, nil); got != IntegrityUnverifiable {
		t.Fatalf("CompareIntegrity empty upstream = %s, want unverifiable", got)
	}
}

func TestProber_RetriesTransientErrorsHonorsRetryAfterAndGuardsPrivate(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32
	var sawPrivateCall atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "internal-corp") || strings.Contains(r.URL.Path, "use.local") {
			sawPrivateCall.Store(true)
			http.NotFound(w, r)
			return
		}
		n := calls.Add(1)
		switch {
		case n == 1:
			w.WriteHeader(http.StatusServiceUnavailable)
		case n == 2:
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
		case strings.HasSuffix(r.URL.Path, "/packages/lodash"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"versions": []map[string]any{
					{"versionKey": map[string]string{"version": "4.17.21"}, "isDefault": true},
				},
			})
		case strings.HasSuffix(r.URL.Path, "/versions/4.17.15"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"publishedAt":     "2019-07-19T00:00:00Z",
				"isDeprecated":    true,
				"slsaProvenances": []any{map[string]string{"sourceRepository": "https://github.com/lodash/lodash"}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)
	guard := GuardConfig{
		AllowedSchemes:              []string{"http"},
		AllowPrivateIPsForTesting:   true,
		AllowInsecureHTTPForTesting: true,
	}
	src := NewDepsDevSource(srv.URL, guard)
	src.now = func() time.Time { return now }

	cache := NewTTLCache(24 * time.Hour)
	limits := NewRateLimitTracker()
	prober := NewProber(ProberConfig{
		PrivatePrefixes: []string{"pkg:npm/@internal-corp/"},
		Now:             func() time.Time { return now },
	}, cache, limits, src)

	sbomJSON := []byte(`{
	  "spdxVersion": "SPDX-2.3",
	  "SPDXID": "SPDXRef-DOCUMENT",
	  "name": "probe-test",
	  "documentNamespace": "https://example.com/probe-test",
	  "creationInfo": {"created": "2026-12-17T00:00:00Z", "creators": ["Tool: syft-1.40.0"]},
	  "packages": [
	    {
	      "SPDXID": "SPDXRef-1",
	      "name": "lodash",
	      "versionInfo": "4.17.15",
	      "licenseConcluded": "MIT",
	      "checksums": [{"algorithm": "SHA-256", "checksumValue": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}],
	      "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/lodash@4.17.15"}]
	    },
	    {
	      "SPDXID": "SPDXRef-2",
	      "name": "secret-lib",
	      "versionInfo": "1.0.0",
	      "licenseConcluded": "NOASSERTION",
	      "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/@internal-corp/secret-lib@1.0.0"}]
	    },
	    {
	      "SPDXID": "SPDXRef-3",
	      "name": "workspace-pkg",
	      "versionInfo": "0.0.0-use.local",
	      "licenseConcluded": "NOASSERTION",
	      "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/workspace-pkg@0.0.0-use.local"}]
	    }
	  ]
	}`)

	// Run 1: upstream returns 503 -> failed, NOT cached. Private packages blocked locally.
	rep1, err := prober.AnalyzeSBOM(context.Background(), sbomJSON, "test.spdx.json")
	if err != nil {
		t.Fatal(err)
	}
	if sawPrivateCall.Load() {
		t.Fatal("private package leaked to external HTTP server")
	}
	if rep1.Outcomes[0].State != StateFailed || rep1.Outcomes[0].Integrity != IntegrityUnverifiable {
		t.Fatalf("run 1 lodash outcome = %+v, want StateFailed + extracted SBOM checksum", rep1.Outcomes[0])
	}
	if len(rep1.Outcomes[0].SBOMChecksums) != 1 || rep1.Outcomes[0].SBOMChecksums[0].Algorithm != "sha256" {
		t.Fatalf("expected SPDX SHA-256 checksum extracted and normalized, got %+v", rep1.Outcomes[0].SBOMChecksums)
	}
	if rep1.Outcomes[1].State != StatePrivate || rep1.Outcomes[2].State != StatePrivate {
		t.Fatalf("expected private outcomes, got %+v / %+v", rep1.Outcomes[1], rep1.Outcomes[2])
	}

	// Run 2: upstream returns 429 Retry-After: 60 -> rate_limited, deadline set without sleeping.
	rep2, err := prober.AnalyzeSBOM(context.Background(), sbomJSON, "test.spdx.json")
	if err != nil {
		t.Fatal(err)
	}
	if rep2.Outcomes[0].State != StateRateLimited {
		t.Fatalf("run 2 lodash state = %s, want rate_limited", rep2.Outcomes[0].State)
	}

	// Run 3 (30s later, still inside Retry-After window): skipped locally with 0 HTTP calls.
	callsBefore := calls.Load()
	now = now.Add(30 * time.Second)
	rep3, err := prober.AnalyzeSBOM(context.Background(), sbomJSON, "test.spdx.json")
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != callsBefore || rep3.Outcomes[0].State != StateRateLimited {
		t.Fatalf("expected local Retry-After enforcement with 0 calls, calls delta=%d state=%s", calls.Load()-callsBefore, rep3.Outcomes[0].State)
	}

	// Run 4 (61s after 429): Retry-After expired, succeeds and caches definite result!
	now = now.Add(31 * time.Second)
	rep4, err := prober.AnalyzeSBOM(context.Background(), sbomJSON, "test.spdx.json")
	if err != nil {
		t.Fatal(err)
	}
	got := rep4.Outcomes[0]
	if got.State != StateOK || got.Facts.LatestVersion != "4.17.21" || got.Facts.VersionDistance != DistancePatch || got.Facts.VersionStatus != "deprecated" || got.Facts.Provenance != "slsa" {
		t.Fatalf("run 4 unexpected outcome: %+v", got)
	}

	// Run 5 (offline, 25h later): cache returns StateStale without making network requests.
	now = now.Add(25 * time.Hour)
	callsBeforeOffline := calls.Load()
	offlineProber := NewProber(ProberConfig{
		PrivatePrefixes: []string{"pkg:npm/@internal-corp/"},
		Offline:         true,
		Now:             func() time.Time { return now },
	}, cache, limits, src)
	rep5, err := offlineProber.AnalyzeSBOM(context.Background(), sbomJSON, "test.spdx.json")
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != callsBeforeOffline || rep5.Outcomes[0].State != StateStale || rep5.Outcomes[0].Facts.LatestVersion != "4.17.21" {
		t.Fatalf("run 5 offline stale check failed: calls=%d outcome=%+v", calls.Load()-callsBeforeOffline, rep5.Outcomes[0])
	}
}

func TestExtractSBOMChecksums_CycloneDXAndRealRepoFixtures(t *testing.T) {
	t.Parallel()

	cdx := []byte(`{
	  "bomFormat": "CycloneDX",
	  "specVersion": "1.6",
	  "components": [
	    {
	      "type": "library",
	      "name": "express",
	      "version": "4.21.2",
	      "purl": "pkg:npm/express@4.21.2",
	      "hashes": [{"alg": "SHA-512", "content": "DEADBEEF"}]
	    }
	  ]
	}`)
	sums := ExtractSBOMChecksums(cdx)
	got := sums["purl:pkg:npm/express@4.21.2"]
	if len(got) != 1 || got[0].Algorithm != "sha512" || got[0].Value != "deadbeef" {
		t.Fatalf("unexpected CycloneDX checksums: %+v", sums)
	}

	// Run offline probe against BOMHort's tracked example SBOMs.
	for _, rel := range []string{"_example.spdx.json", "_example.cdx.json", "_example-intoto.spdx.json"} {
		path := filepath.Join("..", "..", "..", "sboms", rel)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("failed reading repo fixture %s: %v", path, err)
		}
		prober := NewProber(ProberConfig{Offline: true}, nil, nil, NewDepsDevSource("", DefaultGuardConfig()))
		report, err := prober.AnalyzeSBOM(context.Background(), raw, rel)
		if err != nil {
			t.Fatalf("AnalyzeSBOM(%s) failed: %v", rel, err)
		}
		if report.PackageCount == 0 || len(report.Summaries) == 0 {
			t.Fatalf("expected non-empty report for %s, got %+v", rel, report)
		}
	}
}
