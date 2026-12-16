package github

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func newTestResolver() *Resolver {
	r := NewResolver("")
	r.limiter = newTokenBucket(1000, 100) // fast limiter for tests
	r.httpClient = &http.Client{}
	return r
}

func TestResolve_HappyPath(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/test-org/test-repo/license" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"license": {"spdx_id": "Apache-2.0", "name": "Apache License 2.0"}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	resolver := newTestResolverWithServer(server)

	if got := resolver.Resolve(context.Background(), "pkg:github/test-org/test-repo@v1.0.0"); got != "Apache-2.0" {
		t.Errorf("Resolve(github purl) = %q, want %q", got, "Apache-2.0")
	}

	// Test non-GitHub PURL returns empty.
	result := resolver.Resolve(context.Background(), "pkg:npm/test@1.0.0")
	if result != "" {
		t.Errorf("Resolve(npm purl) = %q, want empty string", result)
	}
}

func TestResolve_NonGitHubPURL(t *testing.T) {
	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.URL.Path)
		if r.URL.Path == "/repos/golang/crypto/license" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"license": {"spdx_id": "BSD-3-Clause", "name": "BSD 3-Clause License"}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	resolver := newTestResolverWithServer(server)

	result := resolver.Resolve(context.Background(), "pkg:npm/@angular/core@17.0.0")
	if result != "" {
		t.Errorf("Resolve(npm) = %q, want empty string", result)
	}

	// golang.org/x/crypto resolves via the well-known mapping → github.com/golang/crypto
	result = resolver.Resolve(context.Background(), "pkg:golang/golang.org/x/crypto@v0.21.0")
	if result != "BSD-3-Clause" {
		t.Errorf("Resolve(golang.org/x/crypto) = %q, want %q via the well-known mapping", result, "BSD-3-Clause")
	}

	// Truly unknown non-GitHub Go module
	result = resolver.Resolve(context.Background(), "pkg:golang/some.unknown.domain/pkg@v1.0.0")
	if result != "" {
		t.Errorf("Resolve(unknown domain) = %q, want empty string", result)
	}

	result = resolver.Resolve(context.Background(), "")
	if result != "" {
		t.Errorf("Resolve(empty) = %q, want empty string", result)
	}

	// Only the mapped module reaches GitHub; the other PURLs never make a request.
	if len(requests) != 1 || requests[0] != "/repos/golang/crypto/license" {
		t.Errorf("GitHub requests = %v, want [/repos/golang/crypto/license]", requests)
	}
}

func TestResolve_CacheHit(t *testing.T) {
	resolver := NewResolver("")
	resolver.limiter = newTokenBucket(1000, 100)

	// Pre-populate cache.
	resolver.licenseCache.Store("test-org/test-repo", "MIT")

	result := resolver.Resolve(context.Background(), "pkg:golang/github.com/test-org/test-repo@v1.0.0")
	if result != "MIT" {
		t.Errorf("Resolve(cached) = %q, want %q", result, "MIT")
	}
}

func TestResolveWithMetadata_ArchivedRepo(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/archived-org/old-repo" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{
				"archived": true,
				"fork": false,
				"pushed_at": "2023-01-15T10:00:00Z",
				"stargazers_count": 42,
				"license": {"spdx_id": "MIT"}
			}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	resolver := newTestResolverWithServer(server)

	meta := resolver.ResolveWithMetadata(context.Background(), "pkg:golang/github.com/archived-org/old-repo@v1.0.0")
	if meta == nil {
		t.Fatal("ResolveWithMetadata returned nil")
	}
	if !meta.Archived {
		t.Error("expected Archived=true")
	}
	if meta.Fork {
		t.Error("expected Fork=false")
	}
	if meta.Stargazers != 42 {
		t.Errorf("expected Stargazers=42, got %d", meta.Stargazers)
	}
	if meta.SPDXID != "MIT" {
		t.Errorf("expected SPDXID=MIT, got %q", meta.SPDXID)
	}
	if meta.PushedAt.IsZero() {
		t.Error("expected PushedAt to be set")
	}
}

func TestResolveWithMetadata_NotFound(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	resolver := newTestResolverWithServer(server)

	meta := resolver.ResolveWithMetadata(context.Background(), "pkg:golang/github.com/unknown-org/missing-repo@v1.0.0")
	// First call: fetchRepoMetadata returns nil for 404, but negative result is cached.
	// The method returns nil on the first call.
	// On the second call, the cached negative result is returned.

	// Verify second call returns the cached negative result.
	meta = resolver.ResolveWithMetadata(context.Background(), "pkg:golang/github.com/unknown-org/missing-repo@v1.0.0")
	if meta == nil {
		t.Fatal("second call to ResolveWithMetadata returned nil, expected cached negative result")
	}
	// Negative result should have empty SPDXID.
	if meta.SPDXID != "" {
		t.Errorf("expected empty SPDXID for 404, got %q", meta.SPDXID)
	}
}

func TestResolveWithMetadata_NonGitHubPURL(t *testing.T) {
	resolver := NewResolver("")
	resolver.limiter = newTokenBucket(1000, 100)

	meta := resolver.ResolveWithMetadata(context.Background(), "pkg:npm/test@1.0.0")
	if meta != nil {
		t.Errorf("ResolveWithMetadata(npm) expected nil, got %+v", meta)
	}
}

func TestResolveWithMetadata_CacheHit(t *testing.T) {
	resolver := NewResolver("")
	resolver.limiter = newTokenBucket(1000, 100)

	cached := &RepoMetadata{
		Repo:       "cached-org/cached-repo",
		Archived:   false,
		Stargazers: 100,
		SPDXID:     "BSD-3-Clause",
	}
	resolver.metadataCache.Store("cached-org/cached-repo", cached)

	meta := resolver.ResolveWithMetadata(context.Background(), "pkg:golang/github.com/cached-org/cached-repo@v1.0.0")
	if meta == nil {
		t.Fatal("ResolveWithMetadata returned nil for cached entry")
	}
	if meta.SPDXID != "BSD-3-Clause" {
		t.Errorf("expected BSD-3-Clause, got %q", meta.SPDXID)
	}
	if meta.Stargazers != 100 {
		t.Errorf("expected 100 stars, got %d", meta.Stargazers)
	}
}

func TestPreloadCache(t *testing.T) {
	resolver := NewResolver("")

	entries := map[string]string{
		"org/repo1": "MIT",
		"org/repo2": "Apache-2.0",
		"org/repo3": "",
	}
	resolver.PreloadCache(entries)

	// All entries should be accessible via the cache.
	for key, expected := range entries {
		val, ok := resolver.licenseCache.Load(key)
		if !ok {
			t.Errorf("PreloadCache: key %q not found", key)
			continue
		}
		if val.(string) != expected {
			t.Errorf("PreloadCache(%q) = %q, want %q", key, val, expected)
		}
	}
}

func TestPreloadMetadataCache(t *testing.T) {
	resolver := NewResolver("")

	entries := []*RepoMetadata{
		{Repo: "org/repo1", Archived: true, SPDXID: "MIT", Stargazers: 50},
		{Repo: "org/repo2", Archived: false, SPDXID: "Apache-2.0", Stargazers: 200},
	}
	resolver.PreloadMetadataCache(entries)

	// Metadata should be cached.
	for _, expected := range entries {
		val, ok := resolver.metadataCache.Load(expected.Repo)
		if !ok {
			t.Errorf("PreloadMetadataCache: key %q not found", expected.Repo)
			continue
		}
		meta := val.(*RepoMetadata)
		if meta.Archived != expected.Archived {
			t.Errorf("PreloadMetadataCache(%q).Archived = %v, want %v", expected.Repo, meta.Archived, expected.Archived)
		}
	}

	// License cache should also be populated for entries with SPDXID.
	for _, expected := range entries {
		if expected.SPDXID != "" {
			val, ok := resolver.licenseCache.Load(expected.Repo)
			if !ok {
				t.Errorf("PreloadMetadataCache should populate licenseCache for %q", expected.Repo)
				continue
			}
			if val.(string) != expected.SPDXID {
				t.Errorf("licenseCache(%q) = %q, want %q", expected.Repo, val, expected.SPDXID)
			}
		}
	}
}

func TestCacheEntries(t *testing.T) {
	resolver := NewResolver("")

	resolver.licenseCache.Store("org/repo1", "MIT")
	resolver.licenseCache.Store("org/repo2", "Apache-2.0")
	resolver.licenseCache.Store("org/repo3", "")

	entries := resolver.CacheEntries()
	if len(entries) != 3 {
		t.Fatalf("CacheEntries() returned %d entries, want 3", len(entries))
	}
	if entries["org/repo1"] != "MIT" {
		t.Errorf("CacheEntries()[org/repo1] = %q, want MIT", entries["org/repo1"])
	}
}

func TestMetadataCacheEntries(t *testing.T) {
	resolver := NewResolver("")

	resolver.metadataCache.Store("org/repo1", &RepoMetadata{
		Repo: "org/repo1", Archived: true, Stargazers: 10,
	})
	resolver.metadataCache.Store("org/repo2", &RepoMetadata{
		Repo: "org/repo2", Archived: false, Stargazers: 500,
	})

	entries := resolver.MetadataCacheEntries()
	if len(entries) != 2 {
		t.Fatalf("MetadataCacheEntries() returned %d entries, want 2", len(entries))
	}

	found := map[string]bool{}
	for _, e := range entries {
		found[e.Repo] = true
	}
	if !found["org/repo1"] || !found["org/repo2"] {
		t.Errorf("MetadataCacheEntries() missing expected repos: %v", found)
	}
}

// newTestResolverWithServer returns a resolver whose GitHub API base is the
// given test server.
func newTestResolverWithServer(server *httptest.Server) *Resolver {
	r := newTestResolver()
	r.apiBase = server.URL
	r.httpClient = server.Client()
	return r
}

// GitHub responses larger than maxResponseSize are cut off and fail to decode
// instead of being read into memory whole.
func TestOversizedResponseIsNotDecoded(t *testing.T) {
	padding := strings.Repeat("x", maxResponseSize)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/test-org/huge-license/license":
			_, _ = fmt.Fprintf(w, `{"license":{"spdx_id":"MIT"},"content":%q}`, padding)
		case "/repos/test-org/huge-repo":
			_, _ = fmt.Fprintf(w, `{"archived":true,"license":{"spdx_id":"MIT"},"description":%q}`, padding)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	resolver := newTestResolver()
	resolver.apiBase = server.URL
	ctx := context.Background()

	if got := resolver.Resolve(ctx, "pkg:github/test-org/huge-license"); got != "" {
		t.Errorf("Resolve() = %q, want empty for an oversized license response", got)
	}
	if meta := resolver.ResolveWithMetadata(ctx, "pkg:github/test-org/huge-repo"); meta != nil {
		t.Errorf("ResolveWithMetadata() = %+v, want nil for an oversized repository response", meta)
	}
}

func TestFetch_InvalidOwnerRepo(t *testing.T) {
	var requestCount int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount++
		t.Errorf("unexpected outbound HTTP request for invalid owner/repo: %s %s", r.Method, r.URL.RequestURI())
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	resolver := &Resolver{
		apiBase:    server.URL,
		httpClient: server.Client(),
		limiter:    newTokenBucket(1000, 100),
	}
	ctx := context.Background()

	invalidPairs := [][2]string{
		{"..", "repo"},
		{"owner", ".."},
		{"../..", "repo"},
		{"-owner", "repo"},
		{"owner", "repo/sub"},
	}

	for _, p := range invalidPairs {
		owner, repo := p[0], p[1]
		if lic, err := resolver.fetchLicense(ctx, owner, repo); err != nil || lic != "" {
			t.Errorf("fetchLicense(%q, %q) = %q, %v; want \"\", nil", owner, repo, lic, err)
		}
		if meta, err := resolver.fetchRepoMetadata(ctx, owner, repo); err != nil || meta != nil {
			t.Errorf("fetchRepoMetadata(%q, %q) = %+v, %v; want nil, nil", owner, repo, meta, err)
		}
	}

	if requestCount > 0 {
		t.Fatalf("expected 0 HTTP requests for invalid owner/repo pairs, got %d", requestCount)
	}
}

func TestResolve_TransientFailureNotCached(t *testing.T) {
	cases := []struct {
		name string
		fail func(w http.ResponseWriter)
	}{
		{
			name: "503_service_unavailable",
			fail: func(w http.ResponseWriter) {
				w.WriteHeader(http.StatusServiceUnavailable)
			},
		},
		{
			name: "500_internal_server_error",
			fail: func(w http.ResponseWriter) {
				w.WriteHeader(http.StatusInternalServerError)
			},
		},
		{
			name: "malformed_json",
			fail: func(w http.ResponseWriter) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{not-json`))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var failNext atomic.Bool
			failNext.Store(true)

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/repos/test-org/flaky-repo/license" {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				if failNext.Load() {
					tc.fail(w)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"license":{"spdx_id":"MIT"}}`))
			}))
			defer server.Close()

			resolver := newTestResolverWithServer(server)
			ctx := context.Background()
			purl := "pkg:github/test-org/flaky-repo@v1.0.0"

			if got := resolver.Resolve(ctx, purl); got != "" {
				t.Fatalf("first Resolve() = %q, want empty on transient failure", got)
			}
			if _, cached := resolver.licenseCache.Load("test-org/flaky-repo"); cached {
				t.Fatal("transient failure was cached in licenseCache")
			}
			if entries := resolver.CacheEntries(); len(entries) != 0 {
				t.Fatalf("CacheEntries() = %v, want empty (nothing to persist)", entries)
			}

			failNext.Store(false)
			if got := resolver.Resolve(ctx, purl); got != "MIT" {
				t.Fatalf("retry Resolve() = %q, want %q after recovery", got, "MIT")
			}
		})
	}
}

func TestResolve_TransportErrorNotCached(t *testing.T) {
	// Closed server simulates a connection/transport error.
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()

	resolver := newTestResolver()
	resolver.apiBase = deadURL
	ctx := context.Background()
	purl := "pkg:github/test-org/offline-repo@v1.0.0"

	if got := resolver.Resolve(ctx, purl); got != "" {
		t.Fatalf("Resolve() on transport error = %q, want empty", got)
	}
	if entries := resolver.CacheEntries(); len(entries) != 0 {
		t.Fatalf("CacheEntries() = %v, want empty on transport error", entries)
	}

	// Point at a live server; the lookup must actually run instead of hitting a stale negative entry.
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/test-org/offline-repo/license" {
			_, _ = w.Write([]byte(`{"license":{"spdx_id":"Apache-2.0"}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer live.Close()
	resolver.apiBase = live.URL

	if got := resolver.Resolve(ctx, purl); got != "Apache-2.0" {
		t.Fatalf("Resolve() after recovery = %q, want Apache-2.0", got)
	}
}

func TestResolveWithMetadata_TransientFailureNotCached(t *testing.T) {
	cases := []struct {
		name string
		fail func(w http.ResponseWriter)
	}{
		{
			name: "502_bad_gateway",
			fail: func(w http.ResponseWriter) {
				w.WriteHeader(http.StatusBadGateway)
			},
		},
		{
			name: "malformed_json",
			fail: func(w http.ResponseWriter) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{not-json`))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var failNext atomic.Bool
			failNext.Store(true)

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/repos/test-org/flaky-meta" {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				if failNext.Load() {
					tc.fail(w)
					return
				}
				_, _ = w.Write([]byte(`{"archived":true,"stargazers_count":7,"license":{"spdx_id":"BSD-3-Clause"}}`))
			}))
			defer server.Close()

			resolver := newTestResolverWithServer(server)
			ctx := context.Background()
			purl := "pkg:golang/github.com/test-org/flaky-meta@v1.0.0"

			if meta := resolver.ResolveWithMetadata(ctx, purl); meta != nil {
				t.Fatalf("first ResolveWithMetadata() = %+v, want nil on transient failure", meta)
			}
			if _, cached := resolver.metadataCache.Load("test-org/flaky-meta"); cached {
				t.Fatal("transient failure was cached in metadataCache")
			}
			if entries := resolver.MetadataCacheEntries(); len(entries) != 0 {
				t.Fatalf("MetadataCacheEntries() = %d entries, want 0", len(entries))
			}

			failNext.Store(false)
			meta := resolver.ResolveWithMetadata(ctx, purl)
			if meta == nil || !meta.Archived || meta.SPDXID != "BSD-3-Clause" {
				t.Fatalf("retry ResolveWithMetadata() = %+v, want archived BSD-3-Clause", meta)
			}
		})
	}
}

func TestResolveWithMetadata_PartialLicenseFailureNotCached(t *testing.T) {
	var failLicense atomic.Bool
	failLicense.Store(true)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/test-org/partial-repo":
			// Repo metadata succeeds, but license is null so /license fallback runs.
			_, _ = w.Write([]byte(`{"archived":true,"stargazers_count":12,"license":null}`))
		case "/repos/test-org/partial-repo/license":
			if failLicense.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write([]byte(`{"license":{"spdx_id":"ISC"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	resolver := newTestResolverWithServer(server)
	ctx := context.Background()
	purl := "pkg:github/test-org/partial-repo@v1.0.0"

	meta := resolver.ResolveWithMetadata(ctx, purl)
	if meta == nil || !meta.Archived {
		t.Fatalf("ResolveWithMetadata() = %+v, want repo metadata with Archived=true", meta)
	}
	if _, cached := resolver.licenseCache.Load("test-org/partial-repo"); cached {
		t.Fatal("transient /license failure poisoned licenseCache with empty string")
	}
	if _, cached := resolver.metadataCache.Load("test-org/partial-repo"); cached {
		t.Fatal("transient /license failure poisoned metadataCache with empty SPDXID")
	}
	if entries := resolver.MetadataCacheEntries(); len(entries) != 0 {
		t.Fatalf("MetadataCacheEntries() = %d entries, want 0 while /license failed", len(entries))
	}

	failLicense.Store(false)
	meta2 := resolver.ResolveWithMetadata(ctx, purl)
	if meta2 == nil || !meta2.Archived || meta2.SPDXID != "ISC" {
		t.Fatalf("retry ResolveWithMetadata() = %+v, want archived ISC", meta2)
	}
	if got := resolver.Resolve(ctx, purl); got != "ISC" {
		t.Fatalf("Resolve() after /license recovery = %q, want ISC", got)
	}
}

func TestResolve_DefiniteNegative451Cached(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusUnavailableForLegalReasons)
	}))
	defer server.Close()

	resolver := newTestResolverWithServer(server)
	ctx := context.Background()

	if got := resolver.Resolve(ctx, "pkg:github/test-org/dmca-repo@v1.0.0"); got != "" {
		t.Fatalf("Resolve() = %q, want empty on 451", got)
	}
	if _, cached := resolver.licenseCache.Load("test-org/dmca-repo"); !cached {
		t.Fatal("451 Unavailable For Legal Reasons should be cached as a definite negative")
	}
	if got := resolver.Resolve(ctx, "pkg:github/test-org/dmca-repo@v1.0.0"); got != "" {
		t.Fatalf("second Resolve() = %q, want empty", got)
	}
	if meta := resolver.ResolveWithMetadata(ctx, "pkg:github/test-org/dmca-meta@v1.0.0"); meta != nil {
		t.Fatalf("ResolveWithMetadata() = %+v, want nil on 451", meta)
	}
	if _, cached := resolver.metadataCache.Load("test-org/dmca-meta"); !cached {
		t.Fatal("451 Unavailable For Legal Reasons should be cached in metadataCache")
	}
	if gotHits := hits.Load(); gotHits != 2 {
		t.Fatalf("HTTP requests = %d, want 2 (1 license + 1 metadata, second license call cached)", gotHits)
	}
}

func TestOversizedResponseDoesNotPoisonCache(t *testing.T) {
	padding := strings.Repeat("x", maxResponseSize)
	var oversized atomic.Bool
	oversized.Store(true)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if oversized.Load() {
			_, _ = fmt.Fprintf(w, `{"license":{"spdx_id":"MIT"},"content":%q}`, padding)
			return
		}
		_, _ = w.Write([]byte(`{"license":{"spdx_id":"MIT"}}`))
	}))
	defer server.Close()

	resolver := newTestResolverWithServer(server)
	ctx := context.Background()
	purl := "pkg:github/test-org/huge-then-normal@v1.0.0"

	if got := resolver.Resolve(ctx, purl); got != "" {
		t.Fatalf("Resolve() = %q, want empty on oversized response", got)
	}
	if _, cached := resolver.licenseCache.Load("test-org/huge-then-normal"); cached {
		t.Fatal("oversized response was cached in licenseCache")
	}

	oversized.Store(false)
	if got := resolver.Resolve(ctx, purl); got != "MIT" {
		t.Fatalf("Resolve() after smaller response = %q, want MIT", got)
	}
}

func TestResolvePositiveCachingRequestCount(t *testing.T) {
	cases := []struct {
		name      string
		purl      string
		wantHits  int32
		handler   func(w http.ResponseWriter, r *http.Request)
		checkCall func(t *testing.T, r *Resolver, purl string)
	}{
		{
			name:     "license resolution cached after first lookup",
			purl:     "pkg:github/test-org/cached-mit@v1.0.0",
			wantHits: 1,
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/repos/test-org/cached-mit/license" {
					_, _ = w.Write([]byte(`{"license":{"spdx_id":"MIT"}}`))
					return
				}
				w.WriteHeader(http.StatusNotFound)
			},
			checkCall: func(t *testing.T, r *Resolver, purl string) {
				t.Helper()
				if got := r.Resolve(context.Background(), purl); got != "MIT" {
					t.Fatalf("Resolve() = %q, want MIT", got)
				}
			},
		},
		{
			name:     "metadata and SPDX license cached after first lookup",
			purl:     "pkg:github/test-org/cached-meta@v1.0.0",
			wantHits: 1,
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/repos/test-org/cached-meta" {
					_, _ = w.Write([]byte(`{"archived":true,"stargazers_count":5,"license":{"spdx_id":"Apache-2.0"}}`))
					return
				}
				w.WriteHeader(http.StatusNotFound)
			},
			checkCall: func(t *testing.T, r *Resolver, purl string) {
				t.Helper()
				meta := r.ResolveWithMetadata(context.Background(), purl)
				if meta == nil || !meta.Archived || meta.SPDXID != "Apache-2.0" {
					t.Fatalf("ResolveWithMetadata() = %+v, want archived Apache-2.0", meta)
				}
			},
		},
		{
			name:     "repo without license file (404 on /license) cached after first lookup",
			purl:     "pkg:github/test-org/no-license-repo@v1.0.0",
			wantHits: 2, // 1 GET /repos/... + 1 GET /repos/.../license
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/repos/test-org/no-license-repo" {
					_, _ = w.Write([]byte(`{"archived":false,"stargazers_count":9,"license":null}`))
					return
				}
				w.WriteHeader(http.StatusNotFound)
			},
			checkCall: func(t *testing.T, r *Resolver, purl string) {
				t.Helper()
				meta := r.ResolveWithMetadata(context.Background(), purl)
				if meta == nil || meta.Repo != "test-org/no-license-repo" || meta.SPDXID != "" {
					t.Fatalf("ResolveWithMetadata() = %+v, want repo metadata with empty SPDXID", meta)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				tc.handler(w, r)
			}))
			defer server.Close()

			resolver := newTestResolverWithServer(server)
			tc.checkCall(t, resolver, tc.purl)
			tc.checkCall(t, resolver, tc.purl)

			if got := hits.Load(); got != tc.wantHits {
				t.Fatalf("HTTP requests = %d, want %d (second lookup should be served from cache)", got, tc.wantHits)
			}
		})
	}
}

func TestResolve_401UnauthorizedLogsWarningAndRetries(t *testing.T) {
	var unauthorized atomic.Bool
	unauthorized.Store(true)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if unauthorized.Load() {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"license":{"spdx_id":"BSD-2-Clause"}}`))
	}))
	defer server.Close()

	var logBuf bytes.Buffer
	oldOut := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(oldOut)

	resolver := newTestResolverWithServer(server)
	ctx := context.Background()

	if got := resolver.Resolve(ctx, "pkg:github/test-org/unauth-one@v1.0.0"); got != "" {
		t.Fatalf("first Resolve() = %q, want empty on 401", got)
	}
	if got := resolver.Resolve(ctx, "pkg:github/test-org/unauth-two@v1.0.0"); got != "" {
		t.Fatalf("second Resolve() = %q, want empty on 401", got)
	}
	if _, cached := resolver.licenseCache.Load("test-org/unauth-one"); cached {
		t.Fatal("401 Unauthorized should not be cached in licenseCache")
	}

	logs := logBuf.String()
	if got := strings.Count(logs, "401 Unauthorized"); got != 1 {
		t.Fatalf("401 warning count = %d, want 1; logs=%q", got, logs)
	}

	unauthorized.Store(false)
	if got := resolver.Resolve(ctx, "pkg:github/test-org/unauth-one@v1.0.0"); got != "BSD-2-Clause" {
		t.Fatalf("Resolve() after 401 recovery = %q, want BSD-2-Clause", got)
	}
}
