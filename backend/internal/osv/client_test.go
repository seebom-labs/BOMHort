package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestQueryBatch_EmptyPURLs(t *testing.T) {
	client := NewClient()
	resp, err := client.QueryBatch(context.Background(), []string{})
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if resp == nil {
		t.Fatal("expected non-nil response")
	}
}

func TestQueryBatch_MockServer(t *testing.T) {
	// Create a mock OSV server.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != BatchEndpoint {
			t.Errorf("expected path %s, got %s", BatchEndpoint, r.URL.Path)
		}
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{
			"results": [
				{
					"vulns": [
						{
							"id": "CVE-2024-1234",
							"summary": "Test vulnerability",
							"severity": [{"type": "CVSS_V3", "score": "7.5"}]
						}
					]
				}
			]
		}`))
	}))
	defer server.Close()

	client := &Client{
		baseURL:    server.URL,
		httpClient: server.Client(),
		limiter:    getGlobalLimiter(),
		vulnCache:  make(map[string]*VulnEntry),
	}

	resp, err := client.QueryBatch(context.Background(), []string{"pkg:npm/test@1.0.0"})
	if err != nil {
		t.Fatalf("QueryBatch() returned error: %v", err)
	}

	if len(resp.Results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(resp.Results))
	}
	if len(resp.Results[0].Vulns) != 1 {
		t.Fatalf("expected 1 vuln, got %d", len(resp.Results[0].Vulns))
	}
	if resp.Results[0].Vulns[0].ID != "CVE-2024-1234" {
		t.Errorf("expected CVE-2024-1234, got %s", resp.Results[0].Vulns[0].ID)
	}
}

func TestQueryBatch_ServerError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error": "internal server error"}`))
	}))
	defer server.Close()

	client := &Client{
		baseURL:    server.URL,
		httpClient: server.Client(),
		limiter:    getGlobalLimiter(),
		vulnCache:  make(map[string]*VulnEntry),
	}

	_, err := client.QueryBatch(context.Background(), []string{"pkg:npm/test@1.0.0"})
	if err == nil {
		t.Error("expected error for 500 response, got nil")
	}
}

func TestQueryBatch_ContextCancelled(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Slow response that should be cancelled.
		<-r.Context().Done()
	}))
	defer server.Close()

	client := &Client{
		baseURL:    server.URL,
		httpClient: server.Client(),
		limiter:    getGlobalLimiter(),
		vulnCache:  make(map[string]*VulnEntry),
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately.

	_, err := client.QueryBatch(ctx, []string{"pkg:npm/test@1.0.0"})
	if err == nil {
		t.Error("expected error for cancelled context")
	}
}

func TestQueryBatch_NoVulns(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"results": [{"vulns": []}]}`))
	}))
	defer server.Close()

	client := &Client{
		baseURL:    server.URL,
		httpClient: server.Client(),
		limiter:    getGlobalLimiter(),
		vulnCache:  make(map[string]*VulnEntry),
	}

	resp, err := client.QueryBatch(context.Background(), []string{"pkg:npm/safe-package@1.0.0"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(resp.Results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(resp.Results))
	}
	if len(resp.Results[0].Vulns) != 0 {
		t.Errorf("expected 0 vulns for safe package, got %d", len(resp.Results[0].Vulns))
	}
}

func TestHydrateVulns_CachesPreviousResults(t *testing.T) {
	// Track how many times each vuln ID is requested.
	fetchCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetchCount++
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{
			"id": "GHSA-test-1234",
			"summary": "Test vuln",
			"severity": [{"type": "CVSS_V3", "score": "7.5"}],
			"affected": []
		}`))
	}))
	defer server.Close()

	client := &Client{
		baseURL:    server.URL,
		httpClient: server.Client(),
		limiter:    getGlobalLimiter(),
		vulnCache:  make(map[string]*VulnEntry),
	}

	// First call: should fetch from API.
	result1, err := client.HydrateVulns(context.Background(), []string{"GHSA-test-1234"})
	if err != nil {
		t.Fatalf("HydrateVulns() first call error: %v", err)
	}
	if _, ok := result1["GHSA-test-1234"]; !ok {
		t.Fatal("expected GHSA-test-1234 in result")
	}
	if fetchCount != 1 {
		t.Errorf("expected 1 API fetch, got %d", fetchCount)
	}

	// Second call with same ID: should use cache, no new API call.
	result2, err := client.HydrateVulns(context.Background(), []string{"GHSA-test-1234"})
	if err != nil {
		t.Fatalf("HydrateVulns() second call error: %v", err)
	}
	if _, ok := result2["GHSA-test-1234"]; !ok {
		t.Fatal("expected GHSA-test-1234 in cached result")
	}
	if fetchCount != 1 {
		t.Errorf("expected still 1 API fetch (cached), got %d", fetchCount)
	}

	// Third call with duplicate IDs: should still use cache.
	result3, err := client.HydrateVulns(context.Background(), []string{"GHSA-test-1234", "GHSA-test-1234"})
	if err != nil {
		t.Fatalf("HydrateVulns() third call error: %v", err)
	}
	if len(result3) != 1 {
		t.Errorf("expected 1 unique result, got %d", len(result3))
	}
	if fetchCount != 1 {
		t.Errorf("expected still 1 API fetch (deduped+cached), got %d", fetchCount)
	}
}

func TestQueryBatch_PreservesIndexAlignmentWithEmptyPURLs(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req BatchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("failed to decode request: %v", err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		// Expect only non-empty queries to be sent to OSV API.
		if len(req.Queries) != 2 {
			t.Errorf("expected 2 queries sent to server, got %d", len(req.Queries))
		}
		if req.Queries[0].Package.PURL != "pkg:npm/vuln-pkg@1.0.0" {
			t.Errorf("expected first query to be vuln-pkg, got %s", req.Queries[0].Package.PURL)
		}
		if req.Queries[1].Package.PURL != "pkg:npm/safe-pkg@1.0.0" {
			t.Errorf("expected second query to be safe-pkg, got %s", req.Queries[1].Package.PURL)
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{
			"results": [
				{
					"vulns": [
						{"id": "CVE-2024-9999", "summary": "Vulnerability in vuln-pkg"}
					]
				},
				{
					"vulns": []
				}
			]
		}`))
	}))
	defer server.Close()

	client := &Client{
		baseURL:    server.URL,
		httpClient: server.Client(),
		limiter:    getGlobalLimiter(),
		vulnCache:  make(map[string]*VulnEntry),
	}

	purls := []string{
		"",
		"pkg:npm/vuln-pkg@1.0.0",
		"",
		"pkg:npm/safe-pkg@1.0.0",
		"",
	}

	resp, err := client.QueryBatch(context.Background(), purls)
	if err != nil {
		t.Fatalf("QueryBatch() returned unexpected error: %v", err)
	}

	if len(resp.Results) != len(purls) {
		t.Fatalf("expected %d results matching input purls length, got %d", len(purls), len(resp.Results))
	}

	// Index 0: empty PURL -> zero vulns
	if len(resp.Results[0].Vulns) != 0 {
		t.Errorf("expected 0 vulns at index 0 (empty PURL), got %d", len(resp.Results[0].Vulns))
	}

	// Index 1: vuln-pkg -> 1 vuln (CVE-2024-9999)
	if len(resp.Results[1].Vulns) != 1 || resp.Results[1].Vulns[0].ID != "CVE-2024-9999" {
		t.Errorf("expected CVE-2024-9999 at index 1, got %+v", resp.Results[1].Vulns)
	}

	// Index 2: empty PURL -> zero vulns
	if len(resp.Results[2].Vulns) != 0 {
		t.Errorf("expected 0 vulns at index 2 (empty PURL), got %d", len(resp.Results[2].Vulns))
	}

	// Index 3: safe-pkg -> zero vulns
	if len(resp.Results[3].Vulns) != 0 {
		t.Errorf("expected 0 vulns at index 3 (safe-pkg), got %d", len(resp.Results[3].Vulns))
	}

	// Index 4: empty PURL -> zero vulns
	if len(resp.Results[4].Vulns) != 0 {
		t.Errorf("expected 0 vulns at index 4 (empty PURL), got %d", len(resp.Results[4].Vulns))
	}
}

func TestQueryBatch_AllEmptyPURLs(t *testing.T) {
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := &Client{
		baseURL:    server.URL,
		httpClient: server.Client(),
		limiter:    getGlobalLimiter(),
		vulnCache:  make(map[string]*VulnEntry),
	}

	purls := []string{"", "", ""}
	resp, err := client.QueryBatch(context.Background(), purls)
	if err != nil {
		t.Fatalf("QueryBatch() returned unexpected error: %v", err)
	}
	if called {
		t.Errorf("expected no HTTP request when all PURLs are empty")
	}
	if len(resp.Results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(resp.Results))
	}
	for i, r := range resp.Results {
		if len(r.Vulns) != 0 {
			t.Errorf("expected 0 vulns at index %d, got %d", i, len(r.Vulns))
		}
	}
}

func TestQueryBatch_ChunksLargeBatches(t *testing.T) {
	var chunkSizes []int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req BatchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("failed to decode request: %v", err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		chunkSizes = append(chunkSizes, len(req.Queries))

		results := make([]QueryResult, len(req.Queries))
		for i, q := range req.Queries {
			results[i] = QueryResult{
				Vulns: []VulnEntry{{ID: "VULN-" + q.Package.PURL}},
			}
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if err := json.NewEncoder(w).Encode(BatchResponse{Results: results}); err != nil {
			t.Errorf("failed to encode response: %v", err)
		}
	}))
	defer server.Close()

	client := &Client{
		baseURL:    server.URL,
		httpClient: server.Client(),
		limiter:    newTokenBucket(1000, 1000),
		vulnCache:  make(map[string]*VulnEntry),
	}

	const totalNonEmpty = 2005
	purls := make([]string, 0, totalNonEmpty+5)
	for i := 0; i < totalNonEmpty; i++ {
		if i == 0 || i == 500 || i == 1000 || i == 2000 {
			purls = append(purls, "")
		}
		purls = append(purls, fmt.Sprintf("pkg:npm/pkg-%04d@1.0.0", i))
	}
	purls = append(purls, "")

	resp, err := client.QueryBatch(context.Background(), purls)
	if err != nil {
		t.Fatalf("QueryBatch() returned unexpected error: %v", err)
	}

	wantChunks := []int{1000, 1000, 5}
	if len(chunkSizes) != len(wantChunks) {
		t.Fatalf("expected %d chunk requests, got %d (%v)", len(wantChunks), len(chunkSizes), chunkSizes)
	}
	for i, want := range wantChunks {
		if chunkSizes[i] != want {
			t.Errorf("chunk %d size = %d, want %d", i, chunkSizes[i], want)
		}
	}

	if len(resp.Results) != len(purls) {
		t.Fatalf("expected %d results, got %d", len(purls), len(resp.Results))
	}
	for i, purl := range purls {
		if purl == "" {
			if len(resp.Results[i].Vulns) != 0 {
				t.Errorf("index %d (empty PURL): expected 0 vulns, got %d", i, len(resp.Results[i].Vulns))
			}
			continue
		}
		wantID := "VULN-" + purl
		if len(resp.Results[i].Vulns) != 1 || resp.Results[i].Vulns[0].ID != wantID {
			t.Errorf("index %d (%s): got %+v, want [%s]", i, purl, resp.Results[i].Vulns, wantID)
		}
	}
}
