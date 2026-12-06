package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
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

// pagedOSV serves /v1/querybatch from a per-PURL list of pages. A query
// without page_token gets page 0; page_token "p<N>" gets page N. Every page
// but the last carries next_page_token, like OSV past 1000 vulns (#687).
func pagedOSV(t *testing.T, pages map[string][][]string, requests *[]BatchRequest) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req BatchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		*requests = append(*requests, req)
		var resp BatchResponse
		for _, q := range req.Queries {
			n := 0
			if q.PageToken != "" {
				if _, err := fmt.Sscanf(q.PageToken, "p%d", &n); err != nil {
					t.Errorf("unexpected page_token %q", q.PageToken)
				}
			}
			var qr QueryResult
			if p := pages[q.Package.PURL]; n < len(p) {
				for _, id := range p[n] {
					qr.Vulns = append(qr.Vulns, VulnEntry{ID: id})
				}
				if n+1 < len(p) {
					qr.NextPageToken = fmt.Sprintf("p%d", n+1)
				}
			}
			resp.Results = append(resp.Results, qr)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
}

func testClient(server *httptest.Server) *Client {
	return &Client{
		baseURL:    server.URL,
		httpClient: server.Client(),
		limiter:    newTokenBucket(1000, 1000),
		vulnCache:  make(map[string]*VulnEntry),
	}
}

func vulnIDs(qr QueryResult) []string {
	ids := make([]string, len(qr.Vulns))
	for i, v := range qr.Vulns {
		ids[i] = v.ID
	}
	return ids
}

func TestQueryBatch_FollowsNextPageToken(t *testing.T) {
	const kernel = "pkg:rpm/redhat/kernel@4.18.0-80.el8"
	const small = "pkg:npm/small@1.0.0"
	pages := map[string][][]string{
		kernel: {{"CVE-1", "CVE-2"}, {"CVE-3"}, {"CVE-4"}},
		small:  {{"CVE-9"}},
	}
	var requests []BatchRequest
	server := pagedOSV(t, pages, &requests)
	defer server.Close()

	purls := []string{"", kernel, small}
	resp, err := testClient(server).QueryBatch(context.Background(), purls)
	if err != nil {
		t.Fatalf("QueryBatch() error: %v", err)
	}
	if len(resp.Results) != len(purls) {
		t.Fatalf("expected %d results, got %d", len(purls), len(resp.Results))
	}
	if got := vulnIDs(resp.Results[1]); !reflect.DeepEqual(got, []string{"CVE-1", "CVE-2", "CVE-3", "CVE-4"}) {
		t.Errorf("kernel vulns = %v, want all three pages", got)
	}
	if got := vulnIDs(resp.Results[2]); !reflect.DeepEqual(got, []string{"CVE-9"}) {
		t.Errorf("small vulns = %v, want [CVE-9]", got)
	}
	if len(resp.Results[0].Vulns) != 0 {
		t.Errorf("empty PURL got vulns: %v", vulnIDs(resp.Results[0]))
	}
	for i, r := range resp.Results {
		if r.NextPageToken != "" {
			t.Errorf("result %d still carries next_page_token %q", i, r.NextPageToken)
		}
	}

	// Page 1 sends both queries; follow-ups re-send only the paged one.
	if len(requests) != 3 {
		t.Fatalf("expected 3 requests, got %d", len(requests))
	}
	if len(requests[0].Queries) != 2 || requests[0].Queries[0].PageToken != "" {
		t.Errorf("first request = %+v, want both PURLs without page_token", requests[0].Queries)
	}
	for i, want := range []string{"p1", "p2"} {
		q := requests[i+1].Queries
		if len(q) != 1 || q[0].Package.PURL != kernel || q[0].PageToken != want {
			t.Errorf("request %d = %+v, want only %s with page_token %s", i+2, q, kernel, want)
		}
	}
}

func TestQueryBatch_StopsOnRepeatedPageToken(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(fmt.Sprintf(`{"results":[{"vulns":[{"id":"CVE-%d"}],"next_page_token":"same"}]}`, calls)))
	}))
	defer server.Close()

	resp, err := testClient(server).QueryBatch(context.Background(), []string{"pkg:npm/loop@1.0.0"})
	if err != nil {
		t.Fatalf("QueryBatch() error: %v", err)
	}
	if calls != 2 {
		t.Errorf("expected 2 requests before detecting the repeated token, got %d", calls)
	}
	if got := vulnIDs(resp.Results[0]); !reflect.DeepEqual(got, []string{"CVE-1", "CVE-2"}) {
		t.Errorf("vulns = %v, want both pages kept", got)
	}
}

func TestQueryBatch_PageErrorFailsBatch(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls > 1 {
			http.Error(w, "boom", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"CVE-1"}],"next_page_token":"p1"}]}`))
	}))
	defer server.Close()

	if _, err := testClient(server).QueryBatch(context.Background(), []string{"pkg:npm/x@1.0.0"}); err == nil {
		t.Error("expected an error when a follow-up page fails, got nil")
	}
}
