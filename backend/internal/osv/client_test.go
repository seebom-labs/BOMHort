package osv

import (
	"context"
	"encoding/json"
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

func TestPURLToQuery(t *testing.T) {
	tests := []struct {
		name          string
		purl          string
		wantEcosystem string
		wantName      string
		wantVersion   string
		wantPURL      string
	}{
		{
			name:          "Debian with distro debian-12.7",
			purl:          "pkg:deb/debian/openssl@3.0.11-1~deb12u1?arch=amd64&distro=debian-12.7",
			wantEcosystem: "Debian:12",
			wantName:      "openssl",
			wantVersion:   "3.0.11-1~deb12u1",
		},
		{
			name:          "Debian with codename bookworm",
			purl:          "pkg:deb/debian/openssl@3.0.11-1~deb12u1?distro=bookworm",
			wantEcosystem: "Debian:12",
			wantName:      "openssl",
			wantVersion:   "3.0.11-1~deb12u1",
		},
		{
			name:          "Debian binary package uses the source name",
			purl:          "pkg:deb/debian/libssl3@3.0.11-1~deb12u1?arch=amd64&distro=debian-12.7&upstream=openssl",
			wantEcosystem: "Debian:12",
			wantName:      "openssl",
			wantVersion:   "3.0.11-1~deb12u1",
		},
		{
			name:          "Debian source version from the upstream qualifier",
			purl:          "pkg:deb/debian/libblkid1@2.38.1-5%2Bb1?distro=debian-12&upstream=util-linux%402.38.1-5%2Bdeb12u3",
			wantEcosystem: "Debian:12",
			wantName:      "util-linux",
			wantVersion:   "2.38.1-5+deb12u3",
		},
		{
			name:          "Debian Trivy epoch qualifier",
			purl:          "pkg:deb/debian/libcap2@2.66-4%2Bdeb12u3%2Bb1?distro=debian-12&epoch=1",
			wantEcosystem: "Debian:12",
			wantName:      "libcap2",
			wantVersion:   "1:2.66-4+deb12u3+b1",
		},
		{
			name:          "Debian git with epoch qualifier",
			purl:          "pkg:deb/debian/git@2.39.2-1.1?distro=debian-12.7&epoch=1",
			wantEcosystem: "Debian:12",
			wantName:      "git",
			wantVersion:   "1:2.39.2-1.1",
		},
		{
			name:          "Alpine binary package uses the origin name",
			purl:          "pkg:apk/alpine/libcrypto3@3.1.4-r0?distro=alpine-3.19.1&upstream=openssl",
			wantEcosystem: "Alpine:v3.19",
			wantName:      "openssl",
			wantVersion:   "3.1.4-r0",
		},
		{
			name:          "Red Hat version carries the epoch",
			purl:          "pkg:rpm/redhat/openssl-libs@3.0.7-16.el9_2?distro=rhel-9.2&epoch=1",
			wantEcosystem: "Red Hat",
			wantName:      "openssl-libs",
			wantVersion:   "1:3.0.7-16.el9_2",
		},
		{
			name:     "Debian without a usable release keeps the PURL",
			purl:     "pkg:deb/debian/openssl@3.0.11-1~deb12u1?distro=sid",
			wantPURL: "pkg:deb/debian/openssl@3.0.11-1~deb12u1?distro=sid",
		},
		{
			name:          "Alpine with distro alpine-3.19.1",
			purl:          "pkg:apk/alpine/openssl@3.1.4-r0?arch=x86_64&distro=alpine-3.19.1",
			wantEcosystem: "Alpine:v3.19",
			wantName:      "openssl",
			wantVersion:   "3.1.4-r0",
		},
		{
			name:          "Alpine with distro 3.20.0",
			purl:          "pkg:apk/alpine/curl@8.7.1-r0?distro=3.20.0",
			wantEcosystem: "Alpine:v3.20",
			wantName:      "curl",
			wantVersion:   "8.7.1-r0",
		},
		{
			name:          "AlmaLinux 9",
			purl:          "pkg:rpm/almalinux/openssl@3.0.7-27.el9_2?distro=almalinux-9.2",
			wantEcosystem: "AlmaLinux:9",
			wantName:      "openssl",
			wantVersion:   "3.0.7-27.el9_2",
		},
		{
			name:          "Rocky Linux 9",
			purl:          "pkg:rpm/rocky-linux/openssl@3.0.7-27.el9_2?distro=rocky-9.2",
			wantEcosystem: "Rocky Linux:9",
			wantName:      "openssl",
			wantVersion:   "3.0.7-27.el9_2",
		},
		{
			name:          "Red Hat RHEL 9",
			purl:          "pkg:rpm/redhat/openssl-libs@3.5.9-1.el9_9?distro=rhel-9.9",
			wantEcosystem: "Red Hat",
			wantName:      "openssl-libs",
			wantVersion:   "3.5.9-1.el9_9",
		},
		{
			name:          "CentOS 7",
			purl:          "pkg:rpm/centos/curl@7.29.0-59.el7?distro=centos-7",
			wantEcosystem: "Red Hat",
			wantName:      "curl",
			wantVersion:   "7.29.0-59.el7",
		},
		{
			name:     "Ubuntu preserves PURL",
			purl:     "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.15?distro=ubuntu-22.04",
			wantPURL: "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.15?distro=ubuntu-22.04",
		},
		{
			name:     "NPM preserves PURL",
			purl:     "pkg:npm/lodash@4.17.15",
			wantPURL: "pkg:npm/lodash@4.17.15",
		},
		{
			name:     "Invalid PURL preserves string",
			purl:     "not-a-purl",
			wantPURL: "not-a-purl",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			q := PURLToQuery(tt.purl)
			if tt.wantPURL != "" {
				if q.Package.PURL != tt.wantPURL {
					t.Errorf("q.Package.PURL = %q, want %q", q.Package.PURL, tt.wantPURL)
				}
				return
			}
			if q.Package.Ecosystem != tt.wantEcosystem {
				t.Errorf("q.Package.Ecosystem = %q, want %q", q.Package.Ecosystem, tt.wantEcosystem)
			}
			if q.Package.Name != tt.wantName {
				t.Errorf("q.Package.Name = %q, want %q", q.Package.Name, tt.wantName)
			}
			if q.Version != tt.wantVersion {
				t.Errorf("q.Version = %q, want %q", q.Version, tt.wantVersion)
			}
		})
	}
}

func TestQueryBatch_SendsTranslatedOSQueries(t *testing.T) {
	var captured BatchRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&captured); err != nil {
			t.Fatalf("decode BatchRequest: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"CVE-1"}]},{"vulns":[]},{"vulns":[{"id":"RHSA-1"}]},{"vulns":[]}]}`))
	}))
	defer server.Close()

	client := &Client{
		baseURL:    server.URL,
		httpClient: server.Client(),
		limiter:    getGlobalLimiter(),
		vulnCache:  make(map[string]*VulnEntry),
	}
	purls := []string{
		"pkg:deb/debian/libssl3@3.0.11-1~deb12u1?distro=debian-12.7&upstream=openssl",
		"pkg:deb/debian/libcap2@2.66-4+deb12u3+b1?distro=debian-12&epoch=1",
		"pkg:rpm/rhel/expat@2.5.0-1.el9?distro=rhel-9.2",
		"pkg:npm/lodash@4.17.21",
	}
	if _, err := client.QueryBatch(context.Background(), purls); err != nil {
		t.Fatalf("QueryBatch: %v", err)
	}
	if len(captured.Queries) != 4 {
		t.Fatalf("sent %d queries, want 4", len(captured.Queries))
	}
	if q := captured.Queries[0]; q.Package.PURL != "" || q.Package.Ecosystem != "Debian:12" || q.Package.Name != "openssl" || q.Version != "3.0.11-1~deb12u1" {
		t.Errorf("Debian query = %+v", q)
	}
	if q := captured.Queries[1]; q.Package.PURL != "" || q.Package.Ecosystem != "Debian:12" || q.Package.Name != "libcap2" || q.Version != "1:2.66-4+deb12u3+b1" {
		t.Errorf("Debian epoch query = %+v", q)
	}
	if q := captured.Queries[2]; q.Package.PURL != "" || q.Package.Ecosystem != "Red Hat" || q.Package.Name != "expat" || q.Version != "2.5.0-1.el9" {
		t.Errorf("RHEL query = %+v", q)
	}
	if q := captured.Queries[3]; q.Package.PURL != "pkg:npm/lodash@4.17.21" || q.Package.Ecosystem != "" {
		t.Errorf("NPM query = %+v, want raw PURL", q)
	}
}


func TestQueryBatch_NextPageToken(t *testing.T) {
	var requests [][]map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Queries []map[string]any
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("bad request body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		requests = append(requests, body.Queries)
		w.Header().Set("Content-Type", "application/json")
		if len(requests) == 1 {
			_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"CVE-1"}],"next_page_token":"tok1"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"CVE-2"}]}]}`))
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
	if len(resp.Results[0].Vulns) != 2 {
		t.Fatalf("expected 2 vulns (both pages), got %d", len(resp.Results[0].Vulns))
	}
	if resp.Results[0].Vulns[0].ID != "CVE-1" || resp.Results[0].Vulns[1].ID != "CVE-2" {
		t.Errorf("unexpected vuln ids: %s, %s", resp.Results[0].Vulns[0].ID, resp.Results[0].Vulns[1].ID)
	}
	if len(requests) != 2 {
		t.Fatalf("expected 2 requests (initial + page_token follow-up), got %d", len(requests))
	}
	if _, ok := requests[1][0]["page_token"].(string); !ok || requests[1][0]["page_token"] != "tok1" {
		t.Errorf("expected page_token tok1 on the follow-up request, got %v", requests[1][0]["page_token"])
	}
}

func TestQueryBatch_NextPageToken_MultipleQueries(t *testing.T) {
	var requestCount int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount++
		w.Header().Set("Content-Type", "application/json")
		if requestCount == 1 {
			_, _ = w.Write([]byte(`{"results":[
				{"vulns":[{"id":"CVE-1"}],"next_page_token":"tokA"},
				{"vulns":[{"id":"CVE-2"}]}
			]}`))
			return
		}
		_, _ = w.Write([]byte(`{"results":[
			{"vulns":[{"id":"CVE-3"}]}
		]}`))
	}))
	defer server.Close()

	client := &Client{
		baseURL:    server.URL,
		httpClient: server.Client(),
		limiter:    getGlobalLimiter(),
		vulnCache:  make(map[string]*VulnEntry),
	}

	resp, err := client.QueryBatch(context.Background(), []string{
		"pkg:npm/test1@1.0.0", "pkg:npm/test2@1.0.0",
	})
	if err != nil {
		t.Fatalf("QueryBatch() returned error: %v", err)
	}
	if len(resp.Results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(resp.Results))
	}
	if len(resp.Results[0].Vulns) != 2 || resp.Results[0].Vulns[0].ID != "CVE-1" || resp.Results[0].Vulns[1].ID != "CVE-3" {
		t.Errorf("unexpected result 0 vulns: %+v", resp.Results[0].Vulns)
	}
	if len(resp.Results[1].Vulns) != 1 || resp.Results[1].Vulns[0].ID != "CVE-2" {
		t.Errorf("unexpected result 1 vulns: %+v", resp.Results[1].Vulns)
	}
	if requestCount != 2 {
		t.Errorf("expected 2 requests, got %d", requestCount)
	}
}

