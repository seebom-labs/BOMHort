package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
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

func TestGetVulnerability_DropsBinaryList(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{
			"id": "UBUNTU-CVE-2023-4911",
			"affected": [{
				"package": {"ecosystem": "Ubuntu:22.04:LTS", "name": "glibc"},
				"ecosystem_specific": {"status": "affected", "binaries": [{"binary_name": "libc6", "binary_version": "2.35-0ubuntu3.4"}]}
			}, {
				"package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "glibc"}
			}]
		}`))
	}))
	defer server.Close()
	client := &Client{baseURL: server.URL, httpClient: server.Client(), limiter: getGlobalLimiter(), vulnCache: make(map[string]*VulnEntry)}

	entry, err := client.GetVulnerability(context.Background(), "UBUNTU-CVE-2023-4911")
	if err != nil {
		t.Fatalf("GetVulnerability() error: %v", err)
	}
	spec := entry.Affected[0].EcosystemSpecific
	if _, ok := spec["binaries"]; ok {
		t.Error("binaries should be dropped")
	}
	if spec["status"] != "affected" {
		t.Errorf("status = %v, want affected", spec["status"])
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
			name:          "Ubuntu with distro ubuntu-22.04.3",
			purl:          "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.15?distro=ubuntu-22.04.3",
			wantEcosystem: "Ubuntu:22.04",
			wantName:      "openssl",
			wantVersion:   "3.0.2-0ubuntu1.15",
		},
		{
			name:          "Ubuntu with codename jammy",
			purl:          "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.15?distro=jammy",
			wantEcosystem: "Ubuntu:22.04",
			wantName:      "openssl",
			wantVersion:   "3.0.2-0ubuntu1.15",
		},
		{
			name:          "Ubuntu binary package uses the source name",
			purl:          "pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1.2?arch=arm64&distro=ubuntu-22.04&upstream=openssl",
			wantEcosystem: "Ubuntu:22.04",
			wantName:      "openssl",
			wantVersion:   "3.0.2-0ubuntu1.2",
		},
		{
			name:          "Ubuntu source version from the upstream qualifier",
			purl:          "pkg:deb/ubuntu/bsdutils@1%3A2.37.2-4ubuntu3?distro=ubuntu-22.04&upstream=util-linux%402.37.2-4ubuntu3",
			wantEcosystem: "Ubuntu:22.04",
			wantName:      "util-linux",
			wantVersion:   "2.37.2-4ubuntu3",
		},
		{
			name:          "Ubuntu Trivy epoch qualifier",
			purl:          "pkg:deb/ubuntu/passwd@4.8.1-2ubuntu2?distro=ubuntu-22.04&epoch=1",
			wantEcosystem: "Ubuntu:22.04",
			wantName:      "passwd",
			wantVersion:   "1:4.8.1-2ubuntu2",
		},
		{
			name:          "Ubuntu interim release",
			purl:          "pkg:deb/ubuntu/libssl3t64@3.5.3-1ubuntu2?distro=ubuntu-25.10&upstream=openssl",
			wantEcosystem: "Ubuntu:25.10",
			wantName:      "openssl",
			wantVersion:   "3.5.3-1ubuntu2",
		},
		{
			name:     "Ubuntu kernel package keeps the PURL",
			purl:     "pkg:deb/ubuntu/linux-libc-dev@6.8.0-90.91?distro=ubuntu-24.04&upstream=linux",
			wantPURL: "pkg:deb/ubuntu/linux-libc-dev@6.8.0-90.91?distro=ubuntu-24.04&upstream=linux",
		},
		{
			name:     "Ubuntu cloud kernel package keeps the PURL",
			purl:     "pkg:deb/ubuntu/linux-modules-6.8.0-1008-aws@6.8.0-1008.8?distro=ubuntu-24.04&upstream=linux-aws",
			wantPURL: "pkg:deb/ubuntu/linux-modules-6.8.0-1008-aws@6.8.0-1008.8?distro=ubuntu-24.04&upstream=linux-aws",
		},
		{
			name:     "Ubuntu without a release keeps the PURL",
			purl:     "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.15?distro=ubuntu",
			wantPURL: "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.15?distro=ubuntu",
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

// page is one fake OSV answer: the package a page token belongs to, the ids
// on that page and the token for the next one.
type page struct {
	purl string
	ids  []string
	next string
}

// pagingServer answers first queries from first[purl] and paged queries from
// pages[token], and fails the test when a token is not sent with the same
// query its purl translates to. It counts requests in *calls.
func pagingServer(t *testing.T, first map[string]page, pages map[string]page, calls *int) *Client {
	t.Helper()
	firstByQuery := map[BatchQuery]page{}
	for purl, p := range first {
		firstByQuery[PURLToQuery(purl)] = p
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*calls++
		var req BatchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode request: %v", err)
			return
		}
		var resp BatchResponse
		for _, q := range req.Queries {
			token := q.PageToken
			q.PageToken = ""
			p := firstByQuery[q]
			if token != "" {
				var ok bool
				if p, ok = pages[token]; !ok || PURLToQuery(p.purl) != q {
					t.Errorf("token %q sent with %+v", token, q)
				}
			}
			qr := QueryResult{NextPageToken: p.next}
			for _, id := range p.ids {
				qr.Vulns = append(qr.Vulns, VulnEntry{ID: id})
			}
			resp.Results = append(resp.Results, qr)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(server.Close)
	return &Client{
		baseURL:    server.URL,
		httpClient: server.Client(),
		limiter:    getGlobalLimiter(),
		vulnCache:  make(map[string]*VulnEntry),
	}
}

func ids(r QueryResult) []string {
	var out []string
	for _, v := range r.Vulns {
		out = append(out, v.ID)
	}
	return out
}

func TestQueryBatch_FollowsNextPageToken(t *testing.T) {
	// OSV caps each query at 1000 vulns and returns next_page_token for the
	// rest. Two queries are cut short, at different positions and for a
	// different number of pages; each page must be sent with its own
	// package and land on its own query, in order.
	const kernel, thunderbird = "pkg:rpm/redhat/kernel@4.18.0-80.el8", "pkg:deb/ubuntu/thunderbird@91.8.0"
	first := map[string]page{
		kernel:               {ids: []string{"K1"}, next: "k2"},
		"pkg:npm/test@1.0.0": {ids: []string{"B"}},
		thunderbird:          {ids: []string{"T1"}, next: "t2"},
	}
	pages := map[string]page{
		"k2": {purl: kernel, ids: []string{"K2"}},
		"t2": {purl: thunderbird, ids: []string{"T2"}, next: "t3"},
		"t3": {purl: thunderbird, ids: []string{"T3"}},
	}
	var calls int
	client := pagingServer(t, first, pages, &calls)

	resp, err := client.QueryBatch(context.Background(), []string{kernel, "", "pkg:npm/test@1.0.0", thunderbird})
	if err != nil {
		t.Fatalf("QueryBatch() returned error: %v", err)
	}
	if calls != 3 {
		t.Errorf("expected 3 requests, got %d", calls)
	}
	want := [][]string{{"K1", "K2"}, nil, {"B"}, {"T1", "T2", "T3"}}
	for i, w := range want {
		if got := ids(resp.Results[i]); !slices.Equal(got, w) {
			t.Errorf("result %d: got %v, want %v", i, got, w)
		}
	}
}

func TestQueryBatch_FailedPageKeepsBatch(t *testing.T) {
	// A page request that fails must not throw away the batch: every query
	// keeps what its first page returned.
	var calls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls > 1 {
			http.Error(w, "upstream", http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results": [
			{"vulns": [{"id": "A"}], "next_page_token": "t1"},
			{"vulns": [{"id": "B"}]}
		]}`))
	}))
	defer server.Close()
	client := &Client{
		baseURL:    server.URL,
		httpClient: server.Client(),
		limiter:    getGlobalLimiter(),
		vulnCache:  make(map[string]*VulnEntry),
	}

	resp, err := client.QueryBatch(context.Background(), []string{"pkg:deb/debian/linux@4.19.67-2", "pkg:npm/test@1.0.0"})
	if err != nil {
		t.Fatalf("QueryBatch() returned error: %v", err)
	}
	if got := ids(resp.Results[0]); !slices.Equal(got, []string{"A"}) {
		t.Errorf("paged query: got %v, want [A]", got)
	}
	if got := ids(resp.Results[1]); !slices.Equal(got, []string{"B"}) {
		t.Errorf("unpaged query: got %v, want [B]", got)
	}
}

func TestQueryBatch_StopsAtMaxVulnsPerQuery(t *testing.T) {
	// A kernel-class package has tens of thousands of records. Paging stops
	// once a query holds maxVulnsPerQuery, and the overflow is cut off.
	const linux = "pkg:deb/ubuntu/linux@5.15.0-25.25"
	block := func(prefix string) []string {
		out := make([]string, 1000)
		for i := range out {
			out[i] = fmt.Sprintf("%s-%d", prefix, i)
		}
		return out
	}
	first := map[string]page{linux: {ids: block("p1"), next: "p2"}}
	pages := map[string]page{
		"p2": {purl: linux, ids: block("p2"), next: "p3"},
		"p3": {purl: linux, ids: block("p3"), next: "p4"},
	}
	var calls int
	client := pagingServer(t, first, pages, &calls)

	resp, err := client.QueryBatch(context.Background(), []string{linux})
	if err != nil {
		t.Fatalf("QueryBatch() returned error: %v", err)
	}
	if want := 1 + (maxVulnsPerQuery-1)/1000; calls != want {
		t.Errorf("expected %d requests, got %d", want, calls)
	}
	if got := len(resp.Results[0].Vulns); got != maxVulnsPerQuery {
		t.Errorf("kept %d records, want %d", got, maxVulnsPerQuery)
	}
	if resp.Results[0].NextPageToken != "" {
		t.Errorf("next page token left set: %q", resp.Results[0].NextPageToken)
	}
}

func TestQueryBatch_StopsAfterMaxPages(t *testing.T) {
	// A server that keeps returning tokens, even with empty pages, is cut
	// off after maxPages extra requests.
	const pkg = "pkg:npm/test@1.0.0"
	first := map[string]page{pkg: {ids: []string{"A"}, next: "again"}}
	pages := map[string]page{"again": {purl: pkg, next: "again"}}
	var calls int
	client := pagingServer(t, first, pages, &calls)

	resp, err := client.QueryBatch(context.Background(), []string{pkg})
	if err != nil {
		t.Fatalf("QueryBatch() returned error: %v", err)
	}
	if calls != 1+maxPages {
		t.Errorf("expected %d requests, got %d", 1+maxPages, calls)
	}
	if got := ids(resp.Results[0]); !slices.Equal(got, []string{"A"}) {
		t.Errorf("got %v, want [A]", got)
	}
}

// A versionless PURL is not sent: osv.dev would answer it with every advisory
// the package ever had. It gets an empty result at its own index.
func TestQueryBatch_SkipsVersionlessPURLs(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req BatchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if len(req.Queries) != 1 || req.Queries[0].Package.PURL != "pkg:npm/lodash@4.17.20" {
			t.Errorf("queries sent = %+v, want only pkg:npm/lodash@4.17.20", req.Queries)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-35jh-r3h4-6jhm"}]}]}`))
	}))
	defer server.Close()

	client := &Client{
		baseURL:    server.URL,
		httpClient: server.Client(),
		limiter:    getGlobalLimiter(),
		vulnCache:  make(map[string]*VulnEntry),
	}
	purls := []string{
		"pkg:pypi/jinja2",
		"pkg:npm/lodash@4.17.20",
		"pkg:npm/next@",
		"pkg:npm/@babel/core",
	}
	resp, err := client.QueryBatch(context.Background(), purls)
	if err != nil {
		t.Fatalf("QueryBatch() error = %v", err)
	}
	if len(resp.Results) != len(purls) {
		t.Fatalf("got %d results, want %d", len(resp.Results), len(purls))
	}
	for i, r := range resp.Results {
		want := 0
		if i == 1 {
			want = 1
		}
		if len(r.Vulns) != want {
			t.Errorf("result %d (%s): %d vulns, want %d", i, purls[i], len(r.Vulns), want)
		}
	}
}
