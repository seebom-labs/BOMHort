package osv

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	json "github.com/goccy/go-json"
)

// An excerpt of osv.dev's DSA-5514-1: the CVE is under upstream, there are
// no aliases (#882).
func TestVulnEntryReadsUpstream(t *testing.T) {
	raw := `{"id":"DSA-5514-1","upstream":["CVE-2023-4911","DEBIAN-CVE-2023-4911"],"modified":"2025-07-26T05:23:21Z"}`
	var e VulnEntry
	if err := json.Unmarshal([]byte(raw), &e); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(e.Upstream, []string{"CVE-2023-4911", "DEBIAN-CVE-2023-4911"}) || len(e.Aliases) != 0 {
		t.Fatalf("upstream = %v, aliases = %v", e.Upstream, e.Aliases)
	}
}

// A stored record always carries the upstream key, even when empty: the
// cve-refresher tells records stored before upstream was read by its absence.
func TestVulnEntryAlwaysWritesUpstream(t *testing.T) {
	raw, err := json.Marshal(VulnEntry{ID: "GHSA-xxxx-yyyy-zzzz"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"upstream":`) {
		t.Fatalf("marshalled record has no upstream key: %s", raw)
	}
}

// The upstream alias backfill counts an id osv.dev has no record for as
// answered, so a 404 is told apart from a failed request (#882).
func TestGetVulnerability_NotFoundIsErrNotFound(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/vulns/GONE-1" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer server.Close()
	client := &Client{baseURL: server.URL, httpClient: server.Client(), limiter: getGlobalLimiter(), vulnCache: make(map[string]*VulnEntry)}

	if _, err := client.GetVulnerability(context.Background(), "GONE-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("404: err = %v, want ErrNotFound", err)
	}
	if _, err := client.GetVulnerability(context.Background(), "BAD-1"); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("400: err = %v, want another error", err)
	}
}
