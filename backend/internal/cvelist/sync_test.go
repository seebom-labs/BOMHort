package cvelist

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type memStore struct {
	mu      sync.Mutex
	records map[string]Record
	batches int
}

func newMemStore() *memStore {
	return &memStore{records: make(map[string]Record)}
}

func (m *memStore) CVERecordStats(_ context.Context) (Stats, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var s Stats
	s.Count = uint64(len(m.records))
	for _, r := range m.records {
		if r.Modified.After(s.MaxModified) {
			s.MaxModified = r.Modified
		}
	}
	return s, nil
}

func (m *memStore) InsertCVERecords(_ context.Context, records []Record) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.batches++
	for _, r := range records {
		if prev, ok := m.records[r.CVEID]; ok && prev.Modified.After(r.Modified) {
			continue
		}
		m.records[r.CVEID] = r
	}
	return nil
}

func toFileURL(path string) string {
	p := filepath.ToSlash(path)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return (&url.URL{Scheme: "file", Path: p}).String()
}

func sampleCVEJSON(cveID, modified, exp, purl string) []byte {
	return []byte(fmt.Sprintf(`{
		"dataType": "CVE_RECORD",
		"dataVersion": "5.2",
		"cveMetadata": {"cveId": %q, "state": "PUBLISHED", "dateUpdated": %q},
		"containers": {
			"cna": {
				"affected": [{"packageURL": %q}],
				"metrics": [{"cvssV3_1": {"version": "3.1", "baseScore": 7.5, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}}]
			},
			"adp": [{
				"providerMetadata": {"orgId": "134c704f-9b21-4f2e-91b3-4a467353bcc0", "shortName": "CISA-ADP"},
				"metrics": [{
					"other": {
						"type": "ssvc",
						"content": {
							"timestamp": "2026-10-01T12:00:00Z",
							"options": [{"Exploitation": %q}, {"Automatable": "yes"}, {"Technical Impact": "total"}]
						}
					}
				}]
			}]
		}
	}`, cveID, modified, purl, exp))
}

func writeZipArchive(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestValidateSource(t *testing.T) {
	if got, err := ValidateSource(""); err != nil || got != DefaultSource {
		t.Fatalf("ValidateSource(\"\") = (%q, %v), want (%q, nil)", got, err, DefaultSource)
	}
	for _, okURL := range []string{"https://github.com/CVEProject/cvelistV5", "file:///mirror/cvelistV5"} {
		if _, err := ValidateSource(okURL); err != nil {
			t.Errorf("ValidateSource(%q) unexpected error: %v", okURL, err)
		}
	}
	for _, badURL := range []string{"http://insecure.example/cvelistV5", "ftp://example.com/a.zip"} {
		if _, err := ValidateSource(badURL); err == nil {
			t.Errorf("ValidateSource(%q) expected error for insecure/unsupported scheme", badURL)
		}
	}
}

func TestSync_FileDirectoryAndDelta(t *testing.T) {
	dir := t.TempDir()
	cve1Path := filepath.Join(dir, "cves", "2024", "45xxx", "CVE-2024-45338.json")
	cve2Path := filepath.Join(dir, "cves", "2025", "1xxx", "CVE-2025-1001.json")
	if err := os.MkdirAll(filepath.Dir(cve1Path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(cve2Path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cve1Path, sampleCVEJSON("CVE-2024-45338", "2026-10-01T10:00:00Z", "poc", "pkg:golang/golang.org/x/net"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cve2Path, sampleCVEJSON("CVE-2025-1001", "2026-10-01T11:00:00Z", "none", "pkg:npm/foo"), 0o644); err != nil {
		t.Fatal(err)
	}

	store := newMemStore()
	res, err := Sync(context.Background(), store, SyncOptions{Source: toFileURL(dir), BatchSize: 1})
	if err != nil {
		t.Fatalf("initial sync: %v", err)
	}
	if res.Mode != "full" || res.Fetched != 2 || store.batches != 2 {
		t.Fatalf("unexpected initial sync result: %+v batches=%d", res, store.batches)
	}

	// Now add an updated CVE and a deltaLog.json: second run must take delta path.
	if err := os.WriteFile(cve1Path, sampleCVEJSON("CVE-2024-45338", "2026-10-01T12:00:00Z", "active", "pkg:golang/golang.org/x/net"), 0o644); err != nil {
		t.Fatal(err)
	}
	delta := `[
		{
			"fetchTime": "2026-10-01T12:05:00Z",
			"updated": [{"cveId": "CVE-2024-45338", "dateUpdated": "2026-10-01T12:00:00Z"}]
		},
		{
			"fetchTime": "2026-10-01T08:00:00Z",
			"new": [{"cveId": "CVE-2025-1001", "dateUpdated": "2026-10-01T07:50:00Z"}]
		}
	]`
	if err := os.WriteFile(filepath.Join(dir, "cves", "deltaLog.json"), []byte(delta), 0o644); err != nil {
		t.Fatal(err)
	}

	res2, err := Sync(context.Background(), store, SyncOptions{Source: toFileURL(dir)})
	if err != nil {
		t.Fatalf("delta sync: %v", err)
	}
	if res2.Mode != "delta" || res2.Fetched != 1 {
		t.Fatalf("unexpected delta sync result: %+v", res2)
	}
	if got := store.records["CVE-2024-45338"].SSVCExploitation; got != "active" {
		t.Errorf("CVE-2024-45338 SSVCExploitation = %q, want active", got)
	}
}

func TestSync_NestedZipAndHTTPS(t *testing.T) {
	innerZip := writeZipArchive(t, map[string][]byte{
		"cves/2026/0xxx/CVE-2026-0001.json": sampleCVEJSON("CVE-2026-0001", "2026-10-01T10:00:00Z", "active", "pkg:pypi/demo"),
	})
	outerZip := writeZipArchive(t, map[string][]byte{
		"2026-10-01_all_CVEs_at_midnight.zip": innerZip,
	})

	deltaBody := `[
		{"fetchTime": "2026-10-01T12:00:00Z", "new": [{"cveId": "CVE-2026-0002", "dateUpdated": "2026-10-01T11:30:00Z"}]},
		{"fetchTime": "2026-10-01T07:00:00Z", "new": [{"cveId": "CVE-2026-0001", "dateUpdated": "2026-10-01T06:50:00Z"}]}
	]`
	cve2Body := sampleCVEJSON("CVE-2026-0002", "2026-10-01T11:30:00Z", "poc", "pkg:cargo/demo")

	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/latest":
			http.Redirect(w, r, "/releases/tag/cve_2026-10-01_0000Z", http.StatusFound)
		case "/releases/expanded_assets/cve_2026-10-01_0000Z", "/releases/tag/cve_2026-10-01_0000Z":
			fmt.Fprintf(w, `<a href="%s/releases/download/cve_2026-10-01_0000Z/2026-10-01_all_CVEs_at_midnight.zip.zip">zip</a>`, server.URL)
		case "/releases/download/cve_2026-10-01_0000Z/2026-10-01_all_CVEs_at_midnight.zip.zip":
			w.Header().Set("Content-Type", "application/zip")
			_, _ = w.Write(outerZip)
		case "/cves/deltaLog.json":
			_, _ = w.Write([]byte(deltaBody))
		case "/cves/2026/0xxx/CVE-2026-0001.json":
			_, _ = w.Write(sampleCVEJSON("CVE-2026-0001", "2026-10-01T10:00:00Z", "active", "pkg:pypi/demo"))
		case "/cves/2026/0xxx/CVE-2026-0002.json":
			_, _ = w.Write(cve2Body)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	store := newMemStore()
	// Run 1: empty store -> resolves release zip -> unpacks nested zip -> imports CVE-2026-0001
	res1, err := Sync(context.Background(), store, SyncOptions{Source: server.URL, HTTPClient: server.Client()})
	if err != nil {
		t.Fatalf("https initial sync: %v", err)
	}
	if res1.Mode != "full" || res1.Fetched != 1 {
		t.Fatalf("res1 = %+v, want full / 1", res1)
	}

	// Run 2: populated store -> fetches deltaLog.json -> fetches CVE-2026-0002
	res2, err := Sync(context.Background(), store, SyncOptions{Source: server.URL, HTTPClient: server.Client()})
	if err != nil {
		t.Fatalf("https delta sync: %v", err)
	}
	if res2.Mode != "delta" || res2.Fetched != 1 {
		t.Fatalf("res2 = %+v, want delta / 1", res2)
	}
	if got := store.records["CVE-2026-0002"].SSVCExploitation; got != "poc" {
		t.Errorf("CVE-2026-0002 SSVCExploitation = %q, want poc", got)
	}

	// Stale maxModified older than oldest block in deltaLog triggers full fallback.
	store.records["CVE-2026-0001"] = Record{CVEID: "CVE-2026-0001", Modified: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)}
	delete(store.records, "CVE-2026-0002")
	res3, err := Sync(context.Background(), store, SyncOptions{Source: server.URL, HTTPClient: server.Client()})
	if err != nil {
		t.Fatalf("stale delta fallback sync: %v", err)
	}
	if res3.Mode != "full" {
		t.Errorf("stale snapshot Mode = %q, want full", res3.Mode)
	}
}

func TestSync_RefusesHTTPRedirect(t *testing.T) {
	httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("should never reach plain http"))
	}))
	defer httpTarget.Close()

	httpsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, httpTarget.URL+"/all_CVEs.zip", http.StatusFound)
	}))
	defer httpsSrv.Close()

	_, err := Sync(context.Background(), newMemStore(), SyncOptions{
		Source:     httpsSrv.URL + "/all_CVEs.zip",
		HTTPClient: httpsSrv.Client(),
	})
	if err == nil || !strings.Contains(err.Error(), "refusing redirect") {
		t.Fatalf("expected redirect refusal error, got %v", err)
	}
}
