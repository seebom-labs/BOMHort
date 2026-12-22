package osvsnapshot

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	json "github.com/goccy/go-json"

	"github.com/seebom-labs/bomhort/backend/internal/advisory"
	"github.com/seebom-labs/bomhort/backend/internal/osv"
)

// ---------------------------------------------------------------- fixtures

func debianRecord(id, fixedVersion string) osv.VulnEntry {
	return osv.VulnEntry{ID: id, Modified: "2026-01-01T00:00:00Z", Affected: []osv.Affected{{
		Package: osv.AffectedPackage{Ecosystem: "Debian:12", Name: "openssl", PURL: "pkg:deb/debian/openssl?arch=source&distro=bookworm"},
		Ranges:  []osv.Range{{Type: "ECOSYSTEM", Events: []osv.Event{{Introduced: "0"}, {Fixed: fixedVersion}}}},
	}}}
}

func npmRecord(id, fixedVersion string) osv.VulnEntry {
	return osv.VulnEntry{ID: id, Affected: []osv.Affected{{
		Package: osv.AffectedPackage{Ecosystem: "npm", Name: "lodash", PURL: "pkg:npm/lodash"},
		Ranges:  []osv.Range{{Type: "SEMVER", Events: []osv.Event{{Introduced: "0"}, {Fixed: fixedVersion}}}},
	}}}
}

func exportZip(t *testing.T, records ...osv.VulnEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, r := range records {
		w, err := zw.Create(r.ID + ".json")
		if err != nil {
			t.Fatal(err)
		}
		if err := json.NewEncoder(w).Encode(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func rawZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// exportServer serves exports the way osv.dev's bucket does, with ETags.
type exportServer struct {
	*httptest.Server
	mu       sync.Mutex
	files    map[string][]byte // "Debian/all.zip" → content
	etags    map[string]string
	requests map[string]int
	notMod   int
	handler  func(w http.ResponseWriter, r *http.Request) bool // optional override
}

func newExportServer(t *testing.T) *exportServer {
	t.Helper()
	s := &exportServer{files: map[string][]byte{}, etags: map[string]string{}, requests: map[string]int{}}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		p := strings.TrimPrefix(r.URL.Path, "/")
		s.requests[p]++
		if s.handler != nil && s.handler(w, r) {
			return
		}
		data, ok := s.files[p]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if etag := s.etags[p]; etag != "" {
			if r.Header.Get("If-None-Match") == etag {
				s.notMod++
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", etag)
		}
		_, _ = w.Write(data)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *exportServer) set(path string, data []byte, etag string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files[path], s.etags[path] = data, etag
}

func (s *exportServer) options(dir string, ecosystems ...string) Options {
	return Options{Dir: dir, Source: s.URL, Ecosystems: ecosystems, HTTPClient: s.Client()}
}

func mustSync(t *testing.T, o Options) Result {
	t.Helper()
	res, err := Sync(context.Background(), o)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	return res
}

func matchIDs(t *testing.T, s *Snapshot, purls ...string) []Match {
	t.Helper()
	m, err := s.Match(context.Background(), purls)
	if err != nil {
		t.Fatalf("Match: %v", err)
	}
	return m
}

const (
	vulnerableDeb = "pkg:deb/debian/libssl3@3.0.11-1~deb12u1?upstream=openssl&distro=debian-12.7"
	vulnerableNPM = "pkg:npm/lodash@4.17.20"
)

// ---------------------------------------------------------------- tests

func TestSyncActivatesValidatedSnapshot(t *testing.T) {
	srv := newExportServer(t)
	withdrawn := npmRecord("GHSA-gone", "9.9.9")
	withdrawn.Withdrawn = "2026-02-01T00:00:00Z"
	srv.set("Debian/all.zip", exportZip(t, debianRecord("DEBIAN-CVE-1", "3.0.11-1~deb12u2"), debianRecord("DEBIAN-CVE-2", "3.0.10-1")), `"d1"`)
	srv.set("npm/all.zip", exportZip(t, npmRecord("GHSA-1", "4.17.21"), withdrawn), `"n1"`)
	dir := t.TempDir()

	res := mustSync(t, srv.options(dir, "npm", "Debian"))
	if res.Outcome != OutcomeUpdated {
		t.Fatalf("outcome = %s, want updated", res.Outcome)
	}
	if got := res.Manifest.Ecosystems(); !reflect.DeepEqual(got, []string{"Debian", "npm"}) {
		t.Fatalf("ecosystems = %v", got)
	}
	npm, _ := res.Manifest.file("npm")
	if npm.Records != 2 || npm.Withdrawn != 1 || npm.ETag != `"n1"` {
		t.Fatalf("npm file = %+v", npm)
	}

	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got := matchIDs(t, s, vulnerableDeb, vulnerableNPM, "pkg:npm/lodash@4.17.21")
	want := []Match{
		{Ecosystem: "Debian", IDs: []string{"DEBIAN-CVE-1"}},
		{Ecosystem: "npm", IDs: []string{"GHSA-1"}},
		{Ecosystem: "npm"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Match = %+v, want %+v", got, want)
	}

	hydrated, err := s.HydrateVulns(context.Background(), []string{"GHSA-1", "GHSA-gone", "CVE-NOT-HERE"})
	if err != nil {
		t.Fatal(err)
	}
	if len(hydrated) != 1 || hydrated["GHSA-1"] == nil || len(hydrated["GHSA-1"].Affected) != 1 {
		t.Fatalf("HydrateVulns = %v", hydrated)
	}

	st, err := readSyncStatus(dir)
	if err != nil {
		t.Fatal(err)
	}
	if st.LastResult != OutcomeUpdated || st.LastSuccessAt.IsZero() || st.LastUpdatedAt.IsZero() || st.LastError != "" {
		t.Fatalf("status = %+v", st)
	}
}

func TestSyncUnchangedExportIsNotStale(t *testing.T) {
	srv := newExportServer(t)
	srv.set("npm/all.zip", exportZip(t, npmRecord("GHSA-1", "4.17.21")), `"n1"`)
	dir := t.TempDir()

	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	o := srv.options(dir, "npm")
	o.Now = func() time.Time { return t0 }
	first := mustSync(t, o)

	o.Now = func() time.Time { return t0.Add(24 * time.Hour) }
	second := mustSync(t, o)
	if second.Outcome != OutcomeUnchanged || second.Manifest.ID != first.Manifest.ID {
		t.Fatalf("second sync = %s/%s, want unchanged/%s", second.Outcome, second.Manifest.ID, first.Manifest.ID)
	}
	if srv.notMod != 1 {
		t.Fatalf("expected a conditional request answered 304, got %d", srv.notMod)
	}
	st, _ := readSyncStatus(dir)
	if !st.LastSuccessAt.Equal(t0.Add(24*time.Hour)) || !st.LastUpdatedAt.Equal(t0) || st.LastResult != OutcomeUnchanged {
		t.Fatalf("status = %+v: an unchanged check must count as a success", st)
	}

	// Without ETags the content decides.
	srv.set("npm/all.zip", exportZip(t, npmRecord("GHSA-1", "4.17.21")), "")
	if third := mustSync(t, o); third.Outcome != OutcomeUnchanged {
		t.Fatalf("same bytes without an ETag: outcome %s", third.Outcome)
	}
}

func TestSyncFailureKeepsActiveSnapshot(t *testing.T) {
	bigRecord := npmRecord("GHSA-big", "1.0.0")
	bigRecord.Summary = strings.Repeat("x", 4096)

	cases := []struct {
		name    string
		prepare func(t *testing.T, srv *exportServer, o *Options)
		wantErr string
	}{
		{
			name: "download larger than the limit",
			prepare: func(t *testing.T, srv *exportServer, o *Options) {
				srv.set("npm/all.zip", exportZip(t, npmRecord("GHSA-2", "5.0.0"), bigRecord), "")
				o.MaxDownloadBytes = 600
			},
			wantErr: "download limit",
		},
		{
			name: "uncompressed records larger than the limit",
			prepare: func(t *testing.T, srv *exportServer, o *Options) {
				srv.set("npm/all.zip", exportZip(t, npmRecord("GHSA-2", "5.0.0"), bigRecord), "")
				o.MaxUncompressedBytes = 2048
			},
			wantErr: "uncompressed size limit",
		},
		{
			name: "interrupted download",
			prepare: func(t *testing.T, srv *exportServer, o *Options) {
				srv.handler = func(w http.ResponseWriter, r *http.Request) bool {
					w.Header().Set("Content-Length", "100000")
					_, _ = w.Write([]byte("PK\x03\x04 truncated"))
					return true
				}
			},
			wantErr: "unexpected EOF",
		},
		{
			name: "not a zip archive",
			prepare: func(t *testing.T, srv *exportServer, o *Options) {
				srv.set("npm/all.zip", []byte("<html>error page</html>"), "")
			},
			wantErr: "not a valid zip archive",
		},
		{
			name: "malformed advisory JSON",
			prepare: func(t *testing.T, srv *exportServer, o *Options) {
				srv.set("npm/all.zip", rawZip(t, map[string]string{"GHSA-3.json": `{"id": "GHSA-3", "affected": [`}), "")
			},
			wantErr: "invalid OSV record",
		},
		{
			name: "record without an id",
			prepare: func(t *testing.T, srv *exportServer, o *Options) {
				srv.set("npm/all.zip", rawZip(t, map[string]string{"x.json": `{"summary": "no id"}`}), "")
			},
			wantErr: "without an id",
		},
		{
			name: "redirect to plain http",
			prepare: func(t *testing.T, srv *exportServer, o *Options) {
				plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = w.Write(exportZip(t, npmRecord("GHSA-evil", "9.9.9")))
				}))
				t.Cleanup(plain.Close)
				srv.handler = func(w http.ResponseWriter, r *http.Request) bool {
					http.Redirect(w, r, plain.URL+r.URL.Path, http.StatusFound)
					return true
				}
			},
			wantErr: "non-https",
		},
		{
			name: "ecosystem the source does not have",
			prepare: func(t *testing.T, srv *exportServer, o *Options) {
				o.Ecosystems = []string{"npm", "NoSuchEcosystem"}
			},
			wantErr: "ecosystem NoSuchEcosystem: the source has no such export",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := newExportServer(t)
			srv.set("npm/all.zip", exportZip(t, npmRecord("GHSA-1", "4.17.21")), "")
			dir := t.TempDir()
			o := srv.options(dir, "npm")
			good := mustSync(t, o)
			before, _ := readSyncStatus(dir)

			c.prepare(t, srv, &o)
			_, err := Sync(context.Background(), o)
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Fatalf("Sync error = %v, want it to mention %q", err, c.wantErr)
			}

			m, err := ActiveManifest(dir)
			if err != nil || m == nil || m.ID != good.Manifest.ID {
				t.Fatalf("active snapshot after a failed sync = %v, %v; want %s", m, err, good.Manifest.ID)
			}
			s, err := Open(dir)
			if err != nil {
				t.Fatalf("Open after failed sync: %v", err)
			}
			defer s.Close()
			if got := matchIDs(t, s, vulnerableNPM); len(got[0].IDs) != 1 {
				t.Fatalf("previous snapshot no longer answers: %+v", got)
			}
			st, _ := readSyncStatus(dir)
			if st.LastResult != OutcomeFailed || st.LastError == "" || !st.LastSuccessAt.Equal(before.LastSuccessAt) {
				t.Fatalf("status = %+v", st)
			}
			if entries, _ := os.ReadDir(filepath.Join(dir, stagingDir)); len(entries) != 0 {
				t.Fatalf("staging not cleaned up: %v", entries)
			}
		})
	}
}

func TestOpenRejectsTamperedSnapshot(t *testing.T) {
	srv := newExportServer(t)
	srv.set("npm/all.zip", exportZip(t, npmRecord("GHSA-1", "4.17.21")), "")
	dir := t.TempDir()
	res := mustSync(t, srv.options(dir, "npm"))

	path := filepath.Join(snapshotPath(dir, res.Manifest.ID), fileName("npm"))
	if err := os.WriteFile(path, exportZip(t, npmRecord("GHSA-1", "1.0.0")), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Open of a tampered snapshot = %v, want ErrUnavailable", err)
	}
}

func TestOpenWithoutSnapshot(t *testing.T) {
	if _, err := Open(t.TempDir()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Open = %v, want ErrUnavailable", err)
	}
}

func TestRunningScanKeepsItsSnapshot(t *testing.T) {
	srv := newExportServer(t)
	srv.set("npm/all.zip", exportZip(t, npmRecord("GHSA-1", "4.17.21")), "")
	dir := t.TempDir()
	mustSync(t, srv.options(dir, "npm"))
	p := NewProvider(dir, nil)
	defer p.Close()

	old, err := p.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	// A new export arrives while the scan is running.
	srv.set("npm/all.zip", exportZip(t, npmRecord("GHSA-1", "4.17.21"), npmRecord("GHSA-2", "5.0.0")), "")
	if res := mustSync(t, srv.options(dir, "npm")); res.Outcome != OutcomeUpdated {
		t.Fatalf("outcome = %s", res.Outcome)
	}

	resp, err := old.QueryBatch(context.Background(), []string{vulnerableNPM})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(resp.Results[0].Vulns); n != 1 {
		t.Fatalf("running scan sees %d advisories, want the 1 of its own snapshot", n)
	}

	next, err := p.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	resp, err = next.QueryBatch(context.Background(), []string{vulnerableNPM})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(resp.Results[0].Vulns); n != 2 {
		t.Fatalf("next scan sees %d advisories, want 2", n)
	}
	if next.Snapshot().ID == old.Snapshot().ID {
		t.Fatal("next scan runs on the old snapshot")
	}

	// The old snapshot stays readable until its scan ends.
	if _, err := old.HydrateVulns(context.Background(), []string{"GHSA-1"}); err != nil {
		t.Fatalf("old snapshot closed under a running scan: %v", err)
	}
	old.Close()
}

func TestCoverageReportsWhatWasNotEvaluated(t *testing.T) {
	srv := newExportServer(t)
	srv.set("Debian/all.zip", exportZip(t, debianRecord("DEBIAN-CVE-1", "3.0.11-1~deb12u2")), "")
	srv.set("Packagist/all.zip", exportZip(t, osv.VulnEntry{ID: "GHSA-p", Affected: []osv.Affected{{
		Package: osv.AffectedPackage{Ecosystem: "Packagist", Name: "symfony/http-kernel"},
		Ranges:  []osv.Range{{Type: "ECOSYSTEM", Events: []osv.Event{{Introduced: "5.0.0"}, {Fixed: "5.4.21"}}}},
	}}}), "")
	dir := t.TempDir()
	mustSync(t, srv.options(dir, "Debian", "Packagist"))
	p := NewProvider(dir, nil)
	defer p.Close()
	scan, err := p.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer scan.Close()

	purls := []string{
		vulnerableDeb, // evaluated, affected
		"pkg:deb/debian/zlib1g@1.2.13?distro=debian-12", // evaluated, no records
		"pkg:deb/debian/bash@5.2.15-2",                  // no distro qualifier
		"pkg:deb/debian/bash@5.2.15-2?distro=debian-14", // release the snapshot has no records for
		"pkg:generic/postgresql@16.16",                  // no ecosystem
		"pkg:rpm/redhat/openssl@3.0.7?distro=rhel-9.4",  // red hat
		"pkg:npm/lodash@4.17.20",                        // npm not in the snapshot
		"pkg:composer/symfony/http-kernel@5.4.20",       // ECOSYSTEM range, no comparator
	}
	if _, err := scan.QueryBatch(context.Background(), purls); err != nil {
		t.Fatal(err)
	}
	got := scan.Coverage()
	want := Coverage{
		Checked:    8,
		Incomplete: 6,
		Reasons: map[string]int{
			advisory.ReasonMissingRelease:       2,
			advisory.ReasonUnsupportedEcosystem: 1,
			advisory.ReasonUnsupportedIdentity:  1,
			ReasonNotInSnapshot:                 1,
			advisory.ReasonUnsupportedRange:     1,
		},
		MissingEcosystems: []string{"npm"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("coverage = %+v, want %+v", got, want)
	}
	if got.Complete() {
		t.Fatal("incomplete coverage reported as complete")
	}
}

func TestGlobalExportCoversEveryEcosystem(t *testing.T) {
	srv := newExportServer(t)
	srv.set("all.zip", exportZip(t, npmRecord("GHSA-1", "4.17.21"), debianRecord("DEBIAN-CVE-1", "3.0.11-1~deb12u2")), "")
	dir := t.TempDir()
	res := mustSync(t, srv.options(dir, GlobalExport))
	if !res.Manifest.Global {
		t.Fatal("manifest not marked global")
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got := matchIDs(t, s, vulnerableNPM, vulnerableDeb, "pkg:cargo/serde@1.0.0")
	if len(got[0].IDs) != 1 || len(got[1].IDs) != 1 || got[2].Incomplete != "" {
		t.Fatalf("Match = %+v", got)
	}

	if _, err := Sync(context.Background(), srv.options(dir, GlobalExport, "npm")); err == nil {
		t.Fatal("global export combined with an ecosystem was accepted")
	}
}

func TestSyncFromProvisionedDirectory(t *testing.T) {
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "Rocky Linux"), 0o755); err != nil {
		t.Fatal(err)
	}
	rec := osv.VulnEntry{ID: "RLSA-1", Affected: []osv.Affected{{
		Package: osv.AffectedPackage{Ecosystem: "Rocky Linux:9", Name: "ghostscript", PURL: "pkg:rpm/rocky-linux/ghostscript?distro=rocky-linux-9&epoch=0"},
		Ranges:  []osv.Range{{Type: "ECOSYSTEM", Events: []osv.Event{{Introduced: "0"}, {Fixed: "0:9.54.0-20.el9_9.1"}}}},
	}}}
	if err := os.WriteFile(filepath.Join(src, "Rocky Linux", "all.zip"), exportZip(t, rec), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	o := Options{Dir: dir, Source: "file://" + src, Ecosystems: []string{"Rocky Linux"}}
	if res := mustSync(t, o); res.Outcome != OutcomeUpdated || res.Manifest.Source != "file://"+src {
		t.Fatalf("result = %+v", res)
	}
	if res := mustSync(t, o); res.Outcome != OutcomeUnchanged {
		t.Fatalf("second sync of the same file: %s", res.Outcome)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got := matchIDs(t, s, "pkg:rpm/rocky/ghostscript@9.54.0-19.el9?distro=rocky-9.6"); len(got[0].IDs) != 1 {
		t.Fatalf("Match = %+v", got)
	}

	o.Ecosystems = []string{"Rocky Linux", "AlmaLinux"}
	if _, err := Sync(context.Background(), o); err == nil || !strings.Contains(err.Error(), "AlmaLinux") {
		t.Fatalf("missing provisioned export: %v", err)
	}
}

func TestSourceValidation(t *testing.T) {
	for _, raw := range []string{"http://osv.example/", "s3://bucket/osv", "ftp://x", "https://"} {
		if _, err := parseSource(raw); err == nil {
			t.Errorf("parseSource(%q) accepted", raw)
		}
	}
	s, err := parseSource("https://user:secret@mirror.example/osv?token=x")
	if err != nil {
		t.Fatal(err)
	}
	if got := s.redacted(); strings.Contains(got, "secret") || strings.Contains(got, "token") {
		t.Fatalf("redacted source leaks credentials: %s", got)
	}
}

func TestEmptySnapshotCoversNothing(t *testing.T) {
	dir := t.TempDir()
	res := mustSync(t, Options{Dir: dir, Source: "file://" + t.TempDir()})
	if res.Outcome != OutcomeUpdated || len(res.Manifest.Files) != 0 {
		t.Fatalf("result = %+v", res)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got := matchIDs(t, s, vulnerableNPM); got[0].Incomplete != ReasonNotInSnapshot {
		t.Fatalf("Match = %+v", got)
	}
}

func TestRequiredEcosystems(t *testing.T) {
	got := RequiredEcosystems([]string{
		vulnerableDeb, vulnerableNPM, "pkg:npm/express@4.0.0",
		"pkg:generic/x@1", "pkg:rpm/redhat/bash@5?distro=rhel-9", "pkg:apk/alpine/musl@1.2.4-r2?distro=alpine-3.19.1",
		"pkg:deb/debian/bash@5.2", // no distro qualifier, still Debian
	})
	if want := []string{"Alpine", "Debian", "npm"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("RequiredEcosystems = %v, want %v", got, want)
	}
}

// The refresher's upstream alias backfill (#882) fetches records one by one.
// In local mode the scan answers it from the snapshot, with osv.ErrNotFound
// for an id the snapshot has no record for, like osv.dev's 404.
func TestScanGetVulnerability(t *testing.T) {
	srv := newExportServer(t)
	rec := debianRecord("DEBIAN-CVE-2023-4911", "3.0.11-1~deb12u2")
	rec.Upstream = []string{"CVE-2023-4911"}
	srv.set("Debian/all.zip", exportZip(t, rec), "")
	dir := t.TempDir()
	mustSync(t, srv.options(dir, "Debian"))
	p := NewProvider(dir, nil)
	defer p.Close()
	scan, err := p.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer scan.Close()

	got, err := scan.GetVulnerability(context.Background(), "DEBIAN-CVE-2023-4911")
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != "DEBIAN-CVE-2023-4911" || !reflect.DeepEqual(got.Upstream, []string{"CVE-2023-4911"}) {
		t.Fatalf("GetVulnerability = %+v, want the record with its upstream id", got)
	}
	if _, err := scan.GetVulnerability(context.Background(), "DSA-0000-1"); !errors.Is(err, osv.ErrNotFound) {
		t.Fatalf("GetVulnerability(unknown) error = %v, want osv.ErrNotFound", err)
	}
}
