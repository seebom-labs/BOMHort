package main

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	json "github.com/goccy/go-json"

	"github.com/seebom-labs/bomhort/backend/internal/advisory"
	"github.com/seebom-labs/bomhort/backend/internal/config"
	"github.com/seebom-labs/bomhort/backend/internal/osv"
	"github.com/seebom-labs/bomhort/backend/internal/osvsnapshot"
)

// blockNetwork fails the test on any outbound HTTP request or dial, so a
// local evaluation that quietly asks api.osv.dev (or anything else) cannot
// pass.
func blockNetwork(t *testing.T) {
	t.Helper()
	orig := http.DefaultTransport
	http.DefaultTransport = &http.Transport{
		DialContext: func(_ context.Context, network, addr string) (net.Conn, error) {
			t.Errorf("external connection attempted during local evaluation: %s %s", network, addr)
			return nil, errors.New("network blocked by test")
		},
	}
	t.Cleanup(func() { http.DefaultTransport = orig })
}

// localSnapshot activates a snapshot made of the given exports in a new
// directory and returns it.
func localSnapshot(t *testing.T, exports map[string][]osv.VulnEntry) string {
	t.Helper()
	src := t.TempDir()
	var ecosystems []string
	for eco, records := range exports {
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
		if err := os.MkdirAll(filepath.Join(src, eco), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(src, eco, "all.zip"), buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		ecosystems = append(ecosystems, eco)
	}
	dir := t.TempDir()
	if _, err := osvsnapshot.Sync(context.Background(), osvsnapshot.Options{Dir: dir, Source: "file://" + src, Ecosystems: ecosystems}); err != nil {
		t.Fatal(err)
	}
	return dir
}

func localBackend(dir string) *vulnBackend {
	return newVulnBackend(&config.Config{OSVMode: config.OSVModeLocal, OSVSnapshotDir: dir}, nil)
}

func TestLocalScanMakesNoExternalRequest(t *testing.T) {
	dir := localSnapshot(t, map[string][]osv.VulnEntry{
		"Alpine": {{
			ID:       "ALPINE-CVE-2026-1",
			Aliases:  []string{"CVE-2026-1"},
			Severity: []osv.Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
			Affected: []osv.Affected{{
				Package: osv.AffectedPackage{Ecosystem: "Alpine:v3.19", Name: "openssl", PURL: "pkg:apk/alpine/openssl?arch=source"},
				Ranges:  []osv.Range{{Type: "ECOSYSTEM", Events: []osv.Event{{Introduced: "0"}, {Fixed: "3.1.4-r1"}}}},
			}},
		}},
	})
	blockNetwork(t)

	scan, err := localBackend(dir).begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer scan.close()
	if !scan.strict {
		t.Fatal("a local scan must be strict")
	}
	purls := []string{
		"pkg:apk/alpine/libcrypto3@3.1.4-r0?arch=x86_64&upstream=openssl&distro=alpine-3.19.1",
		"pkg:apk/alpine/libssl3@3.1.4-r1?arch=x86_64&upstream=openssl&distro=alpine-3.19.1",
		"pkg:generic/busybox@1.36.1",
	}
	findings, err := scanVulnerabilities(context.Background(), scan.src, nil, purls, scan.strict)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].PURL != purls[0] || findings[0].Entry.ID != "ALPINE-CVE-2026-1" {
		t.Fatalf("findings = %+v", findings)
	}
	// Advisory details come from the snapshot too.
	if len(findings[0].Entry.Severity) != 1 || findings[0].Entry.Aliases[0] != "CVE-2026-1" {
		t.Fatalf("finding not hydrated from the snapshot: %+v", findings[0].Entry)
	}
	cov := scan.local.Coverage()
	if cov.Checked != 3 || cov.Incomplete != 1 || cov.Reasons[advisory.ReasonUnsupportedEcosystem] != 1 {
		t.Fatalf("coverage = %+v", cov)
	}
}

func TestLocalScanWithoutSnapshotIsUnavailable(t *testing.T) {
	blockNetwork(t)
	_, err := localBackend(t.TempDir()).begin(context.Background())
	if !errors.Is(err, osvsnapshot.ErrUnavailable) {
		t.Fatalf("begin without a snapshot = %v, want ErrUnavailable", err)
	}
}

type failingSource struct {
	queryErr, hydrateErr error
}

func (f failingSource) QueryBatch(_ context.Context, purls []string) (*osv.BatchResponse, error) {
	if f.queryErr != nil {
		return nil, f.queryErr
	}
	resp := &osv.BatchResponse{Results: make([]osv.QueryResult, len(purls))}
	resp.Results[0].Vulns = []osv.VulnEntry{{ID: "GHSA-1"}}
	return resp, nil
}

func (f failingSource) HydrateVulns(context.Context, []string) (map[string]*osv.VulnEntry, error) {
	return map[string]*osv.VulnEntry{}, f.hydrateErr
}

// A strict scan never turns a failure into an empty, clean-looking result;
// the remote one keeps its log-and-continue behaviour.
func TestStrictScanFailsClosed(t *testing.T) {
	purls := []string{"pkg:npm/a@1"}
	cases := []struct {
		name string
		src  failingSource
	}{
		{"query fails", failingSource{queryErr: errors.New("corrupt archive")}},
		{"details fail", failingSource{hydrateErr: errors.New("corrupt archive")}},
		{"matched record missing", failingSource{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := scanVulnerabilities(context.Background(), c.src, nil, purls, true); err == nil {
				t.Fatal("strict scan succeeded")
			}
			got, err := scanVulnerabilities(context.Background(), c.src, nil, purls, false)
			if err != nil || len(got) != 0 {
				t.Fatalf("remote scan = %+v, %v; want no findings and no error", got, err)
			}
		})
	}
}
