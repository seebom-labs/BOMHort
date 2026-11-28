package main

import (
	"context"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/advisory"
	"github.com/seebom-labs/bomhort/backend/internal/osv"
	"github.com/seebom-labs/bomhort/backend/internal/privatevuln"
)

type fakeOSV struct {
	byPURL map[string][]string
	full   map[string]*osv.VulnEntry
}

func (f fakeOSV) QueryBatch(_ context.Context, purls []string) (*osv.BatchResponse, error) {
	resp := &osv.BatchResponse{Results: make([]osv.QueryResult, len(purls))}
	for i, p := range purls {
		for _, id := range f.byPURL[p] {
			resp.Results[i].Vulns = append(resp.Results[i].Vulns, osv.VulnEntry{ID: id})
		}
	}
	return resp, nil
}

func (f fakeOSV) HydrateVulns(_ context.Context, ids []string) (map[string]*osv.VulnEntry, error) {
	out := map[string]*osv.VulnEntry{}
	for _, id := range ids {
		if e, ok := f.full[id]; ok {
			out[id] = e
		}
	}
	return out, nil
}

type feedStore struct{ recs []advisory.StoredRecord }

func (s feedStore) LookupAdvisoryRecords(context.Context, []string, []string) ([]advisory.StoredRecord, error) {
	return s.recs, nil
}

func TestScanVulnerabilitiesWithoutFeeds(t *testing.T) {
	src := fakeOSV{
		byPURL: map[string][]string{"pkg:npm/a@1": {"GHSA-1", "GHSA-lost"}},
		full:   map[string]*osv.VulnEntry{"GHSA-1": {ID: "GHSA-1"}},
	}
	got, err := scanVulnerabilities(context.Background(), src, nil, []string{"pkg:npm/a@1", "pkg:npm/b@1"})
	if err != nil {
		t.Fatal(err)
	}
	// The un-hydrated id is skipped, not stubbed.
	if len(got) != 1 || got[0].Entry.ID != "GHSA-1" || got[0].Source != advisory.OSVSource {
		t.Fatalf("findings = %+v", got)
	}
}

// End to end through the worker's scan: an apk package whose distro feed
// has the backported fix produces no finding, although osv.dev matches the
// upstream range; a package one revision older keeps it.
func TestScanVulnerabilitiesBackport(t *testing.T) {
	fixed, old := "pkg:apk/wolfi/openssl@3.1.4-r2", "pkg:apk/wolfi/openssl@3.1.4-r1"
	src := fakeOSV{
		byPURL: map[string][]string{fixed: {"GHSA-up"}, old: {"GHSA-up"}},
		full:   map[string]*osv.VulnEntry{"GHSA-up": {ID: "GHSA-up", Aliases: []string{"CVE-2026-0001"}}},
	}
	rec := osv.VulnEntry{ID: "CGA-1", Related: []string{"CVE-2026-0001"}, Affected: []osv.Affected{{
		Package: osv.AffectedPackage{Ecosystem: "Wolfi", Name: "openssl", PURL: "pkg:apk/wolfi/openssl"},
		Ranges:  []osv.Range{{Type: "ECOSYSTEM", Events: []osv.Event{{Introduced: "0"}, {Fixed: "3.1.4-r2"}}}},
	}}}
	m := advisory.NewMatcher(
		[]advisory.Source{{Name: "wolfi", Index: "https://feed.example/all.json", Prefixes: []string{"pkg:apk/wolfi"}}},
		feedStore{recs: []advisory.StoredRecord{{Source: "wolfi", Record: rec}}},
	)
	got, err := scanVulnerabilities(context.Background(), src, m, []string{fixed, old})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].PURL != old || got[0].Source != "wolfi" || got[0].Status != advisory.StatusAffected {
		t.Fatalf("findings = %+v", got)
	}
}

type failOnCallOSV struct{ t *testing.T }

func (f failOnCallOSV) QueryBatch(context.Context, []string) (*osv.BatchResponse, error) {
	f.t.Fatal("QueryBatch must not be called when SkipOSV=true")
	return nil, nil
}

func (f failOnCallOSV) HydrateVulns(context.Context, []string) (map[string]*osv.VulnEntry, error) {
	f.t.Fatal("HydrateVulns must not be called when SkipOSV=true")
	return nil, nil
}

func TestCollectVulnerabilityFindings_SkipOSVStillMatchesPrivate(t *testing.T) {
	doc := `[
		{
			"id": "BOMHORT-2024-007",
			"summary": "Private finding active under SKIP_OSV",
			"affected": [
				{
					"package": {"name": "internal-lib", "ecosystem": "npm", "purl": "pkg:npm/internal-lib"},
					"versions": ["1.2.3"]
				}
			]
		}
	]`
	pvtIdx, err := privatevuln.Parse([]byte(doc), "test.json")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	got, err := collectVulnerabilityFindings(context.Background(), true, failOnCallOSV{t}, nil, pvtIdx, []string{"pkg:npm/internal-lib@1.2.3", "pkg:npm/other@1.0.0"})
	if err != nil {
		t.Fatalf("collectVulnerabilityFindings: %v", err)
	}
	if len(got) != 1 || got[0].Entry.ID != "BOMHORT-2024-007" || got[0].Source != "private" || got[0].PURL != "pkg:npm/internal-lib@1.2.3" {
		t.Fatalf("findings = %+v", got)
	}
}

func TestCollectJobFindings_SkipOSVStillMatchesPrivate(t *testing.T) {
	doc := `[{
		"id": "ACME-2026-001",
		"summary": "Private advisory",
		"affected": [{
			"package": {"ecosystem": "npm", "name": "express"},
			"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "4.19.0"}]}]
		}]
	}]`
	idx, err := privatevuln.Parse([]byte(doc), "private.json")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	got, err := collectVulnerabilityFindings(
		context.Background(),
		true,
		fakeOSV{byPURL: map[string][]string{"pkg:npm/express@4.18.2": {"GHSA-public"}}},
		nil,
		idx,
		[]string{"pkg:npm/express@4.18.2"},
	)
	if err != nil {
		t.Fatalf("collectVulnerabilityFindings: %v", err)
	}
	if len(got) != 1 || got[0].Entry.ID != "ACME-2026-001" || got[0].Source != "private" {
		t.Fatalf("findings = %+v, want ACME-2026-001 (private) even with SkipOSV=true", got)
	}
}

func TestEvaluateWorkerVulnerabilities_PassesPrivateIndex(t *testing.T) {
	doc := `[{
		"id": "ACME-2026-WORKER",
		"summary": "Private worker test",
		"affected": [{
			"package": {"ecosystem": "npm", "name": "worker-lib"},
			"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]
		}]
	}]`
	idx, err := privatevuln.Parse([]byte(doc), "test.json")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	called := false
	privateVulns := func() *privatevuln.Index {
		called = true
		return idx
	}

	purls := []string{"pkg:npm/worker-lib@1.0.0"}
	findings, err := evaluateWorkerVulnerabilities(context.Background(), true, fakeOSV{}, nil, privateVulns, purls)
	if err != nil {
		t.Fatalf("evaluateWorkerVulnerabilities: %v", err)
	}
	if !called {
		t.Fatal("privateVulns provider was not invoked")
	}
	if len(findings) != 1 || findings[0].Entry.ID != "ACME-2026-WORKER" || findings[0].Source != "private" {
		t.Fatalf("findings = %+v, want ACME-2026-WORKER", findings)
	}

	// When privateVulns is nil, no private findings are gathered
	findingsNoPvt, err := evaluateWorkerVulnerabilities(context.Background(), true, fakeOSV{}, nil, nil, purls)
	if err != nil {
		t.Fatalf("evaluateWorkerVulnerabilities nil: %v", err)
	}
	if len(findingsNoPvt) != 0 {
		t.Fatalf("expected 0 findings when privateVulns is nil, got %d", len(findingsNoPvt))
	}
}

func TestScanVulnerabilitiesPreservesIndexWithEmptyPURLs(t *testing.T) {
	src := fakeOSV{
		byPURL: map[string][]string{
			"pkg:npm/vuln@1.0.0": {"GHSA-test-vuln"},
		},
		full: map[string]*osv.VulnEntry{
			"GHSA-test-vuln": {ID: "GHSA-test-vuln"},
		},
	}
	input := []string{"", "pkg:npm/vuln@1.0.0", "", "pkg:npm/clean@1.0.0"}
	got, err := scanVulnerabilities(context.Background(), src, nil, input)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(got))
	}
	if got[0].PURL != "pkg:npm/vuln@1.0.0" {
		t.Errorf("expected finding attributed to pkg:npm/vuln@1.0.0, got %s", got[0].PURL)
	}
	if got[0].Entry.ID != "GHSA-test-vuln" {
		t.Errorf("expected GHSA-test-vuln, got %s", got[0].Entry.ID)
	}
}

func TestScanVulnerabilities_OSPackagesReleaseFiltering(t *testing.T) {
	rhel9PURL := "pkg:rpm/redhat/openssl-libs@3.5.9-1.el9_9?distro=rhel-9.9&epoch=1"
	rhsa8 := &osv.VulnEntry{
		ID: "RHSA-2020:5588",
		Affected: []osv.Affected{{
			Package: osv.AffectedPackage{Ecosystem: "Red Hat:rhel_e4s:8.0::baseos", Name: "openssl-libs"},
			Ranges:  []osv.Range{{Type: "ECOSYSTEM", Events: []osv.Event{{Introduced: "0"}, {Fixed: "1:1.1.1-9.el8_0"}}}},
		}},
	}
	rhsa9 := &osv.VulnEntry{
		ID: "RHSA-2026:9999",
		Affected: []osv.Affected{{
			Package: osv.AffectedPackage{Ecosystem: "Red Hat:enterprise_linux:9::baseos", Name: "openssl-libs"},
			Ranges:  []osv.Range{{Type: "ECOSYSTEM", Events: []osv.Event{{Introduced: "0"}, {Fixed: "1:3.5.10-1.el9_9"}}}},
		}},
	}

	src := fakeOSV{
		byPURL: map[string][]string{rhel9PURL: {"RHSA-2020:5588", "RHSA-2026:9999"}},
		full:   map[string]*osv.VulnEntry{"RHSA-2020:5588": rhsa8, "RHSA-2026:9999": rhsa9},
	}

	// Without feeds: OSV hits for other releases should be filtered out.
	got, err := scanVulnerabilities(context.Background(), src, nil, []string{rhel9PURL})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Entry.ID != "RHSA-2026:9999" {
		t.Fatalf("got findings = %+v, want only RHSA-2026:9999", got)
	}
}
