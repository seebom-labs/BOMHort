package main

import (
	"context"
	"net/http"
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

type strictFakeOSV struct {
	sent      [][]string
	reject400 map[string]bool
	byPURL    map[string][]string
	full      map[string]*osv.VulnEntry
}

func (f *strictFakeOSV) QueryBatch(_ context.Context, purls []string) (*osv.BatchResponse, error) {
	f.sent = append(f.sent, append([]string(nil), purls...))
	for _, p := range purls {
		if f.reject400[p] {
			return nil, &osv.APIError{StatusCode: http.StatusBadRequest, Body: `{"code":3,"message":"invalid purl"}`}
		}
	}
	resp := &osv.BatchResponse{Results: make([]osv.QueryResult, len(purls))}
	for i, p := range purls {
		for _, id := range f.byPURL[p] {
			resp.Results[i].Vulns = append(resp.Results[i].Vulns, osv.VulnEntry{ID: id})
		}
	}
	return resp, nil
}

func (f *strictFakeOSV) HydrateVulns(_ context.Context, ids []string) (map[string]*osv.VulnEntry, error) {
	out := map[string]*osv.VulnEntry{}
	for _, id := range ids {
		if e, ok := f.full[id]; ok {
			out[id] = e
		}
	}
	return out, nil
}

func TestScanVulnerabilities_SkipsMalformedAndSplitsOn400(t *testing.T) {
	lodash := "pkg:npm/lodash@4.17.20"
	serverBad := "pkg:npm/server-400@1.0.0"
	input := []string{
		lodash,
		"cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*",
		"pkg:npm/@1.0.0",
		"pkg:npm/x@1?1bad=v",
		serverBad,
	}
	src := &strictFakeOSV{
		reject400: map[string]bool{serverBad: true},
		byPURL:    map[string][]string{lodash: {"GHSA-35jh-r3h4-6jhm"}},
		full:      map[string]*osv.VulnEntry{"GHSA-35jh-r3h4-6jhm": {ID: "GHSA-35jh-r3h4-6jhm"}},
	}

	got, err := scanVulnerabilities(context.Background(), src, nil, input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 1 || got[0].PURL != lodash || got[0].Entry.ID != "GHSA-35jh-r3h4-6jhm" {
		t.Fatalf("findings = %+v, want GHSA-35jh-r3h4-6jhm for %s", got, lodash)
	}
	for _, batch := range src.sent {
		for _, p := range batch {
			if p == "cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*" || p == "pkg:npm/@1.0.0" || p == "pkg:npm/x@1?1bad=v" {
				t.Errorf("malformed PURL %q should have been skipped before querying", p)
			}
		}
	}
}
