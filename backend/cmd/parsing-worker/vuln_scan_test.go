package main

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/advisory"
	"github.com/seebom-labs/bomhort/backend/internal/depgraph"
	"github.com/seebom-labs/bomhort/backend/internal/osv"
	"github.com/seebom-labs/bomhort/backend/internal/privatevuln"
	"github.com/seebom-labs/bomhort/backend/internal/sbom"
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

func TestScanVulnerabilitiesFoldsOSVAliases(t *testing.T) {
	const purl = "pkg:pypi/starlette@0.52.1"
	src := fakeOSV{
		byPURL: map[string][]string{purl: {"PYSEC-2026-161", "GHSA-86qp-5c8j-p5mr"}},
		full: map[string]*osv.VulnEntry{
			"GHSA-86qp-5c8j-p5mr": {ID: "GHSA-86qp-5c8j-p5mr", Aliases: []string{"CVE-2026-48710"}},
			"PYSEC-2026-161":      {ID: "PYSEC-2026-161", Aliases: []string{"GHSA-86qp-5c8j-p5mr"}},
		},
	}
	for _, matcher := range []*advisory.Matcher{
		nil,
		advisory.NewMatcher([]advisory.Source{{Name: "empty"}}, feedStore{}),
	} {
		got, err := scanVulnerabilities(context.Background(), src, matcher, []string{purl}, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0].Entry.ID != "GHSA-86qp-5c8j-p5mr" ||
			!slices.Equal(got[0].Entry.Aliases, []string{"CVE-2026-48710", "PYSEC-2026-161"}) {
			t.Fatalf("findings = %+v", got)
		}
	}
}

func (s feedStore) LookupAdvisoryRecords(context.Context, []string, []string) ([]advisory.StoredRecord, error) {
	return s.recs, nil
}

func TestScanVulnerabilitiesWithoutFeeds(t *testing.T) {
	src := fakeOSV{
		byPURL: map[string][]string{"pkg:npm/a@1": {"GHSA-1", "GHSA-lost"}},
		full:   map[string]*osv.VulnEntry{"GHSA-1": {ID: "GHSA-1"}},
	}
	got, err := scanVulnerabilities(context.Background(), src, nil, []string{"pkg:npm/a@1", "pkg:npm/b@1"}, false)
	if err != nil {
		t.Fatal(err)
	}
	// The un-hydrated id is skipped, not stubbed.
	if len(got) != 1 || got[0].Entry.ID != "GHSA-1" || got[0].Source != advisory.OSVSource {
		t.Fatalf("findings = %+v", got)
	}
}

func TestCryptoGraphVulnerabilityDepth(t *testing.T) {
	raw := `{"bomFormat":"CycloneDX","specVersion":"1.6",
			"metadata":{"component":{"type":"application","bom-ref":"root","name":"app"}},
			"components":[
				{"type":"cryptographic-asset","bom-ref":"crypto","name":"RSA","purl":"pkg:generic/crypto@1","cryptoProperties":{"assetType":"algorithm"}},
				{"type":"library","bom-ref":"lib","name":"lib","purl":"pkg:generic/lib@1"},
				{"type":"library","bom-ref":"nested","name":"nested","purl":"pkg:generic/nested@1"}],
			"dependencies":[{"ref":"root","dependsOn":["crypto"]},{"ref":"crypto","dependsOn":["lib"]},{"ref":"lib","dependsOn":["nested"]}]}`
	parsed, err := sbom.Parse(strings.NewReader(raw), "app.json", "")
	if err != nil {
		t.Fatal(err)
	}
	src := fakeOSV{
		byPURL: map[string][]string{"pkg:generic/crypto@1": {"GHSA-crypto"}, "pkg:generic/lib@1": {"GHSA-lib"}, "pkg:generic/nested@1": {"GHSA-nested"}},
		full:   map[string]*osv.VulnEntry{"GHSA-crypto": {ID: "GHSA-crypto"}, "GHSA-lib": {ID: "GHSA-lib"}, "GHSA-nested": {ID: "GHSA-nested"}},
	}
	findings, err := evaluateWorkerVulnerabilities(context.Background(), false, src, nil, nil, parsed.Packages.PackagePURLs, false)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]uint16{"pkg:generic/lib@1": 2, "pkg:generic/nested@1": 3}
	if len(findings) != len(want) {
		t.Fatalf("findings = %+v, want only software findings", findings)
	}
	for _, finding := range findings {
		v := finding.Vulnerability(parsed.SBOM.SBOMID, "app.json",
			depgraph.MinDepthForPURL(parsed.Packages.PackagePURLs, parsed.Packages.PackageDepths, finding.PURL))
		if depth, ok := want[finding.PURL]; !ok || v.DependencyDepth != depth || depgraph.Scope(v.DependencyDepth) != depgraph.ScopeTransitive {
			t.Errorf("finding %s: depth %d, want transitive depth %d", finding.PURL, v.DependencyDepth, depth)
		}
	}
}

func TestCryptoServiceAndAmbiguousVulnerabilityScopes(t *testing.T) {
	raw := `{"bomFormat":"CycloneDX","specVersion":"1.6",
		"metadata":{"component":{"type":"application","bom-ref":"root","name":"app"}},
		"services":[{"bom-ref":"service"}],
		"components":[{"type":"cryptographic-asset","bom-ref":"crypto","name":"RSA","cryptoProperties":{"assetType":"algorithm"}},
			{"type":"cryptographic-asset","bom-ref":"ambiguous","name":"SHA","cryptoProperties":{"assetType":"algorithm"}},
			{"type":"library","bom-ref":"ambiguous","name":"ambiguous","purl":"pkg:generic/ambiguous@1"},
			{"type":"library","bom-ref":"lib","name":"lib","purl":"pkg:generic/lib@1"}],
		"dependencies":[{"ref":"root","dependsOn":["service","ambiguous"]},
			{"ref":"service","dependsOn":["crypto"]},{"ref":"crypto","dependsOn":["lib"]}]}`
	parsed, err := sbom.Parse(strings.NewReader(raw), "app.json", "")
	if err != nil {
		t.Fatal(err)
	}
	src := fakeOSV{
		byPURL: map[string][]string{"pkg:generic/ambiguous@1": {"GHSA-a"}, "pkg:generic/lib@1": {"GHSA-b"}},
		full:   map[string]*osv.VulnEntry{"GHSA-a": {ID: "GHSA-a"}, "GHSA-b": {ID: "GHSA-b"}},
	}
	findings, err := evaluateWorkerVulnerabilities(context.Background(), false, src, nil, nil, parsed.Packages.PackagePURLs, false)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]uint16{"pkg:generic/ambiguous@1": depgraph.Unknown, "pkg:generic/lib@1": 3}
	if len(findings) != len(want) {
		t.Fatalf("findings = %+v", findings)
	}
	for _, finding := range findings {
		v := finding.Vulnerability(parsed.SBOM.SBOMID, "app.json",
			depgraph.MinDepthForPURL(parsed.Packages.PackagePURLs, parsed.Packages.PackageDepths, finding.PURL))
		if depth, ok := want[finding.PURL]; !ok || v.DependencyDepth != depth || depgraph.Scope(v.DependencyDepth) != depgraph.Scope(depth) {
			t.Errorf("finding %s: depth %d, want %d", finding.PURL, v.DependencyDepth, depth)
		}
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
	got, err := scanVulnerabilities(context.Background(), src, m, []string{fixed, old}, false)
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

	got, err := collectVulnerabilityFindings(context.Background(), true, failOnCallOSV{t}, nil, pvtIdx, []string{"pkg:npm/internal-lib@1.2.3", "pkg:npm/other@1.0.0"}, false)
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
		false,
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
	findings, err := evaluateWorkerVulnerabilities(context.Background(), true, fakeOSV{}, nil, privateVulns, purls, false)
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
	findingsNoPvt, err := evaluateWorkerVulnerabilities(context.Background(), true, fakeOSV{}, nil, nil, purls, false)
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
	got, err := scanVulnerabilities(context.Background(), src, nil, input, false)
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
	got, err := scanVulnerabilities(context.Background(), src, nil, []string{rhel9PURL}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Entry.ID != "RHSA-2026:9999" {
		t.Fatalf("got findings = %+v, want only RHSA-2026:9999", got)
	}
}
