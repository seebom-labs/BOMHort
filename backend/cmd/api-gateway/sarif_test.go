package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

type fakeProjectVulnQuerier struct {
	missing bool
	items   []dto.VulnerabilityListItem
	err     error
	called  bool
}

func (f *fakeProjectVulnQuerier) ProjectExists(_ context.Context, _ string) (bool, error) {
	return !f.missing, nil
}

func (f *fakeProjectVulnQuerier) QueryProjectVulnerabilitiesWithOptions(_ context.Context, _ string, _ string, _ clickhouse.VulnListOptions) ([]dto.VulnerabilityListItem, error) {
	f.called = true
	if f.err != nil {
		return nil, f.err
	}
	return f.items, nil
}

func decodeSARIF(t *testing.T, body []byte) SARIFLog {
	t.Helper()
	var doc SARIFLog
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v\nbody: %s", err, string(body))
	}
	if doc.Version != "2.1.0" {
		t.Fatalf("SARIF version = %q, want 2.1.0", doc.Version)
	}
	if len(doc.Runs) != 1 {
		t.Fatalf("runs = %d, want 1", len(doc.Runs))
	}
	return doc
}

func TestSARIFRuleAggregationAndSecuritySeverity(t *testing.T) {
	rowA := dto.VulnerabilityListItem{
		VulnID:       "CVE-2026-1001",
		Severity:     "LOW",
		CVSSScore:    0,
		PURL:         "pkg:golang/example.com/a@v1.0.0",
		Summary:      "Buffer issue",
		SourceFile:   "services/a/go.mod",
		FixedVersion: "v1.0.1",
	}
	rowB := dto.VulnerabilityListItem{
		VulnID:       "CVE-2026-1001",
		Severity:     "CRITICAL",
		CVSSScore:    9.8,
		PURL:         "pkg:golang/example.com/b@v2.0.0",
		Summary:      "Buffer issue",
		SourceFile:   "services/b/go.mod",
		FixedVersion: "v2.0.1",
	}
	rowUnscoredCrit := dto.VulnerabilityListItem{
		VulnID:         "PRIVATE-2026-99",
		AdvisorySource: "private",
		Severity:       "CRITICAL",
		CVSSScore:      0,
		PURL:           "pkg:npm/internal@1.0.0",
		SourceFile:     "package-lock.json",
	}

	buildBytes := func(items []dto.VulnerabilityListItem) []byte {
		rec := httptest.NewRecorder()
		writeSARIF(rec, http.StatusOK, items)
		return rec.Body.Bytes()
	}

	doc1 := decodeSARIF(t, buildBytes([]dto.VulnerabilityListItem{rowA, rowB, rowUnscoredCrit}))
	doc2 := decodeSARIF(t, buildBytes([]dto.VulnerabilityListItem{rowB, rowA, rowUnscoredCrit}))

	byID1 := make(map[string]SARIFRule)
	for _, r := range doc1.Runs[0].Tool.Driver.Rules {
		byID1[r.ID] = r
	}
	byID2 := make(map[string]SARIFRule)
	for _, r := range doc2.Runs[0].Tool.Driver.Rules {
		byID2[r.ID] = r
	}

	r1 := byID1["CVE-2026-1001"]
	r2 := byID2["CVE-2026-1001"]
	if r1.Properties["security-severity"] != "9.8" || r2.Properties["security-severity"] != "9.8" {
		t.Fatalf("security-severity not deterministic max real CVSS: got %v and %v, want 9.8",
			r1.Properties["security-severity"], r2.Properties["security-severity"])
	}
	if r1.DefaultConfiguration == nil || r1.DefaultConfiguration.Level != "error" {
		t.Fatalf("defaultConfiguration.level = %+v, want error", r1.DefaultConfiguration)
	}
	if r1.FullDescription == nil || r1.FullDescription.Text == "" || r1.Help == nil || r1.Help.Text == "" {
		t.Fatalf("expected fullDescription and help on rule, got %+v", r1)
	}
	if r1.HelpURI != "https://osv.dev/vulnerability/CVE-2026-1001" {
		t.Fatalf("helpUri = %q", r1.HelpURI)
	}

	priv := byID1["PRIVATE-2026-99"]
	if _, ok := priv.Properties["security-severity"]; ok {
		t.Fatalf("unscored rule must not invent security-severity, got %v", priv.Properties["security-severity"])
	}
	if priv.HelpURI != "" {
		t.Fatalf("private advisory must not point to osv.dev, got %q", priv.HelpURI)
	}
}

func TestSARIFCleanArtifactLocationsAndUploadStability(t *testing.T) {
	cases := []struct {
		src       string
		wantURI   string
		wantAvail bool
	}{
		{"pushed/11111111-2222-3333-4444-555555555555-app.cdx.json", "app.cdx.json", true},
		{"s3://bucket/prefix/pushed/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee-app.cdx.json", "app.cdx.json", true},
		{"services/api/pom.xml", "services/api/pom.xml", true},
		{"./services\\api\\go.mod", "services/api/go.mod", true},
		{"s3://my-bucket/prod/cluster-a/nginx.spdx.json", "", false},
		{"pkg:golang/example.com/lib@v1.0.0", "", false},
		{"../../etc/passwd", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		uri, avail := cleanArtifactLocation(tc.src)
		if uri != tc.wantURI || avail != tc.wantAvail {
			t.Errorf("cleanArtifactLocation(%q) = (%q, %v), want (%q, %v)",
				tc.src, uri, avail, tc.wantURI, tc.wantAvail)
		}
	}

	// Simulate two independent CI uploads producing different random UUID prefixes.
	first := dto.VulnerabilityListItem{
		VulnID:     "CVE-2026-2001",
		Severity:   "HIGH",
		CVSSScore:  7.8,
		PURL:       "pkg:golang/example.com/mod@v1.0.0",
		SourceFile: "pushed/11111111-2222-3333-4444-555555555555-ci.cdx.json",
	}
	second := first
	second.SourceFile = "pushed/99999999-8888-7777-6666-555555555555-ci.cdx.json"

	rec1 := httptest.NewRecorder()
	writeSARIF(rec1, http.StatusOK, []dto.VulnerabilityListItem{first})
	rec2 := httptest.NewRecorder()
	writeSARIF(rec2, http.StatusOK, []dto.VulnerabilityListItem{second})

	d1 := decodeSARIF(t, rec1.Body.Bytes())
	d2 := decodeSARIF(t, rec2.Body.Bytes())
	res1 := d1.Runs[0].Results[0]
	res2 := d2.Runs[0].Results[0]
	if res1.Locations[0].PhysicalLocation.ArtifactLocation.URI != "ci.cdx.json" {
		t.Fatalf("unexpected upload location URI %q", res1.Locations[0].PhysicalLocation.ArtifactLocation.URI)
	}
	if res1.PartialFingerprints["bomhort/v1"] == "" || res1.PartialFingerprints["bomhort/v1"] != res2.PartialFingerprints["bomhort/v1"] {
		t.Fatalf("upload fingerprints not stable across scans: %q vs %q",
			res1.PartialFingerprints["bomhort/v1"], res2.PartialFingerprints["bomhort/v1"])
	}
	if res1.CorrelationGUID == "" || res1.CorrelationGUID != res2.CorrelationGUID {
		t.Fatalf("correlationGuid not stable across scans: %q vs %q", res1.CorrelationGUID, res2.CorrelationGUID)
	}

	// Verify unavailable location omits locations and records location_available=false.
	s3Row := dto.VulnerabilityListItem{
		VulnID:     "CVE-2026-2002",
		Severity:   "MEDIUM",
		PURL:       "pkg:npm/left-pad@1.0.0",
		SourceFile: "s3://corp-sboms/cluster/web.spdx.json",
	}
	rec3 := httptest.NewRecorder()
	writeSARIF(rec3, http.StatusOK, []dto.VulnerabilityListItem{s3Row})
	d3 := decodeSARIF(t, rec3.Body.Bytes())
	res3 := d3.Runs[0].Results[0]
	if len(res3.Locations) != 0 {
		t.Fatalf("expected no locations for S3 source, got %+v", res3.Locations)
	}
	if res3.Properties["location_available"] != false {
		t.Fatalf("location_available = %v, want false", res3.Properties["location_available"])
	}
	if res3.Properties["source_file"] != "s3://corp-sboms/cluster/web.spdx.json" {
		t.Fatalf("source_file property = %v", res3.Properties["source_file"])
	}
}

func TestSARIFUnknownVsCleanSBOMAndProject(t *testing.T) {
	const sbomID = "6f2b525a-fbde-5b43-aa92-ac06a3f7220d"

	sbomMux := http.NewServeMux()
	missingSBOM := &fakeSBOMVulnQuerier{missing: true}
	sbomMux.HandleFunc("GET /api/v1/sboms/{id}/vulnerabilities", sbomVulnerabilitiesHandler(missingSBOM))

	rec404 := httptest.NewRecorder()
	sbomMux.ServeHTTP(rec404, httptest.NewRequest(http.MethodGet, "/api/v1/sboms/"+sbomID+"/vulnerabilities?format=sarif", nil))
	if rec404.Code != http.StatusNotFound || missingSBOM.called {
		t.Fatalf("unknown SBOM SARIF: status=%d called=%v, want 404 without querying findings", rec404.Code, missingSBOM.called)
	}

	cleanSBOMMux := http.NewServeMux()
	cleanSBOM := &fakeSBOMVulnQuerier{items: []dto.VulnerabilityListItem{}}
	cleanSBOMMux.HandleFunc("GET /api/v1/sboms/{id}/vulnerabilities", sbomVulnerabilitiesHandler(cleanSBOM))

	recClean := httptest.NewRecorder()
	cleanSBOMMux.ServeHTTP(recClean, httptest.NewRequest(http.MethodGet, "/api/v1/sboms/"+sbomID+"/vulnerabilities?format=sarif", nil))
	if recClean.Code != http.StatusOK {
		t.Fatalf("clean SBOM SARIF status=%d, want 200 (%s)", recClean.Code, recClean.Body.String())
	}
	if ct := recClean.Header().Get("Content-Type"); ct != sarifContentType {
		t.Fatalf("Content-Type=%q, want %q", ct, sarifContentType)
	}
	doc := decodeSARIF(t, recClean.Body.Bytes())
	if len(doc.Runs[0].Results) != 0 {
		t.Fatalf("expected 0 results for clean SBOM, got %d", len(doc.Runs[0].Results))
	}

	projMux := http.NewServeMux()
	missingProj := &fakeProjectVulnQuerier{missing: true}
	projMux.HandleFunc("GET /api/v1/projects/{name}/vulnerabilities", projectVulnerabilitiesHandler(missingProj))

	recProj404 := httptest.NewRecorder()
	projMux.ServeHTTP(recProj404, httptest.NewRequest(http.MethodGet, "/api/v1/projects/missing-svc/vulnerabilities?format=sarif", nil))
	if recProj404.Code != http.StatusNotFound || missingProj.called {
		t.Fatalf("unknown project SARIF: status=%d called=%v, want 404", recProj404.Code, missingProj.called)
	}

	cleanProjMux := http.NewServeMux()
	cleanProj := &fakeProjectVulnQuerier{items: []dto.VulnerabilityListItem{}}
	cleanProjMux.HandleFunc("GET /api/v1/projects/{name}/vulnerabilities", projectVulnerabilitiesHandler(cleanProj))
	recProjClean := httptest.NewRecorder()
	cleanProjMux.ServeHTTP(recProjClean, httptest.NewRequest(http.MethodGet, "/api/v1/projects/clean-svc/vulnerabilities?format=sarif", nil))
	if recProjClean.Code != http.StatusOK {
		t.Fatalf("clean project SARIF status=%d, want 200", recProjClean.Code)
	}
}

func TestSARIFProjectPartialSuppressionNotSuppressed(t *testing.T) {
	mux := http.NewServeMux()
	q := &fakeProjectVulnQuerier{
		items: []dto.VulnerabilityListItem{
			{
				VulnID:             "CVE-2026-3001",
				Severity:           "HIGH",
				CVSSScore:          8.0,
				PURL:               "pkg:golang/example.com/a@v1.0.0",
				SourceFile:         "go.mod",
				VEXStatus:          "not_affected",
				VEXJustification:   "vulnerable_code_not_in_execute_path",
				AffectedSBOMs:      2,
				VEXSuppressedSBOMs: 1,
			},
			{
				VulnID:             "CVE-2026-3002",
				Severity:           "MEDIUM",
				CVSSScore:          5.5,
				PURL:               "pkg:golang/example.com/b@v1.0.0",
				SourceFile:         "go.mod",
				VEXStatus:          "not_affected",
				VEXJustification:   "component_not_present",
				AffectedSBOMs:      2,
				VEXSuppressedSBOMs: 2,
			},
		},
	}
	mux.HandleFunc("GET /api/v1/projects/{name}/vulnerabilities", projectVulnerabilitiesHandler(q))

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/projects/demo/vulnerabilities?format=sarif", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	doc := decodeSARIF(t, rec.Body.Bytes())
	if len(doc.Runs[0].Results) != 2 {
		t.Fatalf("results=%d, want 2", len(doc.Runs[0].Results))
	}
	partial := doc.Runs[0].Results[0]
	full := doc.Runs[0].Results[1]
	if len(partial.Suppressions) != 0 {
		t.Fatalf("partially suppressed project finding must NOT be suppressed: %+v", partial.Suppressions)
	}
	if len(full.Suppressions) != 1 || full.Suppressions[0].Justification != "component_not_present" {
		t.Fatalf("fully suppressed project finding missing expected suppression: %+v", full.Suppressions)
	}
}

func TestSARIFReportPaginationAndPreservesFilters(t *testing.T) {
	items := make([]dto.VulnerabilityListItem, 12)
	for i := range items {
		items[i] = dto.VulnerabilityListItem{
			VulnID:           fmt.Sprintf("CVE-2026-%04d", i+1),
			Severity:         "HIGH",
			CVSSScore:        7.5,
			PURL:             "pkg:golang/example.com/p@v1.0.0",
			SourceFile:       "go.mod",
			VEXStatus:        "not_affected",
			VEXJustification: "vulnerable_code_not_in_execute_path",
		}
	}

	makeHandler := func(streamErr error) http.HandlerFunc {
		return vulnerabilityReportHandler(noParents, func(_ context.Context, _ string, _ clickhouse.VulnFilter) (vulnerabilityRows, error) {
			if streamErr != nil {
				return nil, streamErr
			}
			return &fakeVulnRows{items: items}, nil
		}, fixedNow)
	}

	// Page 1: limit=5 offset=0 -> hasMore=true, Link preserves filters.
	h := makeHandler(nil)
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet,
		"/api/v1/reports/vulnerabilities?format=sarif&scope=direct&cluster=prod-eu&kev=true&limit=5", nil))
	if rec1.Code != http.StatusOK {
		t.Fatalf("page 1 status=%d body=%s", rec1.Code, rec1.Body.String())
	}
	if rec1.Header().Get("X-Has-More") != "true" {
		t.Fatalf("X-Has-More=%q, want true", rec1.Header().Get("X-Has-More"))
	}
	link := rec1.Header().Get("Link")
	if !strings.HasPrefix(link, "<") || !strings.HasSuffix(link, `>; rel="next"`) {
		t.Fatalf("unexpected Link header %q", link)
	}
	rawNext := strings.TrimSuffix(strings.TrimPrefix(link, "<"), `>; rel="next"`)
	u, err := url.Parse(rawNext)
	if err != nil {
		t.Fatalf("invalid next link %q: %v", rawNext, err)
	}
	nq := u.Query()
	if nq.Get("cluster") != "prod-eu" || nq.Get("scope") != "direct" || nq.Get("kev") != "true" || nq.Get("limit") != "5" || nq.Get("offset") != "5" {
		t.Fatalf("next Link dropped query filters: %v", nq)
	}
	doc1 := decodeSARIF(t, rec1.Body.Bytes())
	if len(doc1.Runs[0].Results) != 5 {
		t.Fatalf("page 1 results=%d, want 5", len(doc1.Runs[0].Results))
	}
	if got := doc1.Runs[0].Results[0].Suppressions; len(got) != 1 || got[0].Justification != "vulnerable_code_not_in_execute_path" {
		t.Fatalf("VEX justification missing on streamed SARIF result: %+v", got)
	}

	// Final page: limit=5 offset=10 -> 2 items, X-Has-More=false, no Link.
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, httptest.NewRequest(http.MethodGet,
		"/api/v1/reports/vulnerabilities?format=sarif&limit=5&offset=10", nil))
	if rec3.Code != http.StatusOK {
		t.Fatalf("page 3 status=%d", rec3.Code)
	}
	if rec3.Header().Get("X-Has-More") != "false" || rec3.Header().Get("Link") != "" {
		t.Fatalf("final page headers unexpected: X-Has-More=%q Link=%q", rec3.Header().Get("X-Has-More"), rec3.Header().Get("Link"))
	}
	doc3 := decodeSARIF(t, rec3.Body.Bytes())
	if len(doc3.Runs[0].Results) != 2 {
		t.Fatalf("page 3 results=%d, want 2", len(doc3.Runs[0].Results))
	}

	// Offset past end -> empty results, X-Has-More=false, no Link.
	recPast := httptest.NewRecorder()
	h.ServeHTTP(recPast, httptest.NewRequest(http.MethodGet,
		"/api/v1/reports/vulnerabilities?format=sarif&limit=5&offset=100", nil))
	if recPast.Code != http.StatusOK || recPast.Header().Get("X-Has-More") != "false" || recPast.Header().Get("Link") != "" {
		t.Fatalf("past-end headers unexpected: code=%d X-Has-More=%q Link=%q",
			recPast.Code, recPast.Header().Get("X-Has-More"), recPast.Header().Get("Link"))
	}

	// Reject invalid limit/offset/format before hitting stream.
	for _, bad := range []string{
		"/api/v1/reports/vulnerabilities?format=sarif&limit=0",
		"/api/v1/reports/vulnerabilities?format=sarif&limit=" + strconv.Itoa(maxSARIFResults+1),
		"/api/v1/reports/vulnerabilities?format=sarif&offset=-1",
		"/api/v1/reports/vulnerabilities?format=xml",
	} {
		called := false
		hb := vulnerabilityReportHandler(noParents, func(_ context.Context, _ string, _ clickhouse.VulnFilter) (vulnerabilityRows, error) {
			called = true
			return nil, nil
		}, fixedNow)
		recBad := httptest.NewRecorder()
		hb.ServeHTTP(recBad, httptest.NewRequest(http.MethodGet, bad, nil))
		if recBad.Code != http.StatusBadRequest || called {
			t.Fatalf("%s: code=%d called=%v, want 400 without opening stream", bad, recBad.Code, called)
		}
	}

	// Cursor error mid-stream must return 500 cleanly without partial download.
	hErr := vulnerabilityReportHandler(noParents, func(_ context.Context, _ string, _ clickhouse.VulnFilter) (vulnerabilityRows, error) {
		return &fakeVulnRows{items: items[:2], err: errors.New("clickhouse failure")}, nil
	}, fixedNow)
	recErr := httptest.NewRecorder()
	hErr.ServeHTTP(recErr, httptest.NewRequest(http.MethodGet, "/api/v1/reports/vulnerabilities?format=sarif", nil))
	if recErr.Code != http.StatusInternalServerError || recErr.Header().Get("Content-Disposition") != "" {
		t.Fatalf("mid-stream error: code=%d cd=%q", recErr.Code, recErr.Header().Get("Content-Disposition"))
	}
}

func BenchmarkSARIFCollector_25k(b *testing.B) {
	rows := make([]dto.VulnerabilityListItem, maxSARIFResults)
	for i := range rows {
		rows[i] = dto.VulnerabilityListItem{
			VulnID:       fmt.Sprintf("CVE-2026-%05d", i%500),
			Severity:     "HIGH",
			CVSSScore:    7.5,
			PURL:         fmt.Sprintf("pkg:golang/example.com/pkg%d@v1.0.%d", i%100, i%10),
			Summary:      "Benchmark vulnerability summary",
			FixedVersion: "v1.2.3",
			SourceFile:   fmt.Sprintf("services/svc%d/go.mod", i%20),
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		col := newSARIFStreamCollector(len(rows))
		for _, r := range rows {
			if err := col.add(r); err != nil {
				b.Fatal(err)
			}
		}
		if err := col.writeTo(io.Discard); err != nil {
			b.Fatal(err)
		}
	}
}
