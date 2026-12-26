package main

import (
	"context"
	"encoding/csv"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/internal/config"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

type fakeVulnRows struct {
	items  []dto.VulnerabilityListItem
	i      int
	err    error
	closed bool
}

func (f *fakeVulnRows) Next() bool {
	if f.i >= len(f.items) {
		return false
	}
	f.i++
	return true
}
func (f *fakeVulnRows) Item() dto.VulnerabilityListItem { return f.items[f.i-1] }
func (f *fakeVulnRows) Err() error                      { return f.err }
func (f *fakeVulnRows) Close() error                    { f.closed = true; return nil }

var fixedNow = func() time.Time { return time.Date(2026, 10, 14, 23, 30, 0, 0, time.FixedZone("CEST", 2*3600)) }

func runReport(t *testing.T, url string, rows *fakeVulnRows, streamErr error) (*httptest.ResponseRecorder, string) {
	t.Helper()
	var gotScope string
	h := vulnerabilityReportHandler(noParents, func(_ context.Context, scope string, _ clickhouse.VulnFilter) (vulnerabilityRows, error) {
		gotScope = scope
		if streamErr != nil {
			return nil, streamErr
		}
		return rows, nil
	}, fixedNow)
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodGet, url, nil))
	return rec, gotScope
}

func depth(d uint16) *uint16 { return &d }

func f32(v float32) *float32 { return &v }

func TestVulnerabilityReportCSV(t *testing.T) {
	rows := &fakeVulnRows{items: []dto.VulnerabilityListItem{
		{
			VulnID: "GO-2024-3333", CVEID: "CVE-2024-45338",
			Aliases:  []string{"CVE-2024-45338", "GHSA-w32m-9786-jp63"},
			Severity: "HIGH", CVSSScore: 7.5, CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", CVSSVersion: "3.1",
			PURL:    "pkg:golang/golang.org/x/net@v0.21.0",
			Summary: "Non-linear parsing, \"quoted\", with a comma", FixedVersion: "v0.33.0",
			SourceFile: "etcd.spdx.json", DiscoveredAt: "2026-05-15T00:00:00Z",
			DependencyScope: "direct", DependencyDepth: depth(1), VEXStatus: "not_affected",
			VEXActionStatement:          "Upgrade to v0.33.0; then re-scan the fleet.\nFull plan follows.",
			VEXActionStatementTimestamp: "2026-05-15T02:00:00Z",
			VEXAuthor:                   "Example Org Security Team",
			Reachability:                "not_reachable", EvidenceSource: "govulncheck v1.1.3",
			EvidenceRef: "job-42", EvidenceAt: "2026-05-15T01:00:00Z",
			ExploitAvailable: true, ExploitSources: []string{"nuclei", "exploitdb"},
			SLAStatus: "overdue", DueDate: "2026-05-29", DaysRemaining: intPtrCSV(-3),
			KEVListed: true, KEVDateAdded: "2024-12-18", KEVDueDate: "2025-01-08",
			KEVRansomware: true, KEVSources: []string{"cisa"},
			EPSSScore: f32(0.00042), EPSSPercentile: f32(0.11), EPSSDate: "2026-12-09",
			EPSSModelVersion: "v2026.06.15",
		},
		{VulnID: "GHSA-aaaa-bbbb-cccc", Severity: "LOW", PURL: "pkg:npm/x@1", DependencyScope: "unknown"},
		{
			// Unbackfilled CVSS 4.0 row (vector + version present, numeric score 0):
			// cvss_score cell must stay empty, never "0.0".
			VulnID: "GHSA-unscored-v4", Severity: "HIGH",
			CVSSScore: 0, CVSSVector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", CVSSVersion: "4.0",
			PURL: "pkg:npm/y@1", DependencyScope: "direct",
		},
	}}
	rec, scope := runReport(t, "/api/v1/reports/vulnerabilities?format=csv&scope=direct", rows, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body.String())
	}
	if scope != "direct" {
		t.Errorf("scope passed to the query = %q, want direct", scope)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/csv; charset=utf-8" {
		t.Errorf("Content-Type = %q", ct)
	}
	// The date is the UTC date, not the server's local one.
	if cd := rec.Header().Get("Content-Disposition"); cd != "attachment; filename=bomhort-vulnerabilities-2026-10-14.csv" {
		t.Errorf("Content-Disposition = %q", cd)
	}
	if !rows.closed {
		t.Error("cursor not closed")
	}

	records, err := csv.NewReader(strings.NewReader(rec.Body.String())).ReadAll()
	if err != nil {
		t.Fatalf("response is not valid CSV: %v", err)
	}
	if len(records) != 4 {
		t.Fatalf("want header + 3 rows, got %d: %v", len(records), records)
	}
	if strings.Join(records[0], ",") != strings.Join(vulnerabilityCSVHeader, ",") || records[0][0] != "cve_id" {
		t.Errorf("header = %v", records[0])
	}
	want := []string{"CVE-2024-45338", "GO-2024-3333", "CVE-2024-45338;GHSA-w32m-9786-jp63", "HIGH",
		"pkg:golang/golang.org/x/net@v0.21.0", "Non-linear parsing, \"quoted\", with a comma", "v0.33.0",
		"etcd.spdx.json", "2026-05-15T00:00:00Z", "direct", "1", "not_affected",
		"not_reachable", "govulncheck v1.1.3", "job-42", "2026-05-15T01:00:00Z",
		"true", "nuclei;exploitdb",
		"Upgrade to v0.33.0; then re-scan the fleet.\nFull plan follows.", "2026-05-15T02:00:00Z",
		"Example Org Security Team",
		"7.5", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "3.1",
		"overdue", "2026-05-29", "-3",
		"0.00042", "0.11", "2026-12-09", "v2026.06.15",
		"true", "2024-12-18", "2025-01-08", "true", "cisa"}
	if strings.Join(records[1], "|") != strings.Join(want, "|") {
		t.Errorf("row 1 =\n%v\nwant\n%v", records[1], want)
	}
	// No CVE, no aliases, unknown depth, unknown CVSS: empty cells, not "0" or "null".
	if records[2][0] != "" || records[2][2] != "" || records[2][10] != "" || records[2][16] != "false" || records[2][17] != "" || records[2][21] != "" || records[2][22] != "" || records[2][23] != "" {
		t.Errorf("row 2 = %v", records[2])
	}
	// No EPSS score: empty cells, not "0", so "unscored" stays apart from 0.
	epss := slices.Index(vulnerabilityCSVHeader, "epss_score")
	if cells := records[2][epss : epss+4]; strings.Join(cells, "") != "" {
		t.Errorf("row 2 EPSS cells = %v", cells)
	}
	// Unknown numeric score with vector/version present: score cell is empty, not "0.0".
	if records[3][21] != "" || records[3][22] != "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" || records[3][23] != "4.0" {
		t.Errorf("row 3 CVSS cells = [%q, %q, %q], want [\"\", vector, \"4.0\"]", records[3][21], records[3][22], records[3][23])
	}
}

func TestVulnerabilityReportForwardsCVSSFilterAndSort(t *testing.T) {
	var gotFilter clickhouse.VulnFilter
	h := vulnerabilityReportHandler(noParents, func(_ context.Context, _ string, f clickhouse.VulnFilter) (vulnerabilityRows, error) {
		gotFilter = f
		return &fakeVulnRows{}, nil
	}, fixedNow)

	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodGet, "/api/v1/reports/vulnerabilities?format=csv&min_cvss=7.5&sort=cvss_score", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if gotFilter.MinCVSS == nil || *gotFilter.MinCVSS != float32(7.5) || gotFilter.Sort != "cvss_score" {
		t.Fatalf("stream filter = %+v, want MinCVSS=7.5 Sort=cvss_score", gotFilter)
	}
}

func TestVulnerabilityReportIgnoresLegacyVexFilter(t *testing.T) {
	// The JSON listing ignores vex_filter; the export must return the same rows.
	rows := &fakeVulnRows{items: []dto.VulnerabilityListItem{{VulnID: "CVE-2024-0001", VEXStatus: "not_affected"}}}
	rec, _ := runReport(t, "/api/v1/reports/vulnerabilities?format=csv&vex_filter=effective", rows, nil)
	if rec.Code != http.StatusOK || strings.Count(rec.Body.String(), "\n") != 2 {
		t.Errorf("status %d body %q", rec.Code, rec.Body.String())
	}
}

func TestVulnerabilityReportRejectsBadParams(t *testing.T) {
	for _, url := range []string{
		"/api/v1/reports/vulnerabilities",
		"/api/v1/reports/vulnerabilities?format=pdf",
		"/api/v1/reports/vulnerabilities?format=CSV",
		"/api/v1/reports/vulnerabilities?format=csv&scope=indirect",
		"/api/v1/reports/vulnerabilities?format=csv&reachability=bogus",
		"/api/v1/reports/vulnerabilities?format=csv&reachability=REACHABLE",
		"/api/v1/reports/vulnerabilities?format=csv&exploit=yes",
		"/api/v1/reports/vulnerabilities?format=csv&origin=invalid",
		"/api/v1/reports/vulnerabilities?format=csv&min_cvss=11",
		"/api/v1/reports/vulnerabilities?format=csv&sort=bogus",
	} {
		called := false
		h := vulnerabilityReportHandler(noParents, func(context.Context, string, clickhouse.VulnFilter) (vulnerabilityRows, error) {
			called = true
			return &fakeVulnRows{}, nil
		}, fixedNow)
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest(http.MethodGet, url, nil))
		if rec.Code != http.StatusBadRequest || called {
			t.Errorf("%s: status %d, query run %v; want 400 without a query", url, rec.Code, called)
		}
	}
}

func TestVulnerabilityReportQueryFailureIsA500NotAnEmptyCSV(t *testing.T) {
	rec, _ := runReport(t, "/api/v1/reports/vulnerabilities?format=csv", nil, errors.New("boom"))
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d", rec.Code)
	}
	if rec.Header().Get("Content-Disposition") != "" {
		t.Error("a failed export must not be offered as a file download")
	}
}

func TestVulnerabilityReportStreams(t *testing.T) {
	items := make([]dto.VulnerabilityListItem, csvFlushEvery*2+1)
	for i := range items {
		items[i] = dto.VulnerabilityListItem{VulnID: "CVE-2024-1000", Severity: "LOW"}
	}
	rows := &fakeVulnRows{items: items}
	report := vulnerabilityReportHandler(noParents, func(_ context.Context, _ string, _ clickhouse.VulnFilter) (vulnerabilityRows, error) {
		return rows, nil
	}, fixedNow)
	h := loggingAndRequestIDMiddleware(
		securityHeadersMiddleware(
			rateLimitMiddleware(0,
				corsMiddleware(&config.Config{CORSAllowedOrigins: "*"}, authMiddleware(false, false, "", nil, nil, report)),
			),
		),
	)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/reports/vulnerabilities?format=csv", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !rec.Flushed {
		t.Error("CSV flush was lost through the full gateway middleware chain")
	}
	if got := strings.Count(rec.Body.String(), "\n"); got != len(items)+1 {
		t.Errorf("lines = %d, want %d", got, len(items)+1)
	}
}

func TestCSVSafe(t *testing.T) {
	cases := map[string]string{
		"=HYPERLINK(\"x\")": "'=HYPERLINK(\"x\")",
		"+1":                "'+1",
		"-cmd":              "'-cmd",
		"@SUM(A1)":          "'@SUM(A1)",
		"\tx":               "'\tx",
		"CVE-2024-1":        "CVE-2024-1",
		"":                  "",
		"a=b":               "a=b",
	}
	for in, want := range cases {
		if got := csvSafe(in); got != want {
			t.Errorf("csvSafe(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestVulnerabilityReportPassesExploitFilter(t *testing.T) {
	var got clickhouse.VulnFilter
	h := vulnerabilityReportHandler(noParents, func(_ context.Context, _ string, f clickhouse.VulnFilter) (vulnerabilityRows, error) {
		got = f
		return &fakeVulnRows{}, nil
	}, fixedNow)
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodGet, "/api/v1/reports/vulnerabilities?format=csv&exploit=available", nil))
	if rec.Code != http.StatusOK || !got.ExploitAvailable {
		t.Fatalf("status %d, filter %+v; want the exploit filter passed to the query", rec.Code, got)
	}
}

func TestVulnerabilityReportPassesSourceFilter(t *testing.T) {
	var got clickhouse.VulnFilter
	h := vulnerabilityReportHandler(noParents, func(_ context.Context, _ string, f clickhouse.VulnFilter) (vulnerabilityRows, error) {
		got = f
		return &fakeVulnRows{}, nil
	}, fixedNow)

	// Valid source passes through to filter
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodGet, "/api/v1/reports/vulnerabilities?format=csv&source=private", nil))
	if rec.Code != http.StatusOK || got.Source != "private" {
		t.Fatalf("status %d, filter %+v; want Source == 'private'", rec.Code, got)
	}

	// Invalid source returns 400 Bad Request
	recBad := httptest.NewRecorder()
	h(recBad, httptest.NewRequest(http.MethodGet, "/api/v1/reports/vulnerabilities?format=csv&source=invalid%20name", nil))
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400 for invalid source", recBad.Code)
	}
}

func TestVulnerabilityReportPassesReachabilityFilter(t *testing.T) {
	for _, tc := range []struct {
		query string
		want  string
	}{
		{"", ""},
		{"&reachability=", ""},
		{"&reachability=reachable", "reachable"},
		{"&reachability=not_reachable", "not_reachable"},
		{"&reachability=unknown", "unknown"},
		{"&reachability=%20reachable%20", "reachable"},
	} {
		var got clickhouse.VulnFilter
		called := false
		h := vulnerabilityReportHandler(noParents, func(_ context.Context, _ string, f clickhouse.VulnFilter) (vulnerabilityRows, error) {
			called = true
			got = f
			return &fakeVulnRows{}, nil
		}, fixedNow)

		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest(http.MethodGet, "/api/v1/reports/vulnerabilities?format=csv"+tc.query, nil))
		if rec.Code != http.StatusOK || !called {
			t.Fatalf("query %q: status=%d called=%v body=%s", tc.query, rec.Code, called, rec.Body.String())
		}
		if got.Reachability != tc.want {
			t.Errorf("query %q: Reachability = %q, want %q", tc.query, got.Reachability, tc.want)
		}
	}
}

type captureVulnLister struct {
	onQuery func(scope string, f clickhouse.VulnFilter)
}

func (c *captureVulnLister) QueryVulnerabilities(_ context.Context, page, pageSize uint64, scope string, f clickhouse.VulnFilter) (*dto.PaginatedResponse[dto.VulnerabilityListItem], error) {
	if c.onQuery != nil {
		c.onQuery(scope, f)
	}
	return &dto.PaginatedResponse[dto.VulnerabilityListItem]{
		Data:     []dto.VulnerabilityListItem{},
		Page:     page,
		PageSize: pageSize,
	}, nil
}

func TestVulnerabilityReportMatchesListFilters(t *testing.T) {
	const sharedQuery = "scope=direct&reachability=reachable&exploit=available&source=private&status=overdue&kev=true&min_cvss=7.5&sort=cvss_score&cwe=CWE-79&cluster=prod-eu&namespace=payments&project=checkout&origin=ci&tag=tier-1"

	var listScope string
	var listFilter clickhouse.VulnFilter
	lister := &captureVulnLister{
		onQuery: func(scope string, f clickhouse.VulnFilter) {
			listScope = scope
			listFilter = f
		},
	}
	listRec := httptest.NewRecorder()
	vulnListHandler(lister, noParents, nil).ServeHTTP(
		listRec,
		httptest.NewRequest(http.MethodGet, "/api/v1/vulnerabilities?"+sharedQuery, nil),
	)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list status = %d, body = %s", listRec.Code, listRec.Body.String())
	}

	var reportScope string
	var reportFilter clickhouse.VulnFilter
	reportRec := httptest.NewRecorder()
	vulnerabilityReportHandler(noParents, func(_ context.Context, scope string, f clickhouse.VulnFilter) (vulnerabilityRows, error) {
		reportScope = scope
		reportFilter = f
		return &fakeVulnRows{}, nil
	}, fixedNow).ServeHTTP(
		reportRec,
		httptest.NewRequest(http.MethodGet, "/api/v1/reports/vulnerabilities?format=csv&"+sharedQuery, nil),
	)
	if reportRec.Code != http.StatusOK {
		t.Fatalf("report status = %d, body = %s", reportRec.Code, reportRec.Body.String())
	}

	if reportScope != listScope {
		t.Errorf("scope mismatch: report=%q list=%q", reportScope, listScope)
	}
	if !reflect.DeepEqual(reportFilter, listFilter) {
		t.Errorf("filter mismatch:\nreport=%+v\nlist=  %+v", reportFilter, listFilter)
	}
}
