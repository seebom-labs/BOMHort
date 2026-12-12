package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

func d(s string) time.Time {
	t, err := time.Parse(trendDateLayout, s)
	if err != nil {
		panic(err)
	}
	return t
}

// trendNow is just after midnight on Monday in a time zone east of UTC, still
// Sunday 2026-03-15 in UTC. "Today" must be the UTC date.
var trendNow = func() time.Time { return time.Date(2026, 3, 16, 0, 30, 0, 0, time.FixedZone("CET", 3600)) }

func TestParseTrendRange(t *testing.T) {
	tests := []struct {
		name        string
		query       string
		granularity string
		from, to    string
		first, last string // first and last bucket start
		n           int
		end         string
		err         string
	}{
		{name: "defaults: 90 days up to today (UTC)", query: "",
			granularity: "day", from: "2025-12-16", to: "2026-03-15",
			first: "2025-12-16", last: "2026-03-15", n: 90, end: "2026-03-16"},
		{name: "only from: up to today", query: "from=2026-03-01",
			granularity: "day", from: "2026-03-01", to: "2026-03-15",
			first: "2026-03-01", last: "2026-03-15", n: 15, end: "2026-03-16"},
		{name: "only to: 90 days back from it", query: "to=2026-01-31",
			granularity: "day", from: "2025-11-03", to: "2026-01-31",
			first: "2025-11-03", last: "2026-01-31", n: 90, end: "2026-02-01"},
		{name: "one day", query: "from=2026-02-28&to=2026-02-28",
			granularity: "day", from: "2026-02-28", to: "2026-02-28",
			first: "2026-02-28", last: "2026-02-28", n: 1, end: "2026-03-01"},
		{name: "weeks start on Monday", query: "granularity=week&from=2026-03-04&to=2026-03-15",
			granularity: "week", from: "2026-03-04", to: "2026-03-15",
			first: "2026-03-02", last: "2026-03-09", n: 2, end: "2026-03-16"},
		{name: "a Sunday belongs to the week before it", query: "granularity=week&from=2026-03-08&to=2026-03-08",
			granularity: "week", from: "2026-03-08", to: "2026-03-08",
			first: "2026-03-02", last: "2026-03-02", n: 1, end: "2026-03-09"},
		{name: "months start on the first", query: "granularity=month&from=2026-01-31&to=2026-03-01",
			granularity: "month", from: "2026-01-31", to: "2026-03-01",
			first: "2026-01-01", last: "2026-03-01", n: 3, end: "2026-04-01"},
		{name: "a month bucket over a leap February", query: "granularity=month&from=2028-02-29&to=2028-02-29",
			granularity: "month", from: "2028-02-29", to: "2028-02-29",
			first: "2028-02-01", last: "2028-02-01", n: 1, end: "2028-03-01"},
		{name: "366 day buckets are allowed", query: "from=2026-01-01&to=2027-01-01",
			granularity: "day", from: "2026-01-01", to: "2027-01-01",
			first: "2026-01-01", last: "2027-01-01", n: 366, end: "2027-01-02"},
		{name: "367 day buckets are not", query: "from=2026-01-01&to=2027-01-02", err: "Too many buckets"},
		{name: "a century of months is not", query: "granularity=month&from=1926-01-01&to=2026-01-01", err: "Too many buckets"},
		{name: "unknown granularity", query: "granularity=year", err: "Invalid granularity"},
		{name: "from after to", query: "from=2026-03-02&to=2026-03-01", err: "Invalid range"},
		{name: "impossible date", query: "from=2026-02-30", err: "Invalid from"},
		{name: "timestamp instead of date", query: "to=2026-03-01T00:00:00Z", err: "Invalid to"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			q, err := url.ParseQuery(tt.query)
			if err != nil {
				t.Fatal(err)
			}
			got, msg := parseTrendRange(q, trendNow())
			if tt.err != "" {
				if !strings.HasPrefix(msg, tt.err) {
					t.Fatalf("message = %q, want prefix %q", msg, tt.err)
				}
				return
			}
			if msg != "" {
				t.Fatalf("unexpected error %q", msg)
			}
			if got.granularity != tt.granularity || !got.from.Equal(d(tt.from)) || !got.to.Equal(d(tt.to)) {
				t.Errorf("range = %s %s..%s", got.granularity, got.from.Format(trendDateLayout), got.to.Format(trendDateLayout))
			}
			if len(got.starts) != tt.n {
				t.Fatalf("got %d buckets, want %d", len(got.starts), tt.n)
			}
			if !got.starts[0].Equal(d(tt.first)) || !got.starts[tt.n-1].Equal(d(tt.last)) || !got.end.Equal(d(tt.end)) {
				t.Errorf("buckets %s..%s end %s", got.starts[0].Format(trendDateLayout),
					got.starts[tt.n-1].Format(trendDateLayout), got.end.Format(trendDateLayout))
			}
			for i, s := range got.starts {
				if s.Location() != time.UTC || s.Hour() != 0 || s.Minute() != 0 {
					t.Fatalf("bucket %d starts at %v, want midnight UTC", i, s)
				}
				if i > 0 && !s.After(got.starts[i-1]) {
					t.Fatalf("bucket %d is not after bucket %d", i, i-1)
				}
			}
		})
	}
}

type trendCall struct {
	f      clickhouse.VulnFilter
	starts []time.Time
	end    time.Time
}

func runTrend(t *testing.T, target string, points []dto.TrendPoint, qErr error) (*httptest.ResponseRecorder, *trendCall) {
	t.Helper()
	var call *trendCall
	h := trendHandler(noParents, func(_ context.Context, f clickhouse.VulnFilter, starts []time.Time, end time.Time) ([]dto.TrendPoint, error) {
		call = &trendCall{f, starts, end}
		return points, qErr
	}, trendNow)
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec, call
}

func TestTrendHandler_JSON(t *testing.T) {
	points := []dto.TrendPoint{{Start: "2026-03-01T00:00:00Z", End: "2026-03-02T00:00:00Z", SBOMsIngested: 2,
		Findings: dto.SeverityCounts{Total: 3, High: 3}, SuppressedByVEX: 1, LicenseViolations: 4}}
	rec, call := runTrend(t, "/api/v1/stats/trend?granularity=week&from=2026-03-01&to=2026-03-10&cluster=prod,stage&namespace=pay&tag=Sandbox", points, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if call == nil {
		t.Fatal("query not called")
	}
	if !reflect.DeepEqual(call.f.Clusters, []string{"prod", "stage"}) || !reflect.DeepEqual(call.f.Namespaces, []string{"pay"}) ||
		!reflect.DeepEqual(call.f.Tags, []string{"sandbox"}) {
		t.Errorf("filter = %+v", call.f)
	}
	wantStarts := []time.Time{d("2026-02-23"), d("2026-03-02"), d("2026-03-09")}
	if !reflect.DeepEqual(call.starts, wantStarts) || !call.end.Equal(d("2026-03-16")) {
		t.Errorf("buckets = %v end %v", call.starts, call.end)
	}
	var got dto.TrendSeries
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	want := dto.TrendSeries{Granularity: "week", From: "2026-03-01", To: "2026-03-10", Points: points}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("body = %+v, want %+v", got, want)
	}
}

func TestTrendHandler_Errors(t *testing.T) {
	tests := []struct {
		name   string
		target string
		qErr   error
		status int
		msg    string
	}{
		{"bad granularity", "/api/v1/stats/trend?granularity=hour", nil, 400, "Invalid granularity"},
		{"too many buckets", "/api/v1/stats/trend?from=2020-01-01&to=2026-01-01", nil, 400, "Too many buckets"},
		{"bad date", "/api/v1/stats/trend?from=yesterday", nil, 400, "Invalid from"},
		{"bad format", "/api/v1/stats/trend?format=pdf", nil, 400, "Invalid format"},
		{"owner value too long", "/api/v1/stats/trend?cluster=" + strings.Repeat("x", maxOwnerNameLen+1), nil, 400, "Invalid cluster"},
		{"bad origin", "/api/v1/stats/trend?origin=nope", nil, 400, "Invalid origin"},
		{"query fails", "/api/v1/stats/trend", errors.New("boom"), 500, "Failed to fetch trend"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec, call := runTrend(t, tt.target, nil, tt.qErr)
			if rec.Code != tt.status {
				t.Fatalf("status = %d, want %d", rec.Code, tt.status)
			}
			var body map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || !strings.HasPrefix(body["error"], tt.msg) {
				t.Errorf("body = %s, want error %q", rec.Body.String(), tt.msg)
			}
			if tt.status == 400 && call != nil {
				t.Error("query ran for an invalid request")
			}
			if strings.Contains(rec.Body.String(), "boom") {
				t.Error("internal error leaked to the client")
			}
		})
	}
}

func TestTrendHandler_CSV(t *testing.T) {
	points := []dto.TrendPoint{
		{Start: "2026-03-01T00:00:00Z", End: "2026-03-02T00:00:00Z", SBOMsIngested: 1,
			Findings: dto.SeverityCounts{Total: 6, Critical: 1, High: 2, Medium: 2, Low: 1}, SuppressedByVEX: 3, LicenseViolations: 5},
	}
	rec, _ := runTrend(t, "/api/v1/stats/trend?format=csv&from=2026-03-01&to=2026-03-01", points, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/csv; charset=utf-8" {
		t.Errorf("Content-Type = %q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); cd != "attachment; filename=bomhort-trend-2026-03-15.csv" {
		t.Errorf("Content-Disposition = %q", cd)
	}
	records, err := csv.NewReader(rec.Body).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	want := [][]string{
		trendCSVHeader,
		{"2026-03-01T00:00:00Z", "2026-03-02T00:00:00Z", "1", "1", "2", "2", "1", "6", "3", "5"},
	}
	if !reflect.DeepEqual(records, want) {
		t.Errorf("csv = %q, want %q", records, want)
	}
}

func runProjectTrend(t *testing.T, target string, trend *dto.ProjectTrend, qErr error) (*httptest.ResponseRecorder, string) {
	t.Helper()
	var gotName string
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/projects/{name}/trend", projectTrendHandler(func(_ context.Context, name string) (*dto.ProjectTrend, error) {
		gotName = name
		return trend, qErr
	}, trendNow))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec, gotName
}

func TestProjectTrendHandler(t *testing.T) {
	trend := &dto.ProjectTrend{Project: "acme/api", Points: []dto.ProjectTrendPoint{
		{SBOMID: "s1", Version: "1.0.0", IngestedAt: "2026-03-01T00:00:00Z", Packages: 10,
			Findings: dto.SeverityCounts{Total: 2, High: 2}},
		{SBOMID: "s2", Version: "1.1.0", IngestedAt: "2026-03-05T00:00:00Z", Packages: 11,
			Findings: dto.SeverityCounts{Total: 1, High: 1}, New: 0, Fixed: 1, SuppressedByVEX: 1, LicenseViolations: 2},
	}}
	rec, name := runProjectTrend(t, "/api/v1/projects/acme%2Fapi/trend", trend, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if name != "acme/api" {
		t.Errorf("project = %q, want acme/api", name)
	}
	var got dto.ProjectTrend
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(&got, trend) {
		t.Errorf("body = %+v", got)
	}
}

func TestProjectTrendHandler_Errors(t *testing.T) {
	tests := []struct {
		name   string
		target string
		qErr   error
		status int
		msg    string
	}{
		{"unknown project", "/api/v1/projects/nope/trend", clickhouse.ErrSBOMNotFound, 404, "Project not found"},
		{"blank name", "/api/v1/projects/%20/trend", nil, 400, "Invalid project name"},
		{"bad format", "/api/v1/projects/x/trend?format=xml", nil, 400, "Invalid format"},
		{"query fails", "/api/v1/projects/x/trend", errors.New("boom"), 500, "Failed to fetch project trend"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec, _ := runProjectTrend(t, tt.target, nil, tt.qErr)
			if rec.Code != tt.status {
				t.Fatalf("status = %d, want %d", rec.Code, tt.status)
			}
			var body map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || !strings.HasPrefix(body["error"], tt.msg) {
				t.Errorf("body = %s, want error %q", rec.Body.String(), tt.msg)
			}
		})
	}
}

// A version string comes from an uploaded SBOM. Opened in a spreadsheet, a
// leading = + - @ would run as a formula (CWE-1236).
func TestProjectTrendHandler_CSVIsFormulaSafe(t *testing.T) {
	trend := &dto.ProjectTrend{Project: "x", Points: []dto.ProjectTrendPoint{
		{SBOMID: "s1", Version: `=HYPERLINK("http://evil","x")`, IngestedAt: "2026-03-01T00:00:00Z", Packages: 1},
		{SBOMID: "s2", Version: "+1.0", IngestedAt: "2026-03-02T00:00:00Z"},
		{SBOMID: "s3", Version: "-rc", IngestedAt: "2026-03-03T00:00:00Z"},
		{SBOMID: "s4", Version: "@latest", IngestedAt: "2026-03-04T00:00:00Z", New: 2, Fixed: 1},
	}}
	rec, _ := runProjectTrend(t, "/api/v1/projects/x/trend?format=csv", trend, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	records, err := csv.NewReader(rec.Body).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	want := [][]string{
		projectTrendCSVHeader,
		{`'=HYPERLINK("http://evil","x")`, "s1", "2026-03-01T00:00:00Z", "1", "0", "0", "0", "0", "0", "0", "0", "0", "0"},
		{"'+1.0", "s2", "2026-03-02T00:00:00Z", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0"},
		{"'-rc", "s3", "2026-03-03T00:00:00Z", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0"},
		{"'@latest", "s4", "2026-03-04T00:00:00Z", "0", "0", "0", "0", "0", "0", "2", "1", "0", "0"},
	}
	if !reflect.DeepEqual(records, want) {
		t.Errorf("csv =\n%q\nwant\n%q", records, want)
	}
	if cd := rec.Header().Get("Content-Disposition"); cd != "attachment; filename=bomhort-project-trend-2026-03-15.csv" {
		t.Errorf("Content-Disposition = %q", cd)
	}
}
