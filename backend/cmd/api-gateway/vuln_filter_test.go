package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/internal/projectgroup"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

var noParents = newVulnFilter(func(context.Context) (map[string]projectgroup.Assignment, error) {
	return nil, errors.New("parents must not be resolved without ?parent=")
})

func TestVulnFilterParsing(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/x?cluster=a,%20b,,&namespace=ns&project=p&tag=Sandbox,cncf", nil)
	f, status, _ := noParents(r)
	if status != 0 {
		t.Fatalf("status = %d", status)
	}
	want := clickhouse.VulnFilter{Clusters: []string{"a", "b"}, Namespaces: []string{"ns"}, Projects: []string{"p"}, Tags: []string{"cncf", "sandbox"}}
	if !reflect.DeepEqual(f, want) {
		t.Fatalf("got %+v, want %+v", f, want)
	}

	long := strings.Repeat("x", maxOwnerNameLen+1)
	for _, p := range []string{"cluster", "namespace", "project", "parent"} {
		if _, status, _ := noParents(httptest.NewRequest(http.MethodGet, "/x?"+p+"=ok,"+long, nil)); status != http.StatusBadRequest {
			t.Errorf("%s too long: status = %d, want 400", p, status)
		}
	}
}

func TestVulnFilterParent(t *testing.T) {
	assignments := map[string]projectgroup.Assignment{
		"child-a": {Parent: "kubernetes"},
		"child-b": {Parent: "kubernetes"},
		"other":   {Parent: "helm"},
		// sub heads its own group, so it is not listed under kubernetes.
		"sub":     {Parent: "kubernetes"},
		"sub-kid": {Parent: "sub"},
	}
	filter := newVulnFilter(func(context.Context) (map[string]projectgroup.Assignment, error) { return assignments, nil })
	f, status, _ := filter(httptest.NewRequest(http.MethodGet, "/x?parent=kubernetes", nil))
	if status != 0 {
		t.Fatalf("status = %d", status)
	}
	slices.Sort(f.ParentMembers)
	if want := []string{"child-a", "child-b", "kubernetes"}; !reflect.DeepEqual(f.ParentMembers, want) {
		t.Fatalf("members = %v, want %v", f.ParentMembers, want)
	}

	failing := newVulnFilter(func(context.Context) (map[string]projectgroup.Assignment, error) { return nil, errors.New("down") })
	if _, status, _ := failing(httptest.NewRequest(http.MethodGet, "/x?parent=kubernetes", nil)); status != http.StatusInternalServerError {
		t.Fatalf("resolver error: status = %d, want 500", status)
	}
}

func TestVulnListHandlerRejects(t *testing.T) {
	for _, tc := range []struct{ pattern, url string }{
		{"GET /x", "/x?scope=indirect"},
		{"GET /x", "/x?cluster=" + strings.Repeat("c", maxOwnerNameLen+1)},
		{"GET /c/{name}", "/c/" + strings.Repeat("c", maxOwnerNameLen+1)},
		{"GET /c/{name}", "/c/a?cluster=b"},
		{"GET /x", "/x?exploit=true"},
		{"GET /x", "/x?exploit=Available"},
		{"GET /x", "/x?source=invalid%20source"},
		{"GET /x", "/x?source=invalid/slash"},
		{"GET /x", "/x?source=" + strings.Repeat("s", 65)},
	} {
		mux := http.NewServeMux()
		// nil client: a request that reaches the query would panic.
		mux.HandleFunc(tc.pattern, vulnListHandler(nil, noParents,
			pathOwner("cluster", func(f *clickhouse.VulnFilter) *[]string { return &f.Clusters })))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.url, nil))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", tc.url, rec.Code)
		}
	}
}

func TestParseExploit(t *testing.T) {
	for raw, want := range map[string][2]bool{
		"":          {false, true},
		"available": {true, true},
		"none":      {false, false},
		"1":         {false, false},
	} {
		on, ok := parseExploit(raw)
		if on != want[0] || ok != want[1] {
			t.Errorf("parseExploit(%q) = %v, %v; want %v, %v", raw, on, ok, want[0], want[1])
		}
	}
}

func TestParseCWE(t *testing.T) {
	for raw, want := range map[string]struct {
		value string
		ok    bool
	}{
		"":          {value: "", ok: true},
		"79":        {value: "CWE-79", ok: true},
		" cWe-79 ":  {value: "CWE-79", ok: true},
		"CWE-":      {ok: false},
		"CWE-x":     {ok: false},
		"CWE-79,80": {ok: false},
	} {
		got, ok := parseCWE(raw)
		if ok != want.ok || got != want.value {
			t.Errorf("parseCWE(%q) = %q, %v; want %q, %v", raw, got, ok, want.value, want.ok)
		}
	}
}

func TestOnlyExploitable(t *testing.T) {
	items := []dto.VulnerabilityListItem{
		{VulnID: "CVE-1", ExploitAvailable: true},
		{VulnID: "CVE-2"},
		{VulnID: "CVE-3", ExploitAvailable: true},
	}
	got := onlyExploitable(items)
	if len(got) != 2 || got[0].VulnID != "CVE-1" || got[1].VulnID != "CVE-3" {
		t.Fatalf("got %+v", got)
	}
	if empty := onlyExploitable(nil); empty == nil || len(empty) != 0 {
		t.Errorf("no findings must encode as [], got %#v", empty)
	}
}

type fakeVulnLister struct {
	gotFilter clickhouse.VulnFilter
	resp      *dto.PaginatedResponse[dto.VulnerabilityListItem]
}

func (f *fakeVulnLister) QueryVulnerabilities(_ context.Context, _, _ uint64, _ string, filter clickhouse.VulnFilter) (*dto.PaginatedResponse[dto.VulnerabilityListItem], error) {
	f.gotFilter = filter
	return f.resp, nil
}

type fakeSBOMVulnQuerier struct {
	items   []dto.VulnerabilityListItem
	gotOpts clickhouse.VulnListOptions
	called  bool
}

func (f *fakeSBOMVulnQuerier) QuerySBOMVulnerabilitiesWithOptions(_ context.Context, _, _, _, _ string, opts clickhouse.VulnListOptions) ([]dto.VulnerabilityListItem, error) {
	f.called = true
	f.gotOpts = opts
	return f.items, nil
}

func TestVulnListHandlerPassesSourceFilter(t *testing.T) {
	store := &fakeVulnLister{
		resp: &dto.PaginatedResponse[dto.VulnerabilityListItem]{Data: []dto.VulnerabilityListItem{}},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/vulnerabilities", vulnListHandler(store, noParents, nil))

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/vulnerabilities?source=private", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	if store.gotFilter.Source != "private" {
		t.Fatalf("gotFilter.Source = %q, want \"private\"", store.gotFilter.Source)
	}
}

func TestSBOMVulnerabilitiesHandlerSourceFilter(t *testing.T) {
	const sbomID = "6f2b525a-fbde-5b43-aa92-ac06a3f7220d"
	querier := &fakeSBOMVulnQuerier{
		items: []dto.VulnerabilityListItem{
			{VulnID: "CVE-2024-0001", AdvisorySource: "osv"},
			{VulnID: "ACME-2026-001", AdvisorySource: "private"},
		},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/sboms/{id}/vulnerabilities", sbomVulnerabilitiesHandler(querier))

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/sboms/"+sbomID+"/vulnerabilities?source=private&min_cvss=7.5&sort=cvss_score", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "ACME-2026-001") || strings.Contains(rec.Body.String(), "CVE-2024-0001") {
		t.Fatalf("expected only private finding in body, got %s", rec.Body.String())
	}
	if querier.gotOpts.MinCVSS == nil || *querier.gotOpts.MinCVSS != float32(7.5) || querier.gotOpts.Sort != "cvss_score" {
		t.Fatalf("gotOpts = %+v, want min_cvss=7.5 sort=cvss_score", querier.gotOpts)
	}

	querier.called = false
	recBad := httptest.NewRecorder()
	mux.ServeHTTP(recBad, httptest.NewRequest(http.MethodGet, "/api/v1/sboms/"+sbomID+"/vulnerabilities?source=invalid%20src", nil))
	if recBad.Code != http.StatusBadRequest || querier.called {
		t.Fatalf("invalid source: code = %d, called = %v; want 400 without querying", recBad.Code, querier.called)
	}
}

func TestParseMinCVSS(t *testing.T) {
	for raw, want := range map[string]struct {
		ok  bool
		val float32
		set bool
	}{
		"":     {ok: true},
		"0":    {ok: true, val: 0, set: true},
		"7.5":  {ok: true, val: 7.5, set: true},
		"10":   {ok: true, val: 10, set: true},
		"-0.1": {ok: false},
		"10.1": {ok: false},
		"NaN":  {ok: false},
		"Inf":  {ok: false},
		"abc":  {ok: false},
	} {
		got, ok := parseMinCVSS(raw)
		if ok != want.ok {
			t.Errorf("parseMinCVSS(%q) ok = %v, want %v", raw, ok, want.ok)
			continue
		}
		if !want.ok {
			continue
		}
		if (got != nil) != want.set {
			t.Errorf("parseMinCVSS(%q) set = %v, want %v", raw, got != nil, want.set)
		} else if got != nil && *got != want.val {
			t.Errorf("parseMinCVSS(%q) = %v, want %v", raw, *got, want.val)
		}
	}
}

func TestParseVulnSort(t *testing.T) {
	for raw, want := range map[string]struct {
		val string
		ok  bool
	}{
		"":           {val: "", ok: true},
		"severity":   {val: "", ok: true},
		"cvss_score": {val: "cvss_score", ok: true},
		"epss_score": {val: "epss_score", ok: true},
		"EPSS_SCORE": {ok: false},
		"unknown":    {ok: false},
		"CVSS_SCORE": {ok: false},
	} {
		got, ok := parseVulnSort(raw)
		if ok != want.ok || got != want.val {
			t.Errorf("parseVulnSort(%q) = %q, %v; want %q, %v", raw, got, ok, want.val, want.ok)
		}
	}
}

func TestVulnFilterCVSSAndSort(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/x?min_cvss=7.0&sort=cvss_score", nil)
	f, status, _ := noParents(r)
	if status != 0 {
		t.Fatalf("status = %d", status)
	}
	if f.MinCVSS == nil || *f.MinCVSS != float32(7.0) || f.Sort != "cvss_score" {
		t.Fatalf("got %+v", f)
	}
	for _, bad := range []string{"/x?min_cvss=11", "/x?min_cvss=bad", "/x?sort=bogus"} {
		if _, st, _ := noParents(httptest.NewRequest(http.MethodGet, bad, nil)); st != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", bad, st)
		}
	}
}

func TestVulnListAndSBOMSSVCFilter(t *testing.T) {
	store := &fakeVulnLister{
		resp: &dto.PaginatedResponse[dto.VulnerabilityListItem]{Data: []dto.VulnerabilityListItem{}},
	}
	h := vulnListHandler(store, newVulnFilter(nil), nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/vulnerabilities?ssvc_exploitation=active", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if store.gotFilter.SSVCExploitation != "active" {
		t.Fatalf("gotFilter.SSVCExploitation = %q, want active", store.gotFilter.SSVCExploitation)
	}

	recBad := httptest.NewRecorder()
	h.ServeHTTP(recBad, httptest.NewRequest(http.MethodGet, "/api/v1/vulnerabilities?ssvc_exploitation=bogus", nil))
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("invalid ssvc_exploitation: status = %d, want 400", recBad.Code)
	}

	const sbomID = "6f2b525a-fbde-5b43-aa92-ac06a3f7220d"
	querier := &fakeSBOMVulnQuerier{
		items: []dto.VulnerabilityListItem{
			{VulnID: "CVE-2024-0001", SSVCExploitation: "active"},
			{VulnID: "CVE-2024-0002", SSVCExploitation: "none"},
			{VulnID: "CVE-2024-0003", SSVCExploitation: ""},
			{VulnID: "CVE-2024-0004", SSVCExploitation: "unreported"},
		},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/sboms/{id}/vulnerabilities", sbomVulnerabilitiesHandler(querier))
	recSBOM := httptest.NewRecorder()
	mux.ServeHTTP(recSBOM, httptest.NewRequest(http.MethodGet, "/api/v1/sboms/"+sbomID+"/vulnerabilities?ssvc_exploitation=active", nil))
	if recSBOM.Code != http.StatusOK {
		t.Fatalf("sbom status = %d, want 200", recSBOM.Code)
	}
	if !strings.Contains(recSBOM.Body.String(), "CVE-2024-0001") || strings.Contains(recSBOM.Body.String(), "CVE-2024-0002") {
		t.Fatalf("unexpected sbom filtered body: %s", recSBOM.Body.String())
	}

	recUnrep := httptest.NewRecorder()
	mux.ServeHTTP(recUnrep, httptest.NewRequest(http.MethodGet, "/api/v1/sboms/"+sbomID+"/vulnerabilities?ssvc_exploitation=unreported", nil))
	if recUnrep.Code != http.StatusOK {
		t.Fatalf("sbom unreported status = %d, want 200", recUnrep.Code)
	}
	body := recUnrep.Body.String()
	if strings.Contains(body, "CVE-2024-0001") || strings.Contains(body, "CVE-2024-0002") ||
		!strings.Contains(body, "CVE-2024-0003") || !strings.Contains(body, "CVE-2024-0004") {
		t.Fatalf("unexpected unreported filtered body: %s", body)
	}
}
