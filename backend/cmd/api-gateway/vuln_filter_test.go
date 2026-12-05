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
		{"GET /x", "/x?ssvc_exploitation=Active"},
		{"GET /x", "/x?ssvc_exploitation=invalid"},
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
	items  []dto.VulnerabilityListItem
	called bool
}

func (f *fakeSBOMVulnQuerier) QuerySBOMVulnerabilities(_ context.Context, _, _, _, _ string) ([]dto.VulnerabilityListItem, error) {
	f.called = true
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
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/sboms/"+sbomID+"/vulnerabilities?source=private", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "ACME-2026-001") || strings.Contains(rec.Body.String(), "CVE-2024-0001") {
		t.Fatalf("expected only private finding in body, got %s", rec.Body.String())
	}

	querier.called = false
	recBad := httptest.NewRecorder()
	mux.ServeHTTP(recBad, httptest.NewRequest(http.MethodGet, "/api/v1/sboms/"+sbomID+"/vulnerabilities?source=invalid%20src", nil))
	if recBad.Code != http.StatusBadRequest || querier.called {
		t.Fatalf("invalid source: code = %d, called = %v; want 400 without querying", recBad.Code, querier.called)
	}
}

func TestVulnListAndSBOMSSVCExploitationFilter(t *testing.T) {
	store := &fakeVulnLister{
		resp: &dto.PaginatedResponse[dto.VulnerabilityListItem]{Data: []dto.VulnerabilityListItem{}},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/vulnerabilities", vulnListHandler(store, noParents, nil))

	for _, val := range []string{"active", "poc", "none"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/vulnerabilities?ssvc_exploitation="+val, nil))
		if rec.Code != http.StatusOK || store.gotFilter.SSVCExploitation != val {
			t.Fatalf("ssvc_exploitation=%s: code=%d got=%q", val, rec.Code, store.gotFilter.SSVCExploitation)
		}
	}

	const sbomID = "6f2b525a-fbde-5b43-aa92-ac06a3f7220d"
	querier := &fakeSBOMVulnQuerier{
		items: []dto.VulnerabilityListItem{
			{VulnID: "CVE-2024-0001", SSVCExploitation: "active"},
			{VulnID: "CVE-2024-0002", SSVCExploitation: "poc"},
		},
	}
	mux.HandleFunc("GET /api/v1/sboms/{id}/vulnerabilities", sbomVulnerabilitiesHandler(querier))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/sboms/"+sbomID+"/vulnerabilities?ssvc_exploitation=active", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "CVE-2024-0001") || strings.Contains(rec.Body.String(), "CVE-2024-0002") {
		t.Fatalf("unexpected sbom ssvc filter response (%d): %s", rec.Code, rec.Body.String())
	}

	querier.called = false
	recBad := httptest.NewRecorder()
	mux.ServeHTTP(recBad, httptest.NewRequest(http.MethodGet, "/api/v1/sboms/"+sbomID+"/vulnerabilities?ssvc_exploitation=bogus", nil))
	if recBad.Code != http.StatusBadRequest || querier.called {
		t.Fatalf("invalid ssvc_exploitation: code=%d called=%v, want 400", recBad.Code, querier.called)
	}
}
