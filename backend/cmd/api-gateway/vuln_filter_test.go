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
	r := httptest.NewRequest(http.MethodGet, "/x?cluster=a,%20b,,&namespace=ns&project=p&tag=Sandbox,cncf&kind=malicious", nil)
	f, status, _ := noParents(r)
	if status != 0 {
		t.Fatalf("status = %d", status)
	}
	want := clickhouse.VulnFilter{Clusters: []string{"a", "b"}, Namespaces: []string{"ns"}, Projects: []string{"p"}, Tags: []string{"cncf", "sandbox"}, Kind: "malicious"}
	if !reflect.DeepEqual(f, want) {
		t.Fatalf("got %+v, want %+v", f, want)
	}

	rVuln := httptest.NewRequest(http.MethodGet, "/x?kind=vulnerability", nil)
	fVuln, status, _ := noParents(rVuln)
	if status != 0 || fVuln.Kind != "vulnerability" {
		t.Fatalf("got status = %d, kind = %s, want vulnerability", status, fVuln.Kind)
	}

	rInvalid := httptest.NewRequest(http.MethodGet, "/x?kind=invalid", nil)
	_, status, msg := noParents(rInvalid)
	if status != http.StatusBadRequest || !strings.Contains(msg, "Invalid kind") {
		t.Fatalf("got status = %d, msg = %q, want 400 with Invalid kind", status, msg)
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
	called  bool
	gotKind string
}

func (f *fakeSBOMVulnQuerier) QuerySBOMVulnerabilities(_ context.Context, _, _, _, _, kind string) ([]dto.VulnerabilityListItem, error) {
	f.called = true
	f.gotKind = kind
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

func TestVulnListHandlerPassesKindFilter(t *testing.T) {
	store := &fakeVulnLister{
		resp: &dto.PaginatedResponse[dto.VulnerabilityListItem]{Data: []dto.VulnerabilityListItem{}},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/vulnerabilities", vulnListHandler(store, noParents, nil))

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/vulnerabilities?kind=malicious", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	if store.gotFilter.Kind != "malicious" {
		t.Fatalf("gotFilter.Kind = %q, want \"malicious\"", store.gotFilter.Kind)
	}
}

func TestSBOMVulnerabilitiesHandlerKindFilter(t *testing.T) {
	const sbomID = "6f2b525a-fbde-5b43-aa92-ac06a3f7220d"
	querier := &fakeSBOMVulnQuerier{
		items: []dto.VulnerabilityListItem{{VulnID: "MAL-2026-0001", FindingKind: "malicious"}},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/sboms/{id}/vulnerabilities", sbomVulnerabilitiesHandler(querier))

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/sboms/"+sbomID+"/vulnerabilities?kind=malicious", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	if querier.gotKind != "malicious" {
		t.Fatalf("gotKind = %q, want \"malicious\"", querier.gotKind)
	}

	querier.called = false
	recBad := httptest.NewRecorder()
	mux.ServeHTTP(recBad, httptest.NewRequest(http.MethodGet, "/api/v1/sboms/"+sbomID+"/vulnerabilities?kind=invalid", nil))
	if recBad.Code != http.StatusBadRequest || querier.called {
		t.Fatalf("invalid kind: code = %d, called = %v; want 400 without querying", recBad.Code, querier.called)
	}
}
