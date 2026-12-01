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
