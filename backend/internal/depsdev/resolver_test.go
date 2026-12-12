package depsdev

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestExtractPackageVersion(t *testing.T) {
	tests := []struct {
		purl string
		want PackageVersion
		ok   bool
	}{
		{"pkg:maven/com.google.code.findbugs/jsr305@3.0.2", PackageVersion{"MAVEN", "com.google.code.findbugs:jsr305", "3.0.2"}, true},
		{"pkg:maven/com.google.code.findbugs/jsr305@3.0.2?classifier=sources#lib", PackageVersion{"MAVEN", "com.google.code.findbugs:jsr305", "3.0.2"}, true},
		{"pkg:npm/%40scope/name@1.2.3", PackageVersion{"NPM", "@scope/name", "1.2.3"}, true},
		{"pkg:npm/@scope/name@1.2.3", PackageVersion{"NPM", "@scope/name", "1.2.3"}, true},
		{"pkg:pypi/My_Pkg.Name@1.0.0", PackageVersion{"PYPI", "my-pkg-name", "1.0.0"}, true},
		{"pkg:golang/github.com/x/y@v1.2.3", PackageVersion{"GO", "github.com/x/y", "v1.2.3"}, true},
		{"pkg:cargo/unicode-ident@1.0.12", PackageVersion{"CARGO", "unicode-ident", "1.0.12"}, true},
		{"pkg:nuget/Newtonsoft.Json@13.0.3", PackageVersion{"NUGET", "newtonsoft.json", "13.0.3"}, true},
		{"pkg:composer/vendor/name@1.0.0", PackageVersion{}, false},
		{"pkg:maven/com.google.code.findbugs/jsr305", PackageVersion{}, false},
		{"pkg:cargo/foo@unknown", PackageVersion{}, false},
		{"pkg:cargo/foo@1.0,2.0", PackageVersion{}, false},
		{"pkg:cargo/foo@1.0 2.0", PackageVersion{}, false},
		{"pkg:npm/foo/bar@1.0.0", PackageVersion{}, false},
		{"pkg:npm/lodash@..", PackageVersion{}, false},
		{"pkg:npm/lodash@.", PackageVersion{}, false},
		{"pkg:npm/lodash@../evil", PackageVersion{}, false},
		{"pkg:pypi/requests@..", PackageVersion{}, false},
		{"pkg:nuget/Moq@..", PackageVersion{}, false},
		{"pkg:cargo/foo@..", PackageVersion{}, false},
		{"pkg:golang/github.com/x/y@..", PackageVersion{}, false},
		{"pkg:maven/a/b@..", PackageVersion{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.purl, func(t *testing.T) {
			got, ok := ExtractPackageVersion(tt.purl)
			if ok != tt.ok || got != tt.want {
				t.Fatalf("ExtractPackageVersion(%q) = (%+v, %v), want (%+v, %v)", tt.purl, got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestNormalizeLicenses(t *testing.T) {
	tests := []struct {
		name     string
		licenses []string
		want     string
	}{
		{"single", []string{"Apache-2.0"}, "Apache-2.0"},
		{"compound single", []string{"Unicode-DFS-2016 AND (Apache-2.0 OR MIT)"}, "Unicode-DFS-2016 AND (Apache-2.0 OR MIT)"},
		{"multiple", []string{"MIT OR Apache-2.0", "BSD-3-Clause"}, "(MIT OR Apache-2.0) AND BSD-3-Clause"},
		{"multiple compound with outer parens on parts", []string{"(MIT) OR (Apache-2.0)", "GPL-3.0-only"}, "((MIT) OR (Apache-2.0)) AND GPL-3.0-only"},
		{"multiple compound with newlines", []string{"MIT\nOR\nApache-2.0", "GPL-3.0-only"}, "(MIT\nOR\nApache-2.0) AND GPL-3.0-only"},
		{"multiple compound without spaces around parens", []string{"(MIT)OR(Apache-2.0)", "GPL-3.0-only"}, "((MIT)OR(Apache-2.0)) AND GPL-3.0-only"},
		{"non-standard", []string{"non-standard"}, ""},
		{"empty entries", []string{"", "  "}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := NormalizeLicenses(tt.licenses); got != tt.want {
				t.Fatalf("NormalizeLicenses(%v) = %q, want %q", tt.licenses, got, tt.want)
			}
		})
	}
}

func TestResolveAndCache(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != http.MethodGet {
			t.Fatalf("unexpected method %s", r.Method)
		}
		switch r.URL.Path {
		case "/v3/systems/maven/packages/com.google.code.findbugs:jsr305/versions/3.0.2", "/v3/systems/maven/packages/com.google.code.findbugs%3Ajsr305/versions/3.0.2":
			_, _ = w.Write([]byte(`{"licenses":["Apache-2.0"]}`))
		case "/v3/systems/cargo/packages/private/versions/1.0.0":
			_, _ = w.Write([]byte(`{"licenses":["non-standard"]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	r := NewResolverWithBaseURL(srv.URL)
	ctx := context.Background()
	if got := r.Resolve(ctx, "pkg:maven/com.google.code.findbugs/jsr305@3.0.2"); got != "Apache-2.0" {
		t.Fatalf("maven resolve = %q, want Apache-2.0", got)
	}
	if got := r.Resolve(ctx, "pkg:cargo/private@1.0.0"); got != "" {
		t.Fatalf("non-standard resolve = %q, want empty", got)
	}
	if got := r.Resolve(ctx, "pkg:cargo/missing@1.0.0"); got != "" {
		t.Fatalf("missing resolve = %q, want empty", got)
	}
	before := calls
	r.Resolve(ctx, "pkg:maven/com.google.code.findbugs/jsr305@3.0.2")
	r.Resolve(ctx, "pkg:cargo/private@1.0.0")
	r.Resolve(ctx, "pkg:cargo/missing@1.0.0")
	if calls != before {
		t.Fatalf("expected cached positive and negative results, got %d extra calls", calls-before)
	}

	entries := r.CacheEntries()
	if entries["MAVEN:com.google.code.findbugs:jsr305@3.0.2"] != "Apache-2.0" {
		t.Fatalf("cache missing positive entry: %v", entries)
	}
	if v := entries["CARGO:missing@1.0.0"]; v != "!not-published" {
		t.Fatalf("404 must be cached with its reason, got %q", v)
	}
	if v := entries["CARGO:private@1.0.0"]; v != "!no-license-upstream" {
		t.Fatalf("license-less version must be cached with its reason, got %q", v)
	}
	for purl, want := range map[string]string{
		"pkg:cargo/missing@1.0.0":                         "not-published",
		"pkg:cargo/private@1.0.0":                         "no-license-upstream",
		"pkg:maven/com.google.code.findbugs/jsr305@3.0.2": "",
	} {
		if handled, reason, latest := r.Explain(purl); !handled || reason != want || latest {
			t.Errorf("Explain(%s) = (%v, %q, %v), want (true, %q, false)", purl, handled, reason, latest, want)
		}
	}
	if handled, _, _ := r.Explain("pkg:composer/vendor/name@1.0.0"); handled {
		t.Error("composer is not a deps.dev ecosystem")
	}
}

func TestPreloadCache(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("deps.dev must not be called for preloaded entries: %s", r.URL.Path)
	}))
	defer srv.Close()

	r := NewResolverWithBaseURL(srv.URL)
	r.PreloadCache(map[string]string{"PYPI:requests@2.31.0": "Apache-2.0"})
	if got := r.Resolve(context.Background(), "pkg:pypi/requests@2.31.0"); got != "Apache-2.0" {
		t.Fatalf("preloaded resolve = %q, want Apache-2.0", got)
	}
}

func TestResolveBatch(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != http.MethodPost || r.URL.Path != "/v3alpha/versionbatch" {
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		_, _ = w.Write([]byte(`{
			"responses":[
				{"request":{"versionKey":{"system":"MAVEN","name":"com.google.code.findbugs:jsr305","version":"3.0.2"}},"version":{"licenses":["Apache-2.0"]}},
				{"request":{"versionKey":{"system":"CARGO","name":"unicode-ident","version":"1.0.12"}},"version":{"licenses":["Unicode-DFS-2016 AND (Apache-2.0 OR MIT)"]}},
				{"request":{"versionKey":{"system":"PYPI","name":"unknown","version":"1.0.0"}},"version":{"licenses":[]}},
				{"request":{"versionKey":{"system":"NPM","name":"private-pkg","version":"1.0.0"}},"version":null},
				{"request":{"versionKey":{"system":"MAVEN","name":"jakarta.xml.bind:jakarta.xml.bind-api","version":"4.0.2"}},"version":{"licenses":["non-standard"],"licenseDetails":[{"license":"Eclipse Distribution License - v 1.0","spdx":"non-standard"}]}}
			]
		}`))
	}))
	defer srv.Close()

	r := NewResolverWithBaseURL(srv.URL)
	purls := []string{
		"pkg:maven/com.google.code.findbugs/jsr305@3.0.2",
		"pkg:cargo/unicode-ident@1.0.12",
		"pkg:pypi/unknown@1.0.0",
		"pkg:composer/vendor/name@1.0.0",
		"pkg:maven/jakarta.xml.bind/jakarta.xml.bind-api@4.0.2",
		"pkg:npm/private-pkg@1.0.0",
	}
	got := r.ResolveBatch(context.Background(), purls)
	want := map[string]string{
		"pkg:maven/com.google.code.findbugs/jsr305@3.0.2":       "Apache-2.0",
		"pkg:cargo/unicode-ident@1.0.12":                        "Unicode-DFS-2016 AND (Apache-2.0 OR MIT)",
		"pkg:pypi/unknown@1.0.0":                                "",
		"pkg:maven/jakarta.xml.bind/jakarta.xml.bind-api@4.0.2": "BSD-3-Clause",
		"pkg:npm/private-pkg@1.0.0":                             "",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ResolveBatch() = %v, want %v", got, want)
	}
	if _, reason, _ := r.Explain("pkg:npm/private-pkg@1.0.0"); reason != "not-published" {
		t.Errorf("null version in batch must mean not-published, got %q", reason)
	}
	if _, reason, _ := r.Explain("pkg:pypi/unknown@1.0.0"); reason != "no-license-upstream" {
		t.Errorf("empty licenses in batch must mean no-license-upstream, got %q", reason)
	}
	before := calls
	got = r.ResolveBatch(context.Background(), purls)
	if calls != before {
		t.Fatalf("expected batch cache hits, got %d extra calls", calls-before)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("cached ResolveBatch() = %v, want %v", got, want)
	}
}

func TestNormalizeLicenseDetails(t *testing.T) {
	d := func(lic, spdx string) licenseDetail { return licenseDetail{License: lic, SPDX: spdx} }
	cases := []struct {
		name    string
		details []licenseDetail
		want    string
	}{
		{"mapped by deps.dev", []licenseDetail{d("Apache License 2.0", "Apache-2.0")}, "Apache-2.0"},
		{"raw text recovered", []licenseDetail{d("The MIT License", "non-standard")}, "MIT"},
		// One unmapped entry no longer discards the mapped one.
		{"mixed", []licenseDetail{d("Eclipse Public License - Version 2.0", "non-standard"), d("Apache Software License - Version 2.0", "Apache-2.0")}, "EPL-2.0 AND Apache-2.0"},
		{"deprecated SPDX from deps.dev", []licenseDetail{d("EPL 2.0", "non-standard"), d("GPL2 w/ CPE", "GPL-2.0-with-classpath-exception")}, "EPL-2.0 AND GPL-2.0-with-classpath-exception"},
		{"unrecognised name becomes LicenseRef", []licenseDetail{d("Remix Icon License 1.0", "non-standard")}, "LicenseRef-Remix-Icon-License-1.0"},
		{"or-expression in raw text", []licenseDetail{d("Universal Permissive License 1.0 or Apache License 2.0", "non-standard")}, "UPL-1.0 OR Apache-2.0"},
		{"compound parts are parenthesised", []licenseDetail{d("x", "MIT OR Apache-2.0"), d("BSD New license", "non-standard")}, "(MIT OR Apache-2.0) AND BSD-3-Clause"},
		{"duplicates collapse", []licenseDetail{d("MIT", "MIT"), d("The MIT License", "non-standard")}, "MIT"},
		// Nothing usable: stays unresolved (NOASSERTION).
		{"url only", []licenseDetail{d("https://aka.ms/deprecateLicenseUrl", "non-standard")}, ""},
		{"non-standard only", []licenseDetail{d("non-standard", "non-standard")}, ""},
		{"empty", nil, ""},
	}
	for _, c := range cases {
		if got := NormalizeLicenseDetails(c.details); got != c.want {
			t.Errorf("%s: NormalizeLicenseDetails() = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestExtractPackage_Versionless(t *testing.T) {
	cases := []struct {
		purl string
		want PackageVersion
		ok   bool
	}{
		{"pkg:pypi/requests", PackageVersion{System: "PYPI", Name: "requests"}, true},
		{"pkg:maven/org.springframework.boot/spring-boot-starter-web@unknown", PackageVersion{System: "MAVEN", Name: "org.springframework.boot:spring-boot-starter-web"}, true},
		{"pkg:maven/org.example/app@${project.version}", PackageVersion{System: "MAVEN", Name: "org.example:app"}, true},
		{"pkg:pypi/flask@3.0.0", PackageVersion{System: "PYPI", Name: "flask", Version: "3.0.0"}, true},
		// A placeholder in the coordinates is not a real package.
		{"pkg:maven/${project.groupId}/svc@unknown", PackageVersion{}, false},
		{"pkg:composer/vendor/name", PackageVersion{}, false},
		// Versions unsafe for a URL path are rejected, not blanked to default version.
		{"pkg:npm/left-pad@file:../left-pad", PackageVersion{}, false},
		{"pkg:npm/lodash@..", PackageVersion{}, false},
		{"pkg:npm/lodash@.", PackageVersion{}, false},
		{"pkg:npm/lodash@../evil", PackageVersion{}, false},
		{"pkg:npm/lodash@1.0/2", PackageVersion{}, false},
		{"pkg:npm/lodash@1.0\\2", PackageVersion{}, false},
	}
	for _, c := range cases {
		got, ok := extractPackage(c.purl)
		if ok != c.ok || got != c.want {
			t.Errorf("extractPackage(%q) = %+v, %v; want %+v, %v", c.purl, got, ok, c.want, c.ok)
		}
		// The exact-version API keeps rejecting versionless purls.
		if _, ok := ExtractPackageVersion(c.purl); ok && c.want.Version == "" {
			t.Errorf("ExtractPackageVersion(%q) accepted a versionless purl", c.purl)
		}
	}
}

func TestResolveBatch_VersionlessUsesDefaultVersion(t *testing.T) {
	packageCalls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v3/systems/pypi/packages/requests":
			packageCalls++
			_, _ = w.Write([]byte(`{"versions":[
				{"versionKey":{"system":"PYPI","name":"requests","version":"2.31.0"},"isDefault":false},
				{"versionKey":{"system":"PYPI","name":"requests","version":"2.34.2"},"isDefault":true}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v3/systems/maven/packages/org.example:gone":
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPost && r.URL.Path == "/v3alpha/versionbatch":
			body, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(body), `"2.34.2"`) {
				t.Errorf("batch did not ask for the default version: %s", body)
			}
			_, _ = w.Write([]byte(`{"responses":[
				{"request":{"versionKey":{"system":"PYPI","name":"requests","version":"2.34.2"}},"version":{"licenses":["Apache-2.0"]}}]}`))
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	r := NewResolverWithBaseURL(srv.URL)
	purls := []string{"pkg:pypi/requests", "pkg:pypi/Requests@unknown", "pkg:maven/org.example/gone@unknown"}
	got := r.ResolveBatch(context.Background(), purls)
	want := map[string]string{
		"pkg:pypi/requests":                  "Apache-2.0",
		"pkg:pypi/Requests@unknown":          "Apache-2.0",
		"pkg:maven/org.example/gone@unknown": "",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ResolveBatch() = %v, want %v", got, want)
	}
	if packageCalls != 1 {
		t.Fatalf("default version looked up %d times, want 1", packageCalls)
	}
	entries := r.CacheEntries()
	if entries["PYPI:requests@*"] != "Apache-2.0" || entries["PYPI:requests@2.34.2"] != "Apache-2.0" {
		t.Fatalf("cache missing wildcard or concrete entry: %v", entries)
	}
	if _, reason, latest := r.Explain("pkg:maven/org.example/gone@unknown"); reason != "not-published" || !latest {
		t.Errorf("unknown package without version: reason %q latest %v", reason, latest)
	}
	if _, reason, latest := r.Explain("pkg:pypi/requests"); reason != "" || !latest {
		t.Errorf("versionless resolved package: reason %q latest %v", reason, latest)
	}
	// Second call is served from the cache.
	if got := r.Resolve(context.Background(), "pkg:pypi/requests"); got != "Apache-2.0" || packageCalls != 1 {
		t.Fatalf("cached Resolve = %q (package calls %d)", got, packageCalls)
	}
}

func TestTransientFailureIsRetried(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"licenses":["Apache-2.0"]}`))
	}))
	defer srv.Close()

	r := NewResolverWithBaseURL(srv.URL)
	ctx := context.Background()
	if got := r.Resolve(ctx, "pkg:maven/com.example/flaky@1.0.0"); got != "" {
		t.Fatalf("503: got %q, want empty", got)
	}
	if _, found := r.LoadValue("MAVEN:com.example:flaky@1.0.0"); found {
		t.Fatal("503 must not be cached")
	}
	if got := r.Resolve(ctx, "pkg:maven/com.example/flaky@1.0.0"); got != "Apache-2.0" {
		t.Errorf("retry: got %q, want Apache-2.0", got)
	}
}

// Responses larger than maxResponseSize are cut off and fail to decode, like
// any other unreadable response: no license, and nothing cached.
func TestOversizedResponseIsNotDecoded(t *testing.T) {
	padding := strings.Repeat("x", maxResponseSize)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v3/systems/npm/packages/huge-version/versions/1.0.0":
			_, _ = fmt.Fprintf(w, `{"licenses":["MIT"],"padding":%q}`, padding)
		case "/v3/systems/npm/packages/huge-package":
			_, _ = fmt.Fprintf(w, `{"versions":[{"versionKey":{"version":"1.0.0"},"isDefault":true}],"padding":%q}`, padding)
		case "/v3/systems/npm/packages/huge-package/versions/1.0.0":
			_, _ = w.Write([]byte(`{"licenses":["MIT"]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	r := NewResolverWithBaseURL(srv.URL)
	ctx := context.Background()
	for _, purl := range []string{"pkg:npm/huge-version@1.0.0", "pkg:npm/huge-package"} {
		if got := r.Resolve(ctx, purl); got != "" {
			t.Errorf("Resolve(%s) = %q, want empty for an oversized response", purl, got)
		}
	}
	if entries := r.CacheEntries(); len(entries) != 0 {
		t.Errorf("oversized responses must not be cached, got %v", entries)
	}
}

// An oversized batch page counts as a failed batch, so the versions are
// looked up one by one instead.
func TestResolveBatch_OversizedPageFallsBackToSingleLookups(t *testing.T) {
	padding := strings.Repeat("x", maxResponseSize)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v3alpha/versionbatch":
			_, _ = fmt.Fprintf(w, `{"responses":[{"request":{"versionKey":{"system":"NPM","name":"left-pad","version":"1.3.0"}},"version":{"licenses":["Apache-2.0"]}}],"padding":%q}`, padding)
		case "/v3/systems/npm/packages/left-pad/versions/1.3.0":
			_, _ = w.Write([]byte(`{"licenses":["MIT"]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	r := NewResolverWithBaseURL(srv.URL)
	got := r.ResolveBatch(context.Background(), []string{"pkg:npm/left-pad@1.3.0"})
	if got["pkg:npm/left-pad@1.3.0"] != "MIT" {
		t.Fatalf("ResolveBatch() = %v, want the license from the single lookup (MIT)", got)
	}
}

// A server whose pagination never ends must not keep the batch loop running.
// What was answered is kept; the rest stays unresolved and uncached so it is
// retried later.
func TestResolveBatch_PaginationIsBounded(t *testing.T) {
	purls := []string{"pkg:npm/a@1.0.0", "pkg:npm/b@1.0.0", "pkg:npm/c@1.0.0"}
	tests := []struct {
		name      string
		token     func(page int32) string
		wantCalls int32
	}{
		// Stopped as soon as the token comes back unchanged.
		{"repeated token", func(int32) string { return "same" }, 2},
		// A fresh token on every page: stopped after one page per version.
		{"endless tokens", func(page int32) string { return fmt.Sprintf("page-%d", page) }, int32(len(purls))},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				page := calls.Add(1)
				_, _ = fmt.Fprintf(w, `{"responses":[{"request":{"versionKey":{"system":"NPM","name":"a","version":"1.0.0"}},"version":{"licenses":["MIT"]}}],"nextPageToken":%q}`, tc.token(page))
			}))
			defer srv.Close()

			// Without a bound the loop only ends when the context does.
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			r := NewResolverWithBaseURL(srv.URL)
			got := r.ResolveBatch(ctx, purls)

			if n := calls.Load(); n != tc.wantCalls {
				t.Errorf("batch requests = %d, want %d", n, tc.wantCalls)
			}
			want := map[string]string{"pkg:npm/a@1.0.0": "MIT", "pkg:npm/b@1.0.0": "", "pkg:npm/c@1.0.0": ""}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("ResolveBatch() = %v, want %v", got, want)
			}
			if _, found := r.LoadValue("NPM:b@1.0.0"); found {
				t.Error("a version the server never answered must not be cached")
			}
		})
	}
}

// countingTransport counts the requests a resolver sends, including those that
// never reach a server.
type countingTransport struct{ requests atomic.Int32 }

func (c *countingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	c.requests.Add(1)
	return http.DefaultTransport.RoundTrip(req)
}

// When deps.dev is rate-limiting, failing or unreachable, the batch is not
// replayed as one request per version: that only repeats the failure, at the
// limiter's 2 requests a second (5,000 versions take over 40 minutes). Nothing
// is cached, so the versions are retried on a later ingest.
func TestResolveBatch_UnavailableDoesNotFallBack(t *testing.T) {
	purls := []string{"pkg:npm/a@1.0.0", "pkg:npm/b@1.0.0", "pkg:npm/c@1.0.0"}
	for _, tc := range []struct {
		name   string
		status int // 0: the server is gone
	}{
		{"rate limited", http.StatusTooManyRequests},
		{"unavailable", http.StatusServiceUnavailable},
		{"internal error", http.StatusInternalServerError},
		{"unreachable", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
			}))
			if tc.status == 0 {
				srv.Close()
			} else {
				defer srv.Close()
			}
			transport := &countingTransport{}
			r := NewResolverWithBaseURL(srv.URL)
			r.httpClient.Transport = transport

			got := r.ResolveBatch(context.Background(), purls)

			if n := transport.requests.Load(); n != 1 {
				t.Errorf("requests = %d, want 1 (the batch, no per-version lookups)", n)
			}
			for _, purl := range purls {
				if got[purl] != "" {
					t.Errorf("ResolveBatch()[%s] = %q, want empty", purl, got[purl])
				}
			}
			if entries := r.CacheEntries(); len(entries) != 0 {
				t.Errorf("nothing may be cached when deps.dev did not answer, got %v", entries)
			}
		})
	}
}

// A failed later page keeps what the earlier pages answered. When deps.dev
// is unavailable, the rest stays unanswered; when it sent something that
// cannot be read, only the versions still unanswered are looked up one by one.
func TestResolveBatch_FailedPageKeepsEarlierAnswers(t *testing.T) {
	purls := []string{"pkg:npm/a@1.0.0", "pkg:npm/b@1.0.0", "pkg:npm/c@1.0.0"}
	for _, tc := range []struct {
		name       string
		page2      func(w http.ResponseWriter)
		wantSingle []string
		want       map[string]string
	}{
		{
			name:  "rate limited",
			page2: func(w http.ResponseWriter) { w.WriteHeader(http.StatusTooManyRequests) },
			want:  map[string]string{"pkg:npm/a@1.0.0": "MIT", "pkg:npm/b@1.0.0": "", "pkg:npm/c@1.0.0": ""},
		},
		{
			name:       "unreadable",
			page2:      func(w http.ResponseWriter) { _, _ = w.Write([]byte(`{"responses":`)) },
			wantSingle: []string{"b", "c"},
			want:       map[string]string{"pkg:npm/a@1.0.0": "MIT", "pkg:npm/b@1.0.0": "Apache-2.0", "pkg:npm/c@1.0.0": "Apache-2.0"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var pages atomic.Int32
			var mu sync.Mutex
			var single []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v3alpha/versionbatch" {
					if pages.Add(1) == 1 {
						_, _ = w.Write([]byte(`{"responses":[{"request":{"versionKey":{"system":"NPM","name":"a","version":"1.0.0"}},"version":{"licenses":["MIT"]}}],"nextPageToken":"page-2"}`))
						return
					}
					tc.page2(w)
					return
				}
				name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v3/systems/npm/packages/"), "/versions/1.0.0")
				mu.Lock()
				single = append(single, name)
				mu.Unlock()
				_, _ = w.Write([]byte(`{"licenses":["Apache-2.0"]}`))
			}))
			defer srv.Close()

			r := NewResolverWithBaseURL(srv.URL)
			got := r.ResolveBatch(context.Background(), purls)

			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("ResolveBatch() = %v, want %v", got, tc.want)
			}
			mu.Lock()
			sort.Strings(single)
			mu.Unlock()
			if !reflect.DeepEqual(single, tc.wantSingle) {
				t.Errorf("per-version lookups = %v, want %v", single, tc.wantSingle)
			}
			if lic, _, found := r.Load("NPM:a@1.0.0"); !found || lic != "MIT" {
				t.Errorf("the answer from page 1 must be cached, got %q (found %v)", lic, found)
			}
		})
	}
}

// A batch request deps.dev rejects, here a 404 as if the alpha endpoint were
// retired, still falls back to one lookup per version.
func TestResolveBatch_RejectedBatchFallsBackToSingleLookups(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v3alpha/versionbatch":
			w.WriteHeader(http.StatusNotFound)
		case "/v3/systems/npm/packages/left-pad/versions/1.3.0":
			_, _ = w.Write([]byte(`{"licenses":["MIT"]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	r := NewResolverWithBaseURL(srv.URL)
	got := r.ResolveBatch(context.Background(), []string{"pkg:npm/left-pad@1.3.0"})
	if got["pkg:npm/left-pad@1.3.0"] != "MIT" {
		t.Fatalf("ResolveBatch() = %v, want the license from the single lookup (MIT)", got)
	}
}

func TestValidVersion(t *testing.T) {
	tests := []struct {
		version string
		want    bool
	}{
		{"1.0.0", true},
		{"v2.1.0", true},
		{"", false},
		{".", false},
		{"..", false},
		{"../evil", false},
		{"1.0/2", false},
		{"1.0\\2", false},
		{"unknown", false},
		{"UNKNOWN", false},
		{"${version}", false},
		{"1.0,2.0", false},
		{"1.0 2.0", false},
	}
	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			if got := validVersion(tt.version); got != tt.want {
				t.Errorf("validVersion(%q) = %v, want %v", tt.version, got, tt.want)
			}
		})
	}
}

func TestResolve_InvalidVersion_NoTraversal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "..") || strings.HasSuffix(r.URL.Path, "/.") {
			t.Errorf("unexpected request with path traversal: %s", r.URL.Path)
			http.Error(w, "traversal detected", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	r := NewResolverWithBaseURL(srv.URL)
	ctx := context.Background()

	invalidPURLs := []string{
		"pkg:npm/lodash@..",
		"pkg:npm/lodash@.",
		"pkg:npm/lodash@../evil",
		"pkg:pypi/requests@..",
		"pkg:nuget/Moq@..",
		"pkg:cargo/foo@..",
		"pkg:golang/github.com/x/y@..",
		"pkg:maven/a/b@..",
	}

	for _, purl := range invalidPURLs {
		t.Run(purl, func(t *testing.T) {
			_ = r.Resolve(ctx, purl)
		})
	}

	// Directly testing fetchLicense with invalid versions
	invalidVersions := []string{".", "..", "../evil", "evil/..", "1/2", "1\\2", ""}
	for _, v := range invalidVersions {
		pv := PackageVersion{System: "NPM", Name: "lodash", Version: v}
		if got := r.fetchLicense(ctx, pv); got != "" {
			t.Errorf("fetchLicense(%+v) = %q, want empty", pv, got)
		}
	}
}

func TestResolve_MalformedVersion_NoDefaultVersionRequest(t *testing.T) {
	var requestedPaths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestedPaths = append(requestedPaths, r.Method+" "+r.URL.Path)
		// If a default-version request were erroneously sent, answer with a dummy default version.
		if strings.HasPrefix(r.URL.Path, "/v3/systems/npm/packages/") && !strings.Contains(r.URL.Path, "/versions/") {
			_, _ = w.Write([]byte(`{"versions":[{"versionKey":{"system":"NPM","name":"lodash","version":"4.17.21"},"isDefault":true}]}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	r := NewResolverWithBaseURL(srv.URL)
	ctx := context.Background()

	purls := []string{
		"pkg:npm/left-pad@file:../left-pad",
		"pkg:npm/lodash@..",
	}

	for _, purl := range purls {
		if got := r.Resolve(ctx, purl); got != "" {
			t.Errorf("Resolve(%q) = %q, want empty (unresolved)", purl, got)
		}
		if handled, reason, latest := r.Explain(purl); handled {
			t.Errorf("Explain(%q) handled = true (%q, latest=%v), want false", purl, reason, latest)
		}
	}

	batchResult := r.ResolveBatch(ctx, purls)
	for _, purl := range purls {
		if got := batchResult[purl]; got != "" {
			t.Errorf("ResolveBatch(%q) = %q, want empty (unresolved)", purl, got)
		}
	}

	if len(requestedPaths) != 0 {
		t.Errorf("expected no requests (especially no default-version request), but server received: %v", requestedPaths)
	}
}
