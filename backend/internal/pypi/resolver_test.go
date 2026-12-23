package pypi

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExtractPyPIPackage(t *testing.T) {
	tests := []struct {
		purl, name, version string
		ok                  bool
	}{
		{"pkg:pypi/requests@2.31.0", "requests", "2.31.0", true},
		{"pkg:pypi/Typing_Extensions@4.0.0", "typing-extensions", "4.0.0", true},
		{"pkg:pypi/zope.interface@6.0", "zope-interface", "6.0", true},
		{"pkg:pypi/requests", "requests", "", true},
		{"pkg:pypi/requests@unknown", "requests", "", true},
		{"pkg:pypi/requests@${version}", "", "", false},
		{"pkg:pypi/requests@..", "", "", false},
		{"pkg:pypi/requests@.", "", "", false},
		{"pkg:pypi/requests@../evil", "", "", false},
		{"pkg:pypi/a/b@1.0", "", "", false},
		{"pkg:npm/requests@1.0", "", "", false},
	}
	for _, tc := range tests {
		name, version, ok := ExtractPyPIPackage(tc.purl)
		if name != tc.name || version != tc.version || ok != tc.ok {
			t.Errorf("ExtractPyPIPackage(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.purl, name, version, ok, tc.name, tc.version, tc.ok)
		}
	}
}

func TestExpression(t *testing.T) {
	tests := []struct {
		name        string
		expr, field string
		classifiers []string
		want        string
	}{
		{"PEP 639 expression wins", "MIT OR Apache-2.0", "BSD", nil, "MIT OR Apache-2.0"},
		{"short license field", "", "Apache 2.0", []string{"License :: OSI Approved :: Apache Software License"}, "Apache-2.0"},
		{"free-text field normalised", "", "PSF license", nil, "PSF-2.0"},
		{"classifier when field is empty", "", "", []string{"License :: OSI Approved :: MIT License"}, "MIT"},
		{"classifier when field is UNKNOWN", "", "UNKNOWN", []string{"License :: OSI Approved :: MIT License"}, "MIT"},
		{"classifier beats unmappable field", "", "BSD", []string{"License :: OSI Approved :: BSD License", "License :: OSI Approved :: MIT License"}, "MIT"},
		{"several mapped classifiers are joined with AND", "", "", []string{
			"License :: OSI Approved :: MIT License",
			"License :: OSI Approved :: Mozilla Public License 2.0 (MPL 2.0)",
		}, "MIT AND MPL-2.0"},
		{"pasted license text is ignored", "", "Copyright (c) 2020\nPermission is hereby granted", []string{"License :: OSI Approved :: MIT License"}, "MIT"},
		{"unversioned field is kept, not guessed", "", "BSD", nil, "BSD"},
		{"unversioned classifier is not guessed", "", "", []string{"License :: OSI Approved :: BSD License"}, "LicenseRef-BSD-License"},
		{"GPL classifier keeps its version semantics", "", "", []string{"License :: OSI Approved :: GNU General Public License v2 or later (GPLv2+)"}, "GPL-2.0-or-later"},
		{"unmappable classifier kept as LicenseRef", "", "", []string{"License :: Public Domain"}, "LicenseRef-Public-Domain"},
		{"proprietary classifier", "", "", []string{"License :: Other/Proprietary License"}, "LicenseRef-proprietary"},
		{"category-only classifier names no license", "", "", []string{"License :: OSI Approved"}, ""},
		{"nothing declared", "", "", nil, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Expression(tc.expr, tc.field, tc.classifiers); got != tc.want {
				t.Errorf("Expression() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestResolve(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		switch r.URL.Path {
		case "/typing-extensions/4.0.0/json":
			_, _ = w.Write([]byte(`{"info":{"license":"PSF","classifiers":["License :: OSI Approved :: Python Software Foundation License"]}}`))
		case "/requests/json":
			_, _ = w.Write([]byte(`{"info":{"license":"Apache-2.0"}}`))
		case "/nolicense/1.0/json":
			_, _ = w.Write([]byte(`{"info":{"license":"UNKNOWN","classifiers":[]}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	r := NewResolverWithBaseURL(srv.URL)
	ctx := context.Background()
	tests := []struct {
		purl, want, reason string
		latest             bool
	}{
		{"pkg:pypi/Typing_Extensions@4.0.0", "PSF-2.0", "", false},
		{"pkg:pypi/requests@unknown", "Apache-2.0", "", true},
		{"pkg:pypi/nolicense@1.0", "", "no-license-upstream", false},
		{"pkg:pypi/internal-tool@0.1.0", "", "not-published", false},
	}
	for _, tc := range tests {
		if got := r.Resolve(ctx, tc.purl); got != tc.want {
			t.Errorf("Resolve(%s) = %q, want %q", tc.purl, got, tc.want)
		}
		handled, reason, latest := r.Explain(tc.purl)
		if !handled || reason != tc.reason || latest != tc.latest {
			t.Errorf("Explain(%s) = (%v, %q, %v), want (true, %q, %v)", tc.purl, handled, reason, latest, tc.reason, tc.latest)
		}
	}
	before := calls
	for _, tc := range tests {
		r.Resolve(ctx, tc.purl)
	}
	if calls != before {
		t.Errorf("expected cache hits, got %d extra calls", calls-before)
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
		_, _ = w.Write([]byte(`{"info":{"license":"MIT"}}`))
	}))
	defer srv.Close()

	r := NewResolverWithBaseURL(srv.URL)
	ctx := context.Background()
	if got := r.Resolve(ctx, "pkg:pypi/flaky@1.0.0"); got != "" {
		t.Fatalf("503: got %q, want empty", got)
	}
	if _, found := r.LoadValue("flaky@1.0.0"); found {
		t.Fatal("503 must not be cached")
	}
	if got := r.Resolve(ctx, "pkg:pypi/flaky@1.0.0"); got != "MIT" {
		t.Errorf("retry: got %q, want MIT", got)
	}
}

// Project documents of packages with many releases run to a few MB and must
// still decode; one larger than maxResponseSize is cut off and treated as an
// unreadable response (no license, nothing cached).
func TestResponseSizeLimit(t *testing.T) {
	tests := []struct {
		name    string
		padding int
		want    string
	}{
		{"just under the limit", maxResponseSize - 1<<10, "MIT"},
		{"over the limit", maxResponseSize, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			padding := strings.Repeat("x", tc.padding)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = fmt.Fprintf(w, `{"info":{"license":"MIT","description":%q}}`, padding)
			}))
			defer srv.Close()

			r := NewResolverWithBaseURL(srv.URL)
			if got := r.Resolve(context.Background(), "pkg:pypi/huge@1.0.0"); got != tc.want {
				t.Fatalf("Resolve() = %q, want %q", got, tc.want)
			}
			if _, found := r.LoadValue("huge@1.0.0"); found != (tc.want != "") {
				t.Fatalf("cached = %v, want %v", found, tc.want != "")
			}
		})
	}
}

func TestResolver_PausesOnOutageAndRetryAfter(t *testing.T) {
	t.Run("503 trips pause after 3 requests", func(t *testing.T) {
		hits := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits++
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer srv.Close()

		r := NewResolverWithBaseURL(srv.URL)
		for i := 0; i < 10; i++ {
			if got := r.Resolve(context.Background(), fmt.Sprintf("pkg:pypi/pkg-%d@1.0.0", i)); got != "" {
				t.Fatalf("got %q, want empty", got)
			}
		}
		if hits != 3 {
			t.Fatalf("requests = %d, want 3", hits)
		}
	})

	t.Run("429 Retry-After pauses on first response", func(t *testing.T) {
		hits := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits++
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
		}))
		defer srv.Close()

		r := NewResolverWithBaseURL(srv.URL)
		for i := 0; i < 5; i++ {
			if got := r.Resolve(context.Background(), fmt.Sprintf("pkg:pypi/rl-%d@1.0.0", i)); got != "" {
				t.Fatalf("got %q, want empty", got)
			}
		}
		if hits != 1 {
			t.Fatalf("requests = %d, want 1", hits)
		}
	})
}
