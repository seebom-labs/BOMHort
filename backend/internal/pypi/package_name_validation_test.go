package pypi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestExtractPyPIPackage_RejectsMalformedAndDotSegmentNames(t *testing.T) {
	tests := []struct {
		name string
		purl string
	}{
		{"double dot segment", "pkg:pypi/..@1.0.0"},
		{"single dot segment", "pkg:pypi/.@1.0.0"},
		{"percent-encoded double dot", "pkg:pypi/%2e%2e@1.0.0"},
		{"consecutive dots in name", "pkg:pypi/foo..bar@1.0.0"},
		{"single hyphen normalized name", "pkg:pypi/-@1.0.0"},
		{"invalid percent encoding in name", "pkg:pypi/foo%ZZbar@1.0.0"},
		{"invalid percent encoding in version", "pkg:pypi/requests@1.0%ZZ0"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			name, version, ok := ExtractPyPIPackage(tc.purl)
			if ok || name != "" || version != "" {
				t.Errorf("ExtractPyPIPackage(%q) = (%q, %q, %v), want (\"\", \"\", false)",
					tc.purl, name, version, ok)
			}
		})
	}
}

func TestResolve_MalformedPackageNameMakesNoRequest(t *testing.T) {
	var requested []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested = append(requested, r.Method+" "+r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	r := NewResolverWithBaseURL(srv.URL)
	ctx := context.Background()

	invalidPURLs := []string{
		"pkg:pypi/..@1.0.0",
		"pkg:pypi/.@1.0.0",
		"pkg:pypi/%2e%2e@1.0.0",
		"pkg:pypi/foo..bar@1.0.0",
		"pkg:pypi/foo%ZZbar@1.0.0",
	}

	for _, purl := range invalidPURLs {
		if got := r.Resolve(ctx, purl); got != "" {
			t.Errorf("Resolve(%q) = %q, want empty string", purl, got)
		}
		if handled, _, _ := r.Explain(purl); handled {
			t.Errorf("Explain(%q) handled = true, want false", purl)
		}
	}

	if len(requested) != 0 {
		t.Errorf("expected no outbound HTTP requests for malformed PURLs, got: %v", requested)
	}
}
