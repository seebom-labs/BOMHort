package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/license"
	"github.com/seebom-labs/bomhort/backend/internal/rulesource"
)

func TestParseInternalFilter(t *testing.T) {
	cases := map[string]struct {
		want string
		ok   bool
	}{
		"":        {"", true},
		"exclude": {"exclude", true},
		"EXCLUDE": {"exclude", true},
		"only":    {"only", true},
		"ONLY":    {"only", true},
		"true":    {"", false},
		"invalid": {"", false},
	}
	for raw, tc := range cases {
		got, ok := parseInternalFilter(raw)
		if got != tc.want || ok != tc.ok {
			t.Errorf("parseInternalFilter(%q) = (%q, %v), want (%q, %v)", raw, got, ok, tc.want, tc.ok)
		}
	}
}

func TestInternalComponentsHandler(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "internal-components.json")
	if err := os.WriteFile(p, []byte(`{
		"description": "Internal namespaces",
		"rules": [{"purl_pattern": "pkg:npm/@acme/*", "license": "LicenseRef-Acme"}]
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	w, err := license.WatchInternalComponents(rulesource.Options{Paths: []string{p}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	internalComponentsHandler(w).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/internal-components", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var got license.InternalComponentsFile
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(got.Rules) != 1 || got.Rules[0].PURLPattern != "pkg:npm/@acme/*" || got.Rules[0].License != "LicenseRef-Acme" {
		t.Errorf("got = %+v", got)
	}

	// Missing file returns empty rules list (200 OK).
	missingW, err := license.WatchInternalComponents(rulesource.Options{Paths: []string{filepath.Join(dir, "missing.json")}})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = missingW.Refresh(context.Background())
	rec = httptest.NewRecorder()
	internalComponentsHandler(missingW).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/internal-components", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("missing file status = %d, want 200", rec.Code)
	}

	// Broken JSON returns 500.
	badPath := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(badPath, []byte(`{"rules":[{"purl_pattern":"not-a-purl"}]}`), 0o600)
	badW, err := license.WatchInternalComponents(rulesource.Options{Paths: []string{badPath}})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = badW.Refresh(context.Background())
	rec = httptest.NewRecorder()
	internalComponentsHandler(badW).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/internal-components", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("invalid config status = %d, want 500", rec.Code)
	}
}
