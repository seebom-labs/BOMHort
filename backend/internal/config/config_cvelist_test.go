package config

import (
	"strings"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/cvelist"
)

func TestCVEListDefaultsAndOverrides(t *testing.T) {
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SkipCVEList {
		t.Error("SKIP_CVELIST expected false by default")
	}
	if cfg.CVEListSource != cvelist.DefaultSource {
		t.Errorf("CVEListSource = %q, want %q", cfg.CVEListSource, cvelist.DefaultSource)
	}

	t.Setenv("SKIP_CVELIST", "true")
	t.Setenv("CVELIST_SOURCE", "file:///mirror/cvelistV5")
	cfg2, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg2.SkipCVEList || cfg2.CVEListSource != "file:///mirror/cvelistV5" {
		t.Errorf("unexpected overrides: SkipCVEList=%v CVEListSource=%q", cfg2.SkipCVEList, cfg2.CVEListSource)
	}
}

func TestCVEListRefusesInsecureScheme(t *testing.T) {
	t.Setenv("CVELIST_SOURCE", "http://mirror.internal/cvelistV5")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "CVELIST_SOURCE") {
		t.Fatalf("expected CVELIST_SOURCE error, got %v", err)
	}
}
