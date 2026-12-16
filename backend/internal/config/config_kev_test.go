package config

import (
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/kev"
)

func TestLoad_KEVDefaults(t *testing.T) {
	t.Setenv("SKIP_KEV", "")
	t.Setenv("KEV_FEED_URL", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.SkipKEV {
		t.Error("SkipKEV = true, want false by default")
	}
	if cfg.KEVFeedURL != kev.DefaultFeedURL {
		t.Errorf("KEVFeedURL = %q, want %q", cfg.KEVFeedURL, kev.DefaultFeedURL)
	}
}

func TestLoad_KEVOverridesAndValidation(t *testing.T) {
	t.Setenv("SKIP_KEV", "true")
	t.Setenv("KEV_FEED_URL", "file:///mirror/kev.json")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if !cfg.SkipKEV {
		t.Error("SKIP_KEV=true ignored")
	}
	if cfg.KEVFeedURL != "file:///mirror/kev.json" {
		t.Errorf("KEVFeedURL = %q, want file:///mirror/kev.json", cfg.KEVFeedURL)
	}

	t.Setenv("KEV_FEED_URL", "http://insecure.example/kev.json")
	if _, err := Load(); err == nil {
		t.Error("expected Load() to reject plain http:// KEV_FEED_URL")
	}
}
