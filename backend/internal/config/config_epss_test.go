package config

import (
	"strings"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/epss"
)

func TestEPSSDefaultsToTheUpstreamFeed(t *testing.T) {
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SkipEPSS || cfg.EPSSFeedURL != epss.DefaultURL {
		t.Errorf("SkipEPSS %v, URL %q; want false, %q", cfg.SkipEPSS, cfg.EPSSFeedURL, epss.DefaultURL)
	}
}

func TestEPSSSkipAndMirror(t *testing.T) {
	t.Setenv("SKIP_EPSS", "true")
	t.Setenv("EPSS_FEED_URL", " file:///mirror/epss_scores-current.csv.gz ")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.SkipEPSS || cfg.EPSSFeedURL != "file:///mirror/epss_scores-current.csv.gz" {
		t.Errorf("SkipEPSS %v, URL %q", cfg.SkipEPSS, cfg.EPSSFeedURL)
	}
}

// Plain http:// is refused: a feed rewritten in transit would reorder
// every listing sorted by EPSS.
func TestEPSSRefusesInsecureURLs(t *testing.T) {
	for _, u := range []string{"http://epss.example/feed.csv.gz", "ftp://x/feed", "/local/path"} {
		t.Setenv("EPSS_FEED_URL", u)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "EPSS_FEED_URL") {
			t.Errorf("EPSS_FEED_URL=%q: err = %v", u, err)
		}
	}
}
