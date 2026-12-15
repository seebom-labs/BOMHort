package advisory

import (
	"slices"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/osv"
)

func TestMergeAliasesFoldsUpstream(t *testing.T) {
	hit := osv.VulnEntry{ID: "DSA-5514-1", Upstream: []string{"CVE-2023-4911", "DEBIAN-CVE-2023-4911"}}
	feed := osv.VulnEntry{ID: "FEED-1", Upstream: []string{"CVE-2023-4911", "CVE-2023-4527"}}
	got := mergeAliases(hit, feed)
	want := []string{"CVE-2023-4527", "CVE-2023-4911", "DEBIAN-CVE-2023-4911", "FEED-1"}
	if !slices.Equal(got, want) {
		t.Fatalf("mergeAliases = %v, want %v", got, want)
	}
	if got := mergeAliases(feed, osv.VulnEntry{}); !slices.Equal(got, []string{"CVE-2023-4527", "CVE-2023-4911"}) {
		t.Fatalf("feed-only mergeAliases = %v", got)
	}
}
