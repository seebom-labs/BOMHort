package osv

import (
	"slices"
	"strings"
	"testing"

	json "github.com/goccy/go-json"
)

// An excerpt of osv.dev's DSA-5514-1: the CVE is under upstream, there are
// no aliases (#882).
func TestVulnEntryReadsUpstream(t *testing.T) {
	raw := `{"id":"DSA-5514-1","upstream":["CVE-2023-4911","DEBIAN-CVE-2023-4911"],"modified":"2025-07-26T05:23:21Z"}`
	var e VulnEntry
	if err := json.Unmarshal([]byte(raw), &e); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(e.Upstream, []string{"CVE-2023-4911", "DEBIAN-CVE-2023-4911"}) || len(e.Aliases) != 0 {
		t.Fatalf("upstream = %v, aliases = %v", e.Upstream, e.Aliases)
	}
}

// A stored record always carries the upstream key, even when empty: the
// cve-refresher tells records stored before upstream was read by its absence.
func TestVulnEntryAlwaysWritesUpstream(t *testing.T) {
	raw, err := json.Marshal(VulnEntry{ID: "GHSA-xxxx-yyyy-zzzz"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"upstream":`) {
		t.Fatalf("marshalled record has no upstream key: %s", raw)
	}
}
