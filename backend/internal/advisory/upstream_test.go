package advisory

import (
	"context"
	"slices"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/osv"
)

// upstream counts as another name only when it names one CVE (#882).
func TestMergeAliasesFoldsSingleCVEUpstream(t *testing.T) {
	hit := osv.VulnEntry{ID: "DSA-5514-1", Upstream: []string{"CVE-2023-4911", "DEBIAN-CVE-2023-4911"}}
	single := osv.VulnEntry{ID: "FEED-1", Upstream: []string{"CVE-2023-4911"}}
	bundle := osv.VulnEntry{ID: "FEED-2", Upstream: []string{"CVE-2023-4911", "UBUNTU-CVE-2023-4527"}}

	if got, want := mergeAliases(hit, single), []string{"CVE-2023-4911", "DEBIAN-CVE-2023-4911", "FEED-1"}; !slices.Equal(got, want) {
		t.Fatalf("mergeAliases(hit, single) = %v, want %v", got, want)
	}
	if got, want := mergeAliases(hit, bundle), []string{"CVE-2023-4911", "DEBIAN-CVE-2023-4911", "FEED-2"}; !slices.Equal(got, want) {
		t.Fatalf("mergeAliases(hit, bundle) = %v, want %v", got, want)
	}
	// The feed record's own upstream counts too, not only the hit's.
	if got, want := mergeAliases(osv.VulnEntry{ID: "OSV-HIT"}, single), []string{"CVE-2023-4911", "FEED-1"}; !slices.Equal(got, want) {
		t.Fatalf("mergeAliases(plain hit, single) = %v, want %v", got, want)
	}
	if got := mergeAliases(bundle, osv.VulnEntry{}); len(got) != 0 {
		t.Fatalf("feed-only bundle aliases = %v, want none", got)
	}
}

// The parsing worker (Match) and the cve-refresher (Reconcile on the stored
// row) must reach the same verdict for an osv.dev hit that names the CVE
// only under upstream: a feed that calls the CVE fixed drops it in both.
func TestMatchAndReconcileAgreeOnUpstreamCVE(t *testing.T) {
	purl := "pkg:apk/wolfi/openssl@3.1.4-r2?arch=x86_64"
	store := &memStore{recs: []StoredRecord{{Source: "wolfi", Record: wolfiRecord("CGA-aaaa", "CVE-2026-0001", "openssl", "3.1.4-r2")}}}
	m := NewMatcher([]Source{wolfi}, store)

	single := osv.VulnEntry{ID: "OSV-SINGLE", Upstream: []string{"CVE-2026-0001"}}
	got, err := m.Match(context.Background(), []string{purl}, map[string][]osv.VulnEntry{purl: {single}})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("Match kept %+v; the feed backported the fix of its only CVE", got)
	}
	single.Upstream = []string{"ALPINE-CVE-2026-0001"}
	got, err = m.Match(context.Background(), []string{purl}, map[string][]osv.VulnEntry{purl: {single}})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("Match kept distribution-only upstream %+v; want the fixed CVE dropped", got)
	}
	closed, err := m.Reconcile(context.Background(), []StoredFinding{{PURL: purl, VulnID: single.ID, Aliases: []string{"CVE-2026-0001"}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(closed) != 1 || closed[0].Status != StatusFixed {
		t.Fatalf("Reconcile = %+v, want the stored row closed as fixed", closed)
	}

	// A bundle is not another name of one of its CVEs: the feed's verdict
	// about one CVE does not decide it.
	bundle := osv.VulnEntry{ID: "OSV-BUNDLE", Upstream: []string{"CVE-2026-0001", "CVE-2026-0002"}}
	got, err = m.Match(context.Background(), []string{purl}, map[string][]osv.VulnEntry{purl: {bundle}})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Entry.ID != bundle.ID {
		t.Fatalf("Match = %+v, want the bundle kept", got)
	}
}
