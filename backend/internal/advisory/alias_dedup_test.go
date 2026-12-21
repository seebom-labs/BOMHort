package advisory

import (
	"context"
	"slices"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/osv"
)

func TestOSVAliasesDoNotCrossPackagesOrBypassDistroFiltering(t *testing.T) {
	first := wolfiRecord("A", "CVE-2026-1234", "openssl", "1.0.0-r0")
	second := wolfiRecord("B", "CVE-2026-1234", "openssl", "3.0.0-r0")
	first.Aliases = []string{"B"}
	second.Aliases = []string{"A"}
	// A is already fixed. Folding before filtering would keep A and hide B.
	got := FromOSV("pkg:apk/wolfi/openssl@2.0.0-r0", []osv.VulnEntry{first, second})
	if len(got) != 1 || got[0].Entry.ID != "B" || got[0].FixedVersion != "3.0.0-r0" {
		t.Fatalf("findings = %+v", got)
	}

	m := NewMatcher([]Source{{Name: "empty"}}, &memStore{})
	purls := []string{"pkg:npm/a@1", "pkg:npm/a@2"}
	hits := map[string][]osv.VulnEntry{purls[0]: {first, second}, purls[1]: {second}}
	all, err := m.Match(context.Background(), purls, hits)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 || all[0].PURL != purls[0] || all[1].PURL != purls[1] {
		t.Fatalf("packages were merged: %+v", all)
	}
}

func TestFeedCanCloseOSVGroupByDiscardedID(t *testing.T) {
	const purl = "pkg:apk/wolfi/openssl@2.0.0-r0"
	feed := wolfiRecord("feed", "B", "openssl", "2.0.0-r0")
	m := NewMatcher([]Source{wolfi}, &memStore{recs: []StoredRecord{{Source: "wolfi", Record: feed}}})
	for _, status := range []string{StatusFixed, StatusNotAffected} {
		feed.Affected[0].DatabaseSpecific = map[string]interface{}{"status": status}
		m.store = &memStore{recs: []StoredRecord{{Source: "wolfi", Record: feed}}}
		hits := []osv.VulnEntry{{ID: "A", Aliases: []string{"B"}}, {ID: "B"}}
		got, err := m.Match(context.Background(), []string{purl}, map[string][]osv.VulnEntry{purl: hits})
		if err != nil {
			t.Fatal(err)
		}
		if status == StatusFixed {
			if len(got) != 0 {
				t.Fatalf("fixed group remains: %+v", got)
			}
		} else if len(got) != 1 || got[0].Status != status || !slices.Contains(got[0].Entry.Aliases, "B") {
			t.Fatalf("not_affected lost aliases: %+v", got)
		}
	}

}

func TestFeedMatchesLinksOnDiscardedOSVRecord(t *testing.T) {
	const purl = "pkg:apk/wolfi/openssl@2.0.0-r0"
	for _, h := range []osv.VulnEntry{
		{ID: "B", Related: []string{"CVE-2026-1234"}},
		{ID: "B", Upstream: []string{"CVE-2026-1234"}},
	} {
		feed := wolfiRecord("feed", "CVE-2026-1234", "openssl", "2.0.0-r0")
		m := NewMatcher([]Source{wolfi}, &memStore{recs: []StoredRecord{{Source: "wolfi", Record: feed}}})
		hits := []osv.VulnEntry{{ID: "A", Aliases: []string{"B"}}, h}
		got, err := m.Match(context.Background(), []string{purl}, map[string][]osv.VulnEntry{purl: hits})
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 0 {
			t.Fatalf("fixed group remains after losing member's feed link: %+v", got)
		}
	}
}

func TestFeedUsesFilteredOutOSVRecordAsMetadata(t *testing.T) {
	const purl = "pkg:apk/wolfi/openssl@3.1.4-r2?arch=x86_64"
	feed := wolfiRecord("CGA-aaaa", "CVE-2026-1234", "openssl", "3.1.4-r3")
	m := NewMatcher([]Source{wolfi}, &memStore{recs: []StoredRecord{{Source: "wolfi", Record: feed}}})
	hit := osv.VulnEntry{
		ID: "GHSA-aaaa-bbbb-cccc", Aliases: []string{"CVE-2026-1234"}, Summary: "OSV summary",
		Severity: []osv.Severity{{Type: "CVSS_V3", Score: "9.8"}},
		Affected: []osv.Affected{{
			Package: osv.AffectedPackage{Ecosystem: "Wolfi", Name: "openssl", PURL: "pkg:apk/wolfi/openssl"},
			Ranges:  []osv.Range{{Type: "ECOSYSTEM", Events: []osv.Event{{Introduced: "0"}, {Fixed: "3.1.4-r1"}}}},
		}},
	}
	got, err := m.Match(context.Background(), []string{purl}, map[string][]osv.VulnEntry{purl: {hit}})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].FeedOnly || got[0].Entry.Summary != "OSV summary" {
		t.Fatalf("feed finding lost filtered OSV metadata: %+v", got)
	}
}

func TestCombineDoesNotFoldOnUpstreamIdentity(t *testing.T) {
	const purl = "pkg:deb/debian/openssl@3.0.0"
	got := combine(purl, nil, []osv.VulnEntry{
		{ID: "DSA-5514-1", Upstream: []string{"CVE-2023-4911", "DEBIAN-CVE-2023-4911"}},
		{ID: "DEBIAN-CVE-2023-4911"},
	})
	if len(got) != 2 || got[0].Entry.ID != "DEBIAN-CVE-2023-4911" || got[1].Entry.ID != "DSA-5514-1" {
		t.Fatalf("upstream-linked findings were folded: %+v", got)
	}
}

func TestCombinePrefersReleaseValidAliasRecord(t *testing.T) {
	const purl = "pkg:apk/wolfi/openssl@2.0.0-r0"
	filtered := wolfiRecord("A", "B", "openssl", "1.0.0-r0")
	filtered.Aliases = []string{"B"}
	filtered.Summary = "group summary"
	filtered.Severity = []osv.Severity{{Type: "CVSS_V3", Score: "9.8"}}
	valid := wolfiRecord("B", "A", "openssl", "3.0.0-r0")
	valid.Aliases = []string{"A"}
	got := combine(purl, nil, []osv.VulnEntry{filtered, valid})
	if len(got) != 1 || got[0].Entry.ID != "B" || got[0].FixedVersion != "3.0.0-r0" ||
		got[0].Entry.Summary != "group summary" || !slices.Contains(got[0].Entry.Aliases, "A") ||
		slices.Contains(got[0].Entry.Aliases, got[0].Entry.ID) {
		t.Fatalf("combine did not prefer release-valid alias record: %+v", got)
	}
}
