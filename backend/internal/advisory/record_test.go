package advisory

import (
	"testing"

	"github.com/google/uuid"

	"github.com/seebom-labs/bomhort/backend/internal/osv"
)

func semverRange(events ...osv.Event) []osv.Range {
	return []osv.Range{{Type: "SEMVER", Events: events}}
}

// goStdlibEntry has the shape of GO-2024-2687 on osv.dev: one stdlib range
// per supported release line, plus golang.org/x/net in the same entry.
func goStdlibEntry() osv.VulnEntry {
	return osv.VulnEntry{
		ID: "GO-2024-2687",
		Affected: []osv.Affected{
			{
				Package: osv.AffectedPackage{Ecosystem: "Go", Name: "stdlib", PURL: "pkg:golang/stdlib"},
				Ranges: semverRange(
					osv.Event{Introduced: "0"}, osv.Event{Fixed: "1.21.9"},
					osv.Event{Introduced: "1.22.0-0"}, osv.Event{Fixed: "1.22.2"},
				),
			},
			{
				Package: osv.AffectedPackage{Ecosystem: "Go", Name: "golang.org/x/net", PURL: "pkg:golang/golang.org/x/net"},
				Ranges:  semverRange(osv.Event{Introduced: "0"}, osv.Event{Fixed: "0.23.0"}),
			},
		},
	}
}

func TestFixedVersionFor(t *testing.T) {
	// GHSA-2mcm-79hx-8fxw: one affected entry per Django release line, with
	// an ECOSYSTEM range BOMHort has no PyPI comparator for. A package from
	// another ecosystem comes first, as it would in a multi-package entry.
	django := osv.VulnEntry{
		ID: "GHSA-2mcm-79hx-8fxw",
		Affected: []osv.Affected{
			{
				Package: osv.AffectedPackage{Ecosystem: "npm", Name: "other"},
				Ranges:  semverRange(osv.Event{Introduced: "0"}, osv.Event{Fixed: "9.9.9"}),
			},
			{
				Package: osv.AffectedPackage{Ecosystem: "PyPI", Name: "django", PURL: "pkg:pypi/django"},
				Ranges:  []osv.Range{{Type: "ECOSYSTEM", Events: []osv.Event{{Introduced: "6.0a1"}, {Fixed: "6.0.2"}}}},
			},
			{
				Package: osv.AffectedPackage{Ecosystem: "PyPI", Name: "django", PURL: "pkg:pypi/django"},
				Ranges:  []osv.Range{{Type: "ECOSYSTEM", Events: []osv.Event{{Introduced: "4.2a1"}, {Fixed: "4.2.28"}}}},
			},
		},
	}
	noFix := osv.VulnEntry{
		ID: "GHSA-test-nofix",
		Affected: []osv.Affected{{
			Package: osv.AffectedPackage{Ecosystem: "npm", Name: "lib"},
			Ranges: semverRange(
				osv.Event{Introduced: "0"}, osv.Event{LastAffected: "1.2.0"},
				osv.Event{Introduced: "2.0.0"}, osv.Event{Fixed: "2.1.0"},
			),
		}},
	}
	debian := osv.VulnEntry{
		ID: "DSA-test",
		Affected: []osv.Affected{
			{
				Package: osv.AffectedPackage{Ecosystem: "Debian:11", Name: "openssl"},
				Ranges:  []osv.Range{{Type: "ECOSYSTEM", Events: []osv.Event{{Introduced: "0"}, {Fixed: "1.1.1w-0+deb11u2"}}}},
			},
			{
				Package: osv.AffectedPackage{Ecosystem: "Debian:12", Name: "openssl"},
				Ranges:  []osv.Range{{Type: "ECOSYSTEM", Events: []osv.Event{{Introduced: "0"}, {Fixed: "3.0.15-1~deb12u1"}}}},
			},
		},
	}

	tests := []struct {
		name      string
		entry     osv.VulnEntry
		purl      string
		wantFixed string
		wantOK    bool
	}{
		{"newer release line gets its own fix", goStdlibEntry(), "pkg:golang/stdlib@1.22.1", "1.22.2", true},
		{"older release line gets its own fix", goStdlibEntry(), "pkg:golang/stdlib@1.21.5", "1.21.9", true},
		{"another package's fix is never used", goStdlibEntry(), "pkg:golang/golang.org/x/net@v0.20.0", "0.23.0", true},
		{"version on the fix itself is not in range: first fix of the package", goStdlibEntry(), "pkg:golang/stdlib@1.22.2", "1.21.9", true},
		{"unparsable version: first fix of the package", goStdlibEntry(), "pkg:golang/stdlib@go1.22.1", "1.21.9", true},
		{"no version: first fix of the package", goStdlibEntry(), "pkg:golang/stdlib", "1.21.9", true},
		{"interval ends in last_affected: no fix", noFix, "pkg:npm/lib@1.1.0", "", true},
		{"later interval with a fix", noFix, "pkg:npm/lib@2.0.5", "2.1.0", true},
		{"no comparator: first fix of the package, not of another one", django, "pkg:pypi/django@4.2.0", "6.0.2", true},
		{"distro release picks its entry", debian, "pkg:deb/debian/openssl@3.0.11-1~deb12u2?distro=debian-12", "3.0.15-1~deb12u1", true},
		{"package not named by the entry", goStdlibEntry(), "pkg:golang/golang.org/x/text@v0.3.0", "", false},
		{"not a PURL", goStdlibEntry(), "stdlib@1.22.1", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := FixedVersionFor(tt.entry, tt.purl)
			if got != tt.wantFixed || ok != tt.wantOK {
				t.Errorf("FixedVersionFor(%s, %q) = (%q, %v), want (%q, %v)", tt.entry.ID, tt.purl, got, ok, tt.wantFixed, tt.wantOK)
			}
		})
	}
}

func TestRangeFix(t *testing.T) {
	events := []osv.Event{
		{Introduced: "0"}, {Fixed: "1.0.0"},
		{Introduced: "2.0.0"}, {LastAffected: "2.3.0"},
		{Introduced: "3.0.0"}, {Limit: "3.5.0"},
	}
	tests := []struct {
		v         string
		affected  bool
		wantFixed string
	}{
		{"0.9.0", true, "1.0.0"},
		{"1.0.0", false, ""},
		{"1.5.0", false, ""},
		{"2.3.0", true, ""},
		{"2.4.0", false, ""},
		{"3.1.0", true, ""},
		{"3.5.0", false, ""},
	}
	for _, tt := range tests {
		affected, fixed, ok := rangeFix(events, tt.v, compareSemver)
		if !ok || affected != tt.affected || fixed != tt.wantFixed {
			t.Errorf("rangeFix(%q) = (%v, %q, %v), want (%v, %q, true)", tt.v, affected, fixed, ok, tt.affected, tt.wantFixed)
		}
		if hit, eok := evalRange(events, tt.v, compareSemver); hit != affected || eok != ok {
			t.Errorf("evalRange(%q) = (%v, %v) disagrees with rangeFix", tt.v, hit, eok)
		}
	}
}

func TestVulnerabilityFixedVersionPerPURL(t *testing.T) {
	sbom := uuid.New()

	osvRow := Finding{PURL: "pkg:golang/stdlib@1.22.1", Entry: goStdlibEntry(), Source: OSVSource}.Vulnerability(sbom, "a.spdx.json", 0)
	if osvRow.FixedVersion != "1.22.2" {
		t.Errorf("osv.dev finding FixedVersion = %q, want 1.22.2 (the fix of the 1.22 line)", osvRow.FixedVersion)
	}

	// A PURL the entry does not name keeps the entry-wide value.
	unknown := Finding{PURL: "pkg:golang/example.com/mod@v1.0.0", Entry: goStdlibEntry(), Source: OSVSource}.Vulnerability(sbom, "a.spdx.json", 0)
	if unknown.FixedVersion != "1.21.9" {
		t.Errorf("unmatched PURL FixedVersion = %q, want the entry-wide 1.21.9", unknown.FixedVersion)
	}

	// A feed's fixed version is still the one stored for a feed finding.
	feedRow := Finding{PURL: "pkg:golang/stdlib@1.22.1", Entry: goStdlibEntry(), Source: "feed", FixedVersion: "1.22.1-feed"}.Vulnerability(sbom, "a.spdx.json", 0)
	if feedRow.FixedVersion != "1.22.1-feed" {
		t.Errorf("feed finding FixedVersion = %q, want the feed's 1.22.1-feed", feedRow.FixedVersion)
	}
}
