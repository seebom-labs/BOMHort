package clickhouse

import (
	"testing"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/depgraph"
)

func TestParseVersionConstraint(t *testing.T) {
	valid := []struct {
		raw, purl, op, ver string
	}{
		{"", "", "", ""},
		{"<0.23.0", "", "<", "0.23.0"},
		{"<= v1.2.3", "", "<=", "v1.2.3"},
		{"=2.0.0", "", "=", "2.0.0"},
		{"1.4.2", "", "=", "1.4.2"},
		{"<=3.0.11-1~deb12u1", "", "<=", "3.0.11-1~deb12u1"},
		{"<1.2.3.4", "pkg:deb/debian/foo", "<", "1.2.3.4"},
		{"<1.2.3-r4", "", "<", "1.2.3-r4"},
	}
	for _, tt := range valid {
		c, err := ParseVersionConstraintWithPURL(tt.raw, tt.purl)
		if err != nil {
			t.Errorf("ParseVersionConstraintWithPURL(%q, %q) error = %v", tt.raw, tt.purl, err)
			continue
		}
		if c.Op != tt.op || c.Version != tt.ver {
			t.Errorf("ParseVersionConstraintWithPURL(%q, %q) = {%q, %q}, want {%q, %q}", tt.raw, tt.purl, c.Op, c.Version, tt.op, tt.ver)
		}
	}

	invalid := []struct{ raw, purl string }{
		{"<", ""},
		{"<=", ""},
		{"=", ""},
		{">1.0.0", ""},
		{">=1.0.0", ""},
		{"!=1.0.0", ""},
		{"~1.0.0", ""},
		{"^1.0.0", ""},
		{"<not-a-version", ""},
		{"<1.0 2.0", ""},
		{"<1.2.3.4", ""},
		{"<1.2.3.4", "pkg:nuget/Newtonsoft.Json"},
		{"<1.2.3.4", "pkg:maven/org.example/app"},
	}
	for _, tt := range invalid {
		if _, err := ParseVersionConstraintWithPURL(tt.raw, tt.purl); err == nil {
			t.Errorf("ParseVersionConstraintWithPURL(%q, %q) succeeded, want error", tt.raw, tt.purl)
		}
	}
}

func TestVersionConstraintMatchVersion(t *testing.T) {
	cases := []struct {
		constraint string
		pkgVer     string
		pkgPURL    string
		want       bool
	}{
		{"", "anything", "", true},
		{"<0.23.0", "v0.17.0", "pkg:golang/golang.org/x/net@v0.17.0", true},
		{"<0.23.0", "v0.23.0", "pkg:golang/golang.org/x/net@v0.23.0", false},
		{"<=0.23.0", "v0.23.0", "pkg:golang/golang.org/x/net@v0.23.0", true},
		{"=0.23.0", "v0.23.0", "pkg:golang/golang.org/x/net@v0.23.0", true},
		{"<3.0.11-1~deb12u2", "3.0.11-1~deb12u1", "pkg:deb/debian/libssl3@3.0.11-1~deb12u1", true},
		{"<3.0.11-1~deb12u2", "3.0.11-1~deb12u2", "pkg:deb/debian/libssl3@3.0.11-1~deb12u2", false},
		{"<1.0.0", "", "pkg:npm/foo", false},
		{"<1.0.0", "invalid", "pkg:npm/foo@invalid", false},
	}
	for _, tt := range cases {
		c, err := ParseVersionConstraint(tt.constraint)
		if err != nil {
			t.Fatalf("ParseVersionConstraint(%q): %v", tt.constraint, err)
		}
		if got := c.MatchVersion(tt.pkgVer, tt.pkgPURL); got != tt.want {
			t.Errorf("(%q).MatchVersion(%q, %q) = %v, want %v", tt.constraint, tt.pkgVer, tt.pkgPURL, got, tt.want)
		}
	}
}

func TestAggregateBlastRadiusFiltersBeforeGroupingAndPrefersLatest(t *testing.T) {
	c, err := ParseVersionConstraint("<0.23.0")
	if err != nil {
		t.Fatal(err)
	}
	t1 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	occs := []blastRadiusOccurrence{
		// proj-a has an unaffected v0.30.0 (direct) and an affected v0.17.0 (transitive).
		{projectKey: "proj-a", sbomID: "sbom-1", version: "v0.30.0", purl: "pkg:golang/golang.org/x/net@v0.30.0", depth: 1, ingestedAt: t2},
		{projectKey: "proj-a", sbomID: "sbom-2", version: "v0.17.0", purl: "pkg:golang/golang.org/x/net@v0.17.0", depth: 2, ingestedAt: t1},
		// proj-b has two matching occurrences; shallowest depth (direct=1) wins.
		{projectKey: "proj-b", sbomID: "sbom-3", version: "v0.10.0", purl: "pkg:golang/golang.org/x/net@v0.10.0", depth: 3, ingestedAt: t2},
		{projectKey: "proj-b", sbomID: "sbom-4", version: "v0.15.0", purl: "pkg:golang/golang.org/x/net@v0.15.0", depth: 1, ingestedAt: t1},
		// proj-c has two matching occurrences at the same depth; newer ingestedAt wins over smaller UUID.
		{projectKey: "proj-c", sbomID: "0000-old", version: "v0.12.0", purl: "pkg:golang/golang.org/x/net@v0.12.0", depth: 1, ingestedAt: t1},
		{projectKey: "proj-c", sbomID: "zzzz-new", version: "v0.20.0", purl: "pkg:golang/golang.org/x/net@v0.20.0", depth: 1, ingestedAt: t2},
		// proj-d has same depth and same ingestedAt; higher version wins over smaller UUID.
		{projectKey: "proj-d", sbomID: "0000-low", version: "v0.9.0", purl: "pkg:golang/golang.org/x/net@v0.9.0", depth: 1, ingestedAt: t2},
		{projectKey: "proj-d", sbomID: "zzzz-high", version: "v0.18.0", purl: "pkg:golang/golang.org/x/net@v0.18.0", depth: 1, ingestedAt: t2},
		// proj-e only has an unaffected version and must be excluded.
		{projectKey: "proj-e", sbomID: "sbom-5", version: "v0.25.0", purl: "pkg:golang/golang.org/x/net@v0.25.0", depth: 1, ingestedAt: t2},
	}

	projects, pairs, sboms, purls, scopes := aggregateBlastRadius(occs, c)
	if len(projects) != 4 {
		t.Fatalf("got %d projects (%+v), want 4", len(projects), projects)
	}
	if len(sboms) != 7 || len(purls) != 7 {
		t.Fatalf("got sboms=%d purls=%d, want 7/7", len(sboms), len(purls))
	}
	if projects[0].ProjectName != "proj-a" || projects[0].Version != "v0.17.0" || projects[0].DependencyScope != depgraph.ScopeTransitive {
		t.Errorf("unexpected proj-a: %+v", projects[0])
	}
	if projects[1].ProjectName != "proj-b" || projects[1].DependencyScope != depgraph.ScopeDirect || projects[1].DependencyDepth != 1 {
		t.Errorf("unexpected proj-b: %+v", projects[1])
	}
	if projects[2].ProjectName != "proj-c" || projects[2].SBOMID != "zzzz-new" || projects[2].Version != "v0.20.0" {
		t.Errorf("expected newer ingestedAt for proj-c, got %+v", projects[2])
	}
	if projects[3].ProjectName != "proj-d" || projects[3].Version != "v0.18.0" {
		t.Errorf("expected higher version for proj-d, got %+v", projects[3])
	}
	if len(pairs["proj-c"]) != 2 {
		t.Errorf("expected 2 matching (sbom, purl) pairs for proj-c, got %d", len(pairs["proj-c"]))
	}
	if scopes[depgraph.ScopeDirect] != 3 || scopes[depgraph.ScopeTransitive] != 1 {
		t.Errorf("unexpected scope distribution: %+v", scopes)
	}
}
