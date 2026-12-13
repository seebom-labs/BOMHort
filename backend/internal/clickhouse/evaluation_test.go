package clickhouse

import (
	"context"
	"fmt"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/advisory"
)

// TestNotEvaluatedExprMatchesGo runs notEvaluatedExpr in ClickHouse and
// compares every result with advisory.NotEvaluatedReason, so the SQL and Go
// rules cannot drift apart (#634).
func TestNotEvaluatedExprMatchesGo(t *testing.T) {
	c := testClient(t)
	prefixes := advisory.EvaluablePrefixes([]advisory.Source{{Name: "acme", Prefixes: []string{"pkg:apk/acme", "pkg:generic/acme/"}}})
	purls := []string{
		"pkg:deb/debian/zlib1g@1%3A1.2.13.dfsg-1?arch=amd64&distro=debian-12.15&upstream=zlib",
		"pkg:rpm/redhat/openssl-libs@3.5.9-1.el9_9?arch=x86_64&distro=redhat-9.9&epoch=1",
		"pkg:golang/stdlib@v1.24.1",
		"PKG:NPM/Lodash@4.17.20",
		"  pkg:pypi/requests@2.0  ",
		"pkg:generic/postgresql@16.16",
		"PKG:GENERIC/X@1",
		"",
		"   ",
		"pkg:rpm/rocky/openssl-libs@3.0.7-27.el9?distro=rocky-9.4",
		"pkg:rpm/rhel/openssl-libs@3.0.7-27.el9?distro=rhel-9.4",
		"pkg:rpm/centos/openssl-libs@3.0.7-27.el9?distro=centos-9",
		"pkg:deb/debianx/curl@1",
		"pkg:github/tj-actions/changed-files@v35",
		"cpe:2.3:a:acme:w:1.0:*:*:*:*:*:*:*",
		"pkg:apk/acme/curl@8.0-r0",
		"pkg:apk/acme",
		"pkg:apk/acme@1",
		"pkg:apk/acme?x=1",
		"pkg:apk/acme#sub",
		"pkg:apk/acmex/curl@8.0-r0",
		"pkg:generic/acme/agent@1.0",
		"pkg:generic/acme",
	}

	// The expression's placeholder comes before arrayJoin's in the text.
	rows, err := c.Conn.Query(context.Background(), fmt.Sprintf(`
		SELECT purl, %s FROM (SELECT arrayJoin(?) AS purl)
	`, notEvaluatedExpr("purl")), prefixes, purls)
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	defer rows.Close()
	seen := 0
	for rows.Next() {
		var purl, got string
		if err := rows.Scan(&purl, &got); err != nil {
			t.Fatalf("scan: %v", err)
		}
		seen++
		if want := advisory.NotEvaluatedReason(purl, prefixes); got != want {
			t.Errorf("SQL reason for %q = %q, Go says %q", purl, got, want)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows: %v", err)
	}
	if seen != len(purls) {
		t.Fatalf("got %d rows, want %d", seen, len(purls))
	}
}

// The project fixture's child ships three pkg:generic components and its
// parent one pkg:golang component, so the child is wholly not evaluated and
// the parent wholly evaluated.
func TestProjectPackagesNotEvaluated(t *testing.T) {
	c := testClient(t)
	f := insertProjectFixture(t, c)
	ctx := context.Background()

	all, err := c.QueryProjectPackages(ctx, f.child, 1, 50, "", false)
	if err != nil {
		t.Fatalf("QueryProjectPackages(child): %v", err)
	}
	for _, p := range all.Data {
		if p.NotEvaluated != advisory.NotEvaluatedGenericPURL {
			t.Errorf("%s not_evaluated = %q, want %q", p.PURL, p.NotEvaluated, advisory.NotEvaluatedGenericPURL)
		}
	}
	parent, err := c.QueryProjectPackages(ctx, f.parent, 1, 50, "", false)
	if err != nil {
		t.Fatalf("QueryProjectPackages(parent): %v", err)
	}
	if parent.Total != 1 || parent.Data[0].NotEvaluated != "" {
		t.Errorf("parent packages = %+v, want one evaluated component", parent.Data)
	}

	for _, tc := range []struct {
		name, project, search string
		want                  int64
	}{
		{"child, filter only", f.child, "", 3},
		{"parent, filter only", f.parent, "", 0},
		{"child, search and filter", f.child, "curl", 1},
		// The search's OR must not bind looser than the filter's AND.
		{"parent, search and filter", f.parent, "parentlib", 0},
	} {
		got, err := c.QueryProjectPackages(ctx, tc.project, 1, 50, tc.search, true)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if int64(got.Total) != tc.want || int64(len(got.Data)) != tc.want {
			t.Errorf("%s: total=%d rows=%d, want %d", tc.name, got.Total, len(got.Data), tc.want)
		}
	}

	// Per SBOM: child v2 ships three pkg:generic packages, the parent's SBOM
	// one pkg:golang package.
	for _, tc := range []struct {
		id   string
		want map[string]uint64
	}{
		{f.childV2, map[string]uint64{advisory.NotEvaluatedGenericPURL: 3}},
		{f.parentSBOM, map[string]uint64{}},
	} {
		sd, err := c.QuerySBOMDetail(ctx, tc.id)
		if err != nil {
			t.Fatalf("QuerySBOMDetail(%s): %v", tc.id, err)
		}
		if fmt.Sprint(sd.NotEvaluated) != fmt.Sprint(tc.want) {
			t.Errorf("sbom %s not_evaluated = %v, want %v", tc.id, sd.NotEvaluated, tc.want)
		}
	}

	// A configured feed covering pkg:generic/zlib makes that one evaluated.
	c.evaluable = advisory.EvaluablePrefixes([]advisory.Source{{Name: "fx", Prefixes: []string{"pkg:generic/zlib"}}})
	fed, err := c.QueryProjectPackages(ctx, f.child, 1, 50, "", true)
	if err != nil {
		t.Fatalf("QueryProjectPackages(feed): %v", err)
	}
	if fed.Total != 2 {
		t.Errorf("with a zlib feed: total=%d, want 2", fed.Total)
	}
	for _, p := range fed.Data {
		if p.Name == "zlib" {
			t.Errorf("zlib is covered by the feed but listed as %q", p.NotEvaluated)
		}
	}
	d, err := c.QueryProjectDetail(ctx, f.child)
	if err != nil {
		t.Fatalf("QueryProjectDetail(feed): %v", err)
	}
	if d.PackageCount != 3 || len(d.NotEvaluated) != 1 || d.NotEvaluated[advisory.NotEvaluatedGenericPURL] != 2 {
		t.Errorf("with a zlib feed: package_count=%d not_evaluated=%v, want 3 and generic_purl:2", d.PackageCount, d.NotEvaluated)
	}
}
