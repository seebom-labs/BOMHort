package clickhouse

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

// TestTEAProductMetadataFollowsTheLatestVersion seeds one project whose
// newest version was ingested FIRST and checks that both TEA product queries
// report that version's parent and root_purl, not an arbitrary row's.
//
// Writes to sboms under a random project name, so run it only against a
// disposable database. Skipped unless CLICKHOUSE_HOST is set.
func TestTEAProductMetadataFollowsTheLatestVersion(t *testing.T) {
	c := testClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	project := "bomhort-it-" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	now := time.Now()
	for _, s := range []struct {
		version, parent, rootPURL string
		ingested                  time.Time
	}{
		{"1.0.0", "suite-old", "pkg:golang/example/old@1.0.0", now.Add(-time.Hour)},
		{"1.5.0", "suite-mid", "pkg:golang/example/mid@1.5.0", now},
		{"2.0.0", "suite-new", "pkg:golang/example/new@2.0.0", now.Add(-2 * time.Hour)},
	} {
		if err := c.InsertSBOM(ctx, &models.SBOM{
			IngestedAt:      s.ingested,
			SBOMID:          uuid.New(),
			SourceFile:      "integration-test/" + project + "-" + s.version + ".spdx.json",
			SPDXVersion:     "SPDX-2.3",
			DocumentName:    project,
			Project:         project,
			Parent:          s.parent,
			RootPURL:        s.rootPURL,
			DocumentVersion: s.version,
			SHA256Hash:      uuid.NewString(),
			CreationDate:    s.ingested,
		}); err != nil {
			t.Fatalf("InsertSBOM %s: %v", s.version, err)
		}
	}

	const wantParent, wantPURL = "suite-new", "pkg:golang/example/new@2.0.0"
	for range 5 {
		got, err := c.QueryTEAProductByName(ctx, project)
		if err != nil {
			t.Fatalf("QueryTEAProductByName: %v", err)
		}
		if got.Parent != wantParent || got.RootPURL != wantPURL || got.ReleaseCount != 3 {
			t.Fatalf("QueryTEAProductByName = parent %q, root_purl %q, releases %d; want %q, %q, 3",
				got.Parent, got.RootPURL, got.ReleaseCount, wantParent, wantPURL)
		}
	}

	products, _, err := c.QueryTEAProducts(ctx, 1, 1000)
	if err != nil {
		t.Fatalf("QueryTEAProducts: %v", err)
	}
	for _, p := range products {
		if p.ProjectName != project {
			continue
		}
		if p.Parent != wantParent || p.RootPURL != wantPURL {
			t.Fatalf("QueryTEAProducts = parent %q, root_purl %q; want %q, %q", p.Parent, p.RootPURL, wantParent, wantPURL)
		}
		return
	}
	t.Fatalf("QueryTEAProducts did not list %s", project)
}
