package clickhouse

// Integration tests for the TEA product queries. Skipped without
// CLICKHOUSE_HOST like the other query tests.

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// TEA product metadata feeds ComponentUUID, so it must come from the project's
// latest release rather than an arbitrary any() row (#494 ordering). The older
// release is ingested last so ingest order cannot be mistaken for the answer.
func TestTEAProductMetadataUsesLatestRelease(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()
	suffix := uuid.New().String()[:8]
	project := "fx-tea-" + suffix
	now := time.Now().UTC().Truncate(time.Second)

	insert := func(version, rootPURL, parent string, at time.Time) string {
		id := uuid.NewString()
		hash := id + suffix
		for len(hash) < 64 {
			hash += "0"
		}
		if err := c.Conn.Exec(ctx, `
			INSERT INTO sboms (ingested_at, sbom_id, source_file, spdx_version, document_name,
				document_namespace, sha256_hash, creation_date, creator_tools,
				cluster, namespace, project, source_repo, source_ref, document_version, tags,
				parent, root_purl)
			VALUES (?, ?, ?, 'SPDX-2.3', ?, '', ?, ?, [], '', '', ?, '', '', ?, [], ?, ?)`,
			at, id, "fixtures/"+project+"/"+version+".spdx.json", project+" "+version,
			hash[:64], at, project, version, parent, rootPURL); err != nil {
			t.Fatalf("insert sbom fixture: %v", err)
		}
		return id
	}

	latestPURL := "pkg:golang/example.com/latest@v2.0.0"
	ids := []string{
		insert("v2.0.0", latestPURL, "LatestParent", now.Add(-2*time.Hour)),
		insert("v1.0.0", "pkg:golang/example.com/older@v1.0.0", "OlderParent", now.Add(-1*time.Hour)),
	}
	t.Cleanup(func() {
		_ = c.Conn.Exec(context.Background(),
			"ALTER TABLE sboms DELETE WHERE sbom_id IN (?) SETTINGS mutations_sync = 1", ids)
	})

	assertMetadata := func(where string, sum TEAProductSummary) {
		t.Helper()
		if sum.RootPURL != latestPURL || sum.Parent != "LatestParent" {
			t.Errorf("%s: root_purl/parent = %q/%q, want %q/LatestParent", where, sum.RootPURL, sum.Parent, latestPURL)
		}
		if sum.ReleaseCount != 2 {
			t.Errorf("%s: release count = %d, want 2", where, sum.ReleaseCount)
		}
	}

	byName, err := c.QueryTEAProductByName(ctx, project)
	if err != nil {
		t.Fatalf("QueryTEAProductByName: %v", err)
	}
	assertMetadata("by name", *byName)

	found := false
	for page := uint64(1); page <= 50 && !found; page++ {
		const pageSize = 100
		products, total, err := c.QueryTEAProducts(ctx, page, pageSize)
		if err != nil {
			t.Fatalf("QueryTEAProducts page %d: %v", page, err)
		}
		for _, sum := range products {
			if sum.ProjectName == project {
				found = true
				assertMetadata("listing", sum)
			}
		}
		if page*pageSize >= total {
			break
		}
	}
	if !found {
		t.Fatalf("project %s not found in the TEA product listing", project)
	}
}
