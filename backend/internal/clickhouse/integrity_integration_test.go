package clickhouse

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

// TestPackageIntegrityRoundTrip verifies that the integrity status and hash
// recorded at ingest (#516) reach the dependency nodes, and that rows written
// before migration 039 read as unchecked.
//
// Writes to sboms and sbom_packages, so run it only against a disposable
// database. Skipped unless CLICKHOUSE_HOST is set.
func TestPackageIntegrityRoundTrip(t *testing.T) {
	c := testClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	checked, legacy := uuid.New(), uuid.New()
	t.Cleanup(func() {
		for _, id := range []uuid.UUID{checked, legacy} {
			for _, table := range []string{"sboms", "sbom_packages"} {
				_ = c.Conn.Exec(context.Background(),
					"ALTER TABLE "+table+" DELETE WHERE sbom_id = ? SETTINGS mutations_sync = 1", id)
			}
		}
	})

	now := time.Now()
	insert := func(id uuid.UUID, hashes, integrity []string) {
		t.Helper()
		if err := c.InsertSBOM(ctx, &models.SBOM{IngestedAt: now, SBOMID: id, SourceFile: "it/" + id.String(),
			SPDXVersion: "SPDX-2.3", DocumentName: "integrity-it", SHA256Hash: uuid.NewString(), CreationDate: now}); err != nil {
			t.Fatalf("InsertSBOM: %v", err)
		}
		if err := c.InsertSBOMPackages(ctx, &models.SBOMPackages{
			IngestedAt: now, SBOMID: id, SourceFile: "it/" + id.String(),
			PackageSPDXIDs:   []string{"a", "b"},
			PackageNames:     []string{"good", "bad"},
			PackageVersions:  []string{"1.0.0", "1.0.0"},
			PackagePURLs:     []string{"pkg:npm/good@1.0.0", "pkg:npm/bad@1.0.0"},
			PackageLicenses:  []string{"MIT", "MIT"},
			PackageHashes:    hashes,
			PackageIntegrity: integrity,
		}); err != nil {
			t.Fatalf("InsertSBOMPackages: %v", err)
		}
	}
	insert(checked, []string{"sha1:aa", "sha1:bb"}, []string{"verified", "mismatch"})
	insert(legacy, nil, nil)
	// A row written before migration 039 has empty arrays, not padded ones.
	if err := c.Conn.Exec(ctx, "ALTER TABLE sbom_packages UPDATE package_hashes = [], package_integrity = [] WHERE sbom_id = ? SETTINGS mutations_sync = 1", legacy); err != nil {
		t.Fatal(err)
	}

	nodes, err := c.QuerySBOMDependencies(ctx, checked.String())
	if err != nil {
		t.Fatal(err)
	}
	if nodes[0].Integrity != "verified" || nodes[1].Integrity != "mismatch" || nodes[1].Hash != "sha1:bb" {
		t.Errorf("checked nodes = %+v", nodes)
	}

	nodes, err = c.QuerySBOMDependencies(ctx, legacy.String())
	if err != nil {
		t.Fatal(err)
	}
	if nodes[0].Integrity != "unchecked" || nodes[0].Hash != "" {
		t.Errorf("legacy node = %+v, want integrity unchecked and no hash", nodes[0])
	}
}

// TestQueryPackageIntegrity verifies the per-package integrity listing and
// per-status counts (#516), including the project scope and the status filter.
func TestQueryPackageIntegrity(t *testing.T) {
	c := testClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	id := uuid.New()
	project := "integrity-it-" + id.String()[:8]
	t.Cleanup(func() {
		for _, table := range []string{"sboms", "sbom_packages"} {
			_ = c.Conn.Exec(context.Background(),
				"ALTER TABLE "+table+" DELETE WHERE sbom_id = ? SETTINGS mutations_sync = 1", id)
		}
	})
	now := time.Now()
	if err := c.InsertSBOM(ctx, &models.SBOM{IngestedAt: now, SBOMID: id, SourceFile: "it/" + id.String(), Project: project,
		SPDXVersion: "SPDX-2.3", DocumentName: "integrity-doc", SHA256Hash: uuid.NewString(), CreationDate: now}); err != nil {
		t.Fatal(err)
	}
	if err := c.InsertSBOMPackages(ctx, &models.SBOMPackages{
		IngestedAt: now, SBOMID: id, SourceFile: "it/" + id.String(), Project: project,
		PackageSPDXIDs:   []string{"a", "b", "c"},
		PackageNames:     []string{"good", "bad", "plain"},
		PackageVersions:  []string{"1.0.0", "2.0.0", "3.0.0"},
		PackagePURLs:     []string{"pkg:npm/good@1.0.0", "pkg:npm/bad@2.0.0", "pkg:golang/plain@3.0.0"},
		PackageLicenses:  []string{"MIT", "MIT", "MIT"},
		PackageHashes:    []string{"sha1:aa", "sha1:bb", ""},
		PackageIntegrity: []string{"verified", "mismatch", "unverifiable"},
	}); err != nil {
		t.Fatal(err)
	}

	page, err := c.QueryPackageIntegrity(ctx, IntegrityFilter{Project: project, Status: "mismatch"}, 1, 50)
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 1 || len(page.Data) != 1 {
		t.Fatalf("mismatch page = %+v, want exactly one row", page)
	}
	got := page.Data[0]
	if got.PackageName != "bad" || got.PackageVersion != "2.0.0" || got.Hash != "sha1:bb" ||
		got.Integrity != "mismatch" || got.DocumentName != "integrity-doc" || got.SBOMID != id.String() {
		t.Errorf("mismatch row = %+v", got)
	}

	all, err := c.QueryPackageIntegrity(ctx, IntegrityFilter{Project: project}, 1, 50)
	if err != nil {
		t.Fatal(err)
	}
	if all.Total != 3 {
		t.Errorf("unfiltered total = %d, want 3", all.Total)
	}

	counts, err := c.QueryPackageIntegritySummary(ctx, IntegrityFilter{Project: project})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]uint64{"verified": 1, "mismatch": 1, "unverifiable": 1, "unchecked": 0}
	for status, n := range want {
		if counts[status] != n {
			t.Errorf("summary[%s] = %d, want %d (all: %v)", status, counts[status], n, counts)
		}
	}
}
