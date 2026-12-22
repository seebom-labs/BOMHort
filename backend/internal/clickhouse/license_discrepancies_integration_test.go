package clickhouse

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

// TestLicenseDiscrepanciesByDerivedProjectSeeded checks that the discrepancy
// listing names and filters projects the way GET /api/v1/projects does
// (#701): an SBOM without a project label belongs to the project derived
// from its document name, not to "".
//
// Writes to sboms and sbom_packages, so run it only against a disposable
// database. Skipped unless CLICKHOUSE_HOST is set. Named *Seeded so CI's ClickHouse
// smoke test runs it.
func TestLicenseDiscrepanciesByDerivedProjectSeeded(t *testing.T) {
	c := testClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	run := uuid.NewString()[:8]
	derived := "disc-derived-" + run
	labelled := "disc-labelled-" + run
	unlabelledID := uuid.New()
	labelledID := uuid.New()

	t.Cleanup(func() {
		for _, id := range []uuid.UUID{unlabelledID, labelledID} {
			for _, table := range []string{"sboms", "sbom_packages"} {
				_ = c.Conn.Exec(context.Background(),
					"ALTER TABLE "+table+" DELETE WHERE sbom_id = ? SETTINGS mutations_sync = 1", id)
			}
		}
	})

	now := time.Now()
	seeds := []struct {
		id       uuid.UUID
		docName  string
		project  string
		cluster  string
		pkgName  string
		declared string
	}{
		// No project label: /api/v1/projects lists it as `derived`.
		{unlabelledID, derived + " - api 1.4.2", "", "", "lib-a-" + run, "MIT"},
		{labelledID, "something else", labelled, "prod-" + run, "lib-b-" + run, "Apache-2.0"},
	}
	for _, s := range seeds {
		source := "integration-test/" + s.id.String() + ".spdx.json"
		if err := c.InsertSBOM(ctx, &models.SBOM{
			IngestedAt:   now,
			SBOMID:       s.id,
			SourceFile:   source,
			SPDXVersion:  "SPDX-2.3",
			DocumentName: s.docName,
			SHA256Hash:   uuid.NewString(),
			CreationDate: now,
			Project:      s.project,
			Cluster:      s.cluster,
		}); err != nil {
			t.Fatalf("InsertSBOM(%s): %v", s.id, err)
		}
		if err := c.Conn.Exec(ctx, `
			INSERT INTO sbom_packages (ingested_at, sbom_id, source_file, cluster, project,
				package_spdx_ids, package_names, package_versions, package_purls,
				package_licenses, license_discrepancy)
			VALUES (?, ?, ?, ?, ?, ['p1'], [?], ['1.0.0'], [?], [?], ['GPL-2.0-only'])`,
			now, s.id, source, s.cluster, s.project,
			s.pkgName, "pkg:npm/"+s.pkgName+"@1.0.0", s.declared,
		); err != nil {
			t.Fatalf("insert sbom_packages(%s): %v", s.id, err)
		}
	}

	var listed string
	if err := c.Conn.QueryRow(ctx, `SELECT `+projectKeyExpr+` FROM sboms AS s FINAL WHERE sbom_id = ?`,
		unlabelledID).Scan(&listed); err != nil {
		t.Fatalf("derive project name: %v", err)
	}
	if listed != derived {
		t.Fatalf("projectKeyExpr = %q, want %q (test setup)", listed, derived)
	}

	cases := []struct {
		name, project, cluster string
		wantPkg, wantProject   string
	}{
		{"derived project", derived, "", "lib-a-" + run, derived},
		{"labelled project", labelled, "", "lib-b-" + run, labelled},
		{"cluster", "", "prod-" + run, "lib-b-" + run, labelled},
		{"project and cluster disagree", derived, "prod-" + run, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := c.QueryLicenseDiscrepancies(ctx, "", tc.project, tc.cluster, "", "", 1, 50)
			if err != nil {
				t.Fatalf("QueryLicenseDiscrepancies: %v", err)
			}
			if tc.wantPkg == "" {
				if resp.Total != 0 || len(resp.Data) != 0 {
					t.Fatalf("got total=%d rows=%d, want none", resp.Total, len(resp.Data))
				}
				return
			}
			if resp.Total != 1 || len(resp.Data) != 1 {
				t.Fatalf("got total=%d rows=%d, want 1", resp.Total, len(resp.Data))
			}
			got := resp.Data[0]
			if got.PackageName != tc.wantPkg || got.Project != tc.wantProject {
				t.Fatalf("got package=%q project=%q, want %q in %q",
					got.PackageName, got.Project, tc.wantPkg, tc.wantProject)
			}
		})
	}

	// The unfiltered listing reports the same project name as the filter.
	resp, err := c.QueryLicenseDiscrepancies(ctx, "", "", "", "", "lib-a-"+run, 1, 50)
	if err != nil {
		t.Fatalf("QueryLicenseDiscrepancies(search): %v", err)
	}
	if len(resp.Data) != 1 || resp.Data[0].Project != derived {
		t.Fatalf("unfiltered rows = %+v, want one row in project %q", resp.Data, derived)
	}
}
