package clickhouse

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/internal/license"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func TestInternalComponentFiltersSeeded(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()

	sbomID := uuid.New()
	project := fmt.Sprintf("int-fx-%d", time.Now().UnixNano()%1000000)
	now := time.Now().UTC().Truncate(time.Second)

	t.Cleanup(func() {
		for _, tbl := range []string{"sboms", "sbom_packages", "license_compliance"} {
			_ = c.Conn.Exec(ctx, fmt.Sprintf("ALTER TABLE %s DELETE WHERE sbom_id = ? SETTINGS mutations_sync = 1", tbl), sbomID)
		}
	})

	if err := c.InsertSBOM(ctx, &models.SBOM{
		SBOMID:       sbomID,
		SourceFile:   project + ".spdx.json",
		DocumentName: project,
		Project:      project,
		SPDXVersion:  "SPDX-2.3",
		IngestedAt:   now,
	}); err != nil {
		t.Fatal(err)
	}

	if err := c.InsertSBOMPackages(ctx, &models.SBOMPackages{
		SBOMID:                sbomID,
		SourceFile:            project + ".spdx.json",
		Project:               project,
		PackageNames:          []string{"acme-core", "third-party-lib"},
		PackageVersions:       []string{"1.0.0", "2.3.4"},
		PackagePURLs:          []string{"pkg:npm/@acme/core@1.0.0", "pkg:npm/third-party-lib@2.3.4"},
		PackageLicenses:       []string{"LicenseRef-Acme-Proprietary", "MIT"},
		PackageLicenseSources: []string{license.SourceInternal, license.SourceDeclared},
		PackageDepths:         []uint16{1, 1},
		IngestedAt:            now,
	}); err != nil {
		t.Fatal(err)
	}

	if err := c.InsertLicenseCompliance(ctx, []models.LicenseCompliance{
		{
			CheckedAt:            now,
			SBOMID:               sbomID,
			SourceFile:           project + ".spdx.json",
			Project:              project,
			LicenseID:            "LicenseRef-Acme-Proprietary",
			Category:             string(license.CategoryInternal),
			PackageCount:         1,
			NonCompliantPackages: []string{},
			ExemptedPackages:     []string{},
		},
		{
			CheckedAt:            now,
			SBOMID:               sbomID,
			SourceFile:           project + ".spdx.json",
			Project:              project,
			LicenseID:            "MIT",
			Category:             string(license.CategoryPermissive),
			PackageCount:         1,
			NonCompliantPackages: []string{},
			ExemptedPackages:     []string{},
		},
	}); err != nil {
		t.Fatal(err)
	}

	detail, err := c.QueryProjectDetail(ctx, project)
	if err != nil {
		t.Fatal(err)
	}
	if detail.PackageCount != 2 || detail.InternalPackages != 1 {
		t.Errorf("ProjectDetail counts = (packages=%d, internal=%d), want (2, 1)", detail.PackageCount, detail.InternalPackages)
	}
	if detail.LicenseBreakdown["internal"] != 1 || detail.LicenseBreakdown["permissive"] != 1 {
		t.Errorf("LicenseBreakdown = %v, want internal=1 permissive=1", detail.LicenseBreakdown)
	}

	// ?internal=only on project packages returns only acme-core with Internal=true.
	onlyPkgs, err := c.QueryProjectPackages(ctx, project, 1, 50, "", "only")
	if err != nil {
		t.Fatal(err)
	}
	if onlyPkgs.Total != 1 || len(onlyPkgs.Data) != 1 || onlyPkgs.Data[0].Name != "acme-core" || !onlyPkgs.Data[0].Internal {
		t.Errorf("QueryProjectPackages(only) = %+v", onlyPkgs)
	}

	// ?internal=exclude on project packages returns only third-party-lib with Internal=false.
	exclPkgs, err := c.QueryProjectPackages(ctx, project, 1, 50, "", "exclude")
	if err != nil {
		t.Fatal(err)
	}
	if exclPkgs.Total != 1 || len(exclPkgs.Data) != 1 || exclPkgs.Data[0].Name != "third-party-lib" || exclPkgs.Data[0].Internal {
		t.Errorf("QueryProjectPackages(exclude) = %+v", exclPkgs)
	}

	// ?internal=only / ?internal=exclude on SBOM licenses.
	onlyLics, err := c.QuerySBOMLicenses(ctx, sbomID.String(), "only")
	if err != nil {
		t.Fatal(err)
	}
	if len(onlyLics) != 1 || onlyLics[0].Category != "internal" {
		t.Errorf("QuerySBOMLicenses(only) = %+v", onlyLics)
	}
	exclLics, err := c.QuerySBOMLicenses(ctx, sbomID.String(), "exclude")
	if err != nil {
		t.Fatal(err)
	}
	if len(exclLics) != 1 || exclLics[0].Category != "permissive" {
		t.Errorf("QuerySBOMLicenses(exclude) = %+v", exclLics)
	}
}
