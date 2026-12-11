package clickhouse

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func TestCryptoBackfillCandidatesIntegration(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()
	id := uuid.New()
	now := time.Now().UTC().Truncate(time.Millisecond)
	if err := c.InsertSBOM(ctx, &models.SBOM{
		SBOMID: id, IngestedAt: now, SourceFile: "backfill.json", SPDXVersion: "CycloneDX-1.6",
		DocumentName: id.String(), CreationDate: now, SHA256Hash: "sourcehash",
		Cluster: "prod", Namespace: "ns", Project: "project",
	}); err != nil {
		t.Fatal(err)
	}
	find := func(reinspect bool) bool {
		t.Helper()
		cursor := uuid.Nil
		for {
			rows, err := c.CryptoBackfillCandidates(ctx, cursor, 2, reinspect)
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) == 0 {
				return false
			}
			for _, row := range rows {
				if row.ID == id {
					if row.Source != "backfill.json" || row.Hash != "sourcehash" || row.Cluster != "prod" || row.Namespace != "ns" || row.Project != "project" {
						t.Errorf("candidate: %+v", row)
					}
					if reinspect && !row.LatestCryptoAt.Equal(now) {
						t.Errorf("latest snapshot timestamp: got %v, want %v", row.LatestCryptoAt, now)
					}
					return true
				}
				cursor = row.ID
			}
		}
	}
	if !find(false) {
		t.Fatal("uninspected document missing")
	}
	if err := c.InsertCrypto(ctx, id, now, "prod", "ns", "project", nil); err != nil {
		t.Fatal(err)
	}
	if find(false) {
		t.Fatal("inspected document still listed")
	}
	if !find(true) {
		t.Fatal("reinspection omitted inspected document")
	}
}

func TestCryptoBackfillPackagesIntegration(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()
	id := uuid.New()
	if row, err := c.CryptoBackfillPackages(ctx, id); err != nil || row != nil {
		t.Fatalf("missing row: %v %v", row, err)
	}
	packages := &models.SBOMPackages{SBOMID: id, IngestedAt: time.Now().UTC(), PackageSPDXIDs: []string{"crypto", "lib"},
		PackageNames: []string{"RSA", "lib"}, PackageVersions: []string{"", ""}, PackagePURLs: []string{"", ""},
		PackageLicenses: []string{"", ""}, PackageLicenseSources: []string{"", ""}, PackageDepths: []uint16{0, 0}, LicenseDiscrepancy: []string{"", ""}}
	if err := c.InsertSBOMPackages(ctx, packages); err != nil {
		t.Fatal(err)
	}
	row, err := c.CryptoBackfillPackages(ctx, id)
	if err != nil || row == nil || len(row.PackageSPDXIDs) != 2 || row.PackageSPDXIDs[0] != "crypto" || row.PackageSPDXIDs[1] != "lib" {
		t.Fatalf("package row: %v %v", row, err)
	}
	if err := c.InsertLicenseCompliance(ctx, []models.LicenseCompliance{{
		SBOMID: id, LicenseID: "NOASSERTION", Category: "unknown", PackageCount: 1,
		NonCompliantPackages: []string{"RSA"}, ExemptedPackages: []string{}, Cluster: "c", Project: "p",
	}}); err != nil {
		t.Fatal(err)
	}
	licenses, err := c.CryptoBackfillLicenses(ctx, id)
	if err != nil || len(licenses) != 1 || licenses[0].PackageCount != 1 ||
		len(licenses[0].NonCompliantPackages) != 1 || licenses[0].NonCompliantPackages[0] != "RSA" ||
		licenses[0].Cluster != "c" || licenses[0].Project != "p" {
		t.Fatalf("license rows: %v %v", licenses, err)
	}
	if err := c.InsertVulnerabilities(ctx, []models.Vulnerability{{
		SBOMID: id, DiscoveredAt: time.Now().UTC(), PURL: "pkg:generic/lib@1", VulnID: "CVE-2025-1111", DependencyDepth: 2,
	}}); err != nil {
		t.Fatal(err)
	}
	findings, err := c.CryptoBackfillVulnerabilities(ctx, id)
	if err != nil || len(findings) != 1 || findings[0].PURL != "pkg:generic/lib@1" ||
		findings[0].Depth != 2 || findings[0].Count != 1 {
		t.Fatalf("vulnerability groups: %v %v", findings, err)
	}
}
