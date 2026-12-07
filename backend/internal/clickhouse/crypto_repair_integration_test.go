package clickhouse

import (
	"context"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func TestCryptoRepairIntegration(t *testing.T) {
	if os.Getenv("CLICKHOUSE_HOST") != "" && (os.Getenv("CLICKHOUSE_DATABASE") != "bomhort_crypto_test" || os.Getenv("CLICKHOUSE_CRYPTO_REPAIR_DISPOSABLE") != "1") {
		t.Fatal("repair integration requires disposable CLICKHOUSE_DATABASE=bomhort_crypto_test and CLICKHOUSE_CRYPTO_REPAIR_DISPOSABLE=1")
	}
	c := testClient(t)
	ctx := context.Background()
	id := uuid.New()
	dbID, err := c.CryptoRepairDatabaseID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	packages := models.SBOMPackages{SBOMID: id, IngestedAt: now, SourceFile: "test",
		PackageSPDXIDs: []string{"rsa", "lib"}, PackageNames: []string{"RSA", "lib"},
		PackageVersions: []string{"", "1"}, PackagePURLs: []string{"pkg:asset", "pkg:lib"},
		PackageLicenses: []string{"NOASSERTION", "MIT"}, PackageLicenseSources: []string{"unknown", "declared"},
		PackageDepths: []uint16{1, 2}, Cluster: "c", Project: "p"}
	if err := c.InsertSBOMPackages(ctx, &packages); err != nil {
		t.Fatal(err)
	}
	packages.IngestedAt = now.Add(time.Second)
	if err := c.InsertSBOMPackages(ctx, &packages); err != nil {
		t.Fatal(err)
	}
	if err := c.InsertSBOM(ctx, &models.SBOM{SBOMID: id, IngestedAt: now, CreationDate: now, SourceFile: "test", SPDXVersion: "CycloneDX-1.6", SHA256Hash: "a", CreatorTools: []string{}, Tags: []string{}, QualityFlags: []string{}}); err != nil {
		t.Fatal(err)
	}
	if err := c.InsertLicenseCompliance(ctx, []models.LicenseCompliance{
		{SBOMID: id, LicenseID: "NOASSERTION", Category: "unknown", PackageCount: 1, NonCompliantPackages: []string{"RSA"}},
		{SBOMID: id, LicenseID: "MIT", Category: "permissive", PackageCount: 1},
		{SBOMID: id, LicenseID: "custom", Category: "unapproved", PackageCount: 2, NonCompliantPackages: []string{"x", "removed"}, Cluster: "c"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := c.InsertVulnerabilities(ctx, []models.Vulnerability{
		{SBOMID: id, DiscoveredAt: now, PURL: "pkg:asset", VulnID: "CVE-2025-1111", DependencyDepth: 1},
		{SBOMID: id, DiscoveredAt: now, PURL: "pkg:lib", VulnID: "CVE-2025-2222", DependencyDepth: 2},
	}); err != nil {
		t.Fatal(err)
	}
	record := CryptoRepairRecord{
		RepairID: uuid.New(), DatabaseID: dbID, SBOMID: id,
		Packages: models.SBOMPackages{SBOMID: id, PackageSPDXIDs: []string{"lib"}, PackageNames: []string{"lib"},
			PackageVersions: []string{"1"}, PackagePURLs: []string{"pkg:lib"}, PackageLicenses: []string{"MIT"},
			PackageLicenseSources: []string{"declared"}, PackageDepths: []uint16{1}},
		Licenses: []models.LicenseCompliance{
			{LicenseID: "NOASSERTION", PackageCount: 0},
			{LicenseID: "custom", PackageCount: 1, NonCompliantPackages: []string{"x"}},
		},
		Findings: []CryptoRepairVulnerability{{PURL: "pkg:asset", Delete: true}, {PURL: "pkg:lib", Depth: 1}},
		Quality:  75, Flags: []string{"missing-author"},
	}
	other := uuid.New()
	if err := c.InsertVulnerabilities(ctx, []models.Vulnerability{{
		SBOMID: other, DiscoveredAt: now, PURL: "pkg:asset", VulnID: "CVE-2025-1111", DependencyDepth: 7,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := c.Conn.Exec(ctx, "RENAME TABLE vulnerabilities TO crypto_repair_test_vulnerabilities"); err != nil {
		t.Fatal(err)
	}
	renamed := true
	t.Cleanup(func() {
		if renamed {
			if err := c.Conn.Exec(context.Background(), "RENAME TABLE crypto_repair_test_vulnerabilities TO vulnerabilities"); err != nil {
				t.Errorf("restore vulnerabilities: %v", err)
			}
		}
	})
	if err := c.ApplyCryptoRepair(ctx, record); err == nil {
		t.Fatal("repair should fail after partial mutations when vulnerabilities is unavailable")
	}
	var staged uint64
	if err := c.Conn.QueryRow(ctx, "SELECT count() FROM crypto_repair_payload WHERE repair_id = ?", record.RepairID).Scan(&staged); err != nil || staged == 0 {
		t.Fatalf("interrupted payload: %d %v", staged, err)
	}
	if err := c.Conn.Exec(ctx, "RENAME TABLE crypto_repair_test_vulnerabilities TO vulnerabilities"); err != nil {
		t.Fatal(err)
	}
	renamed = false
	for i := 0; i < 2; i++ {
		if err := c.ApplyCryptoRepair(ctx, record); err != nil {
			t.Fatalf("replay %d: %v", i, err)
		}
	}
	if err := c.Conn.QueryRow(ctx, "SELECT count() FROM crypto_repair_payload WHERE repair_id = ?", record.RepairID).Scan(&staged); err != nil || staged != 0 {
		t.Fatalf("completed payload: %d %v", staged, err)
	}
	row, err := c.CryptoBackfillPackages(ctx, id)
	if err != nil || row == nil || !reflect.DeepEqual(row.PackageNames, []string{"lib"}) ||
		!reflect.DeepEqual(row.PackageDepths, []uint16{1}) || row.Cluster != "c" || row.Project != "p" {
		t.Fatalf("package row: %#v %v", row, err)
	}
	licenses, err := c.CryptoBackfillLicenses(ctx, id)
	if err != nil || len(licenses) != 2 {
		t.Fatalf("licenses: %#v %v", licenses, err)
	}
	for _, row := range licenses {
		if row.LicenseID == "custom" && (row.PackageCount != 1 || row.Category != "unapproved" || row.Cluster != "c" || !reflect.DeepEqual(row.NonCompliantPackages, []string{"x"})) {
			t.Fatalf("rewritten license lost its decision: %#v", row)
		}
		if row.LicenseID == "MIT" && row.PackageCount != 1 {
			t.Fatalf("unrelated license changed: %#v", row)
		}
	}
	vulns, err := c.CryptoBackfillVulnerabilities(ctx, id)
	if err != nil || len(vulns) != 1 || vulns[0].PURL != "pkg:lib" || vulns[0].Depth != 1 {
		t.Fatalf("vulnerabilities: %#v %v", vulns, err)
	}
	otherVulns, err := c.CryptoBackfillVulnerabilities(ctx, other)
	if err != nil || len(otherVulns) != 1 || otherVulns[0].Depth != 7 {
		t.Fatalf("unrelated vulnerabilities changed: %#v %v", otherVulns, err)
	}
	var stale uint64
	if err := c.Conn.QueryRow(ctx, "SELECT countIf(package_names != ['lib']) FROM sbom_packages WHERE sbom_id = ?", id).Scan(&stale); err != nil || stale != 0 {
		t.Fatalf("stale physical package rows: %d %v", stale, err)
	}
	var score uint8
	var flags []string
	if err := c.Conn.QueryRow(ctx, "SELECT quality_score, quality_flags FROM sboms FINAL WHERE sbom_id = ?", id).Scan(&score, &flags); err != nil || score != 75 || !reflect.DeepEqual(flags, []string{"missing-author"}) {
		t.Fatalf("quality: %d %#v %v", score, flags, err)
	}
	emptyID := uuid.New()
	emptyPackages := models.SBOMPackages{SBOMID: emptyID, IngestedAt: now, SourceFile: "test",
		PackageSPDXIDs: []string{"rsa"}, PackageNames: []string{"RSA"}, PackageVersions: []string{""},
		PackagePURLs: []string{""}, PackageLicenses: []string{"NOASSERTION"}, PackageDepths: []uint16{1}}
	if err := c.InsertSBOMPackages(ctx, &emptyPackages); err != nil {
		t.Fatal(err)
	}
	emptyRecord := CryptoRepairRecord{RepairID: uuid.New(), DatabaseID: dbID, SBOMID: emptyID, Packages: models.SBOMPackages{SBOMID: emptyID}}
	if err := c.ApplyCryptoRepair(ctx, emptyRecord); err != nil {
		t.Fatalf("repair crypto-only document: %v", err)
	}
	emptyRow, err := c.CryptoBackfillPackages(ctx, emptyID)
	if err != nil || emptyRow == nil || len(emptyRow.PackageNames) != 0 {
		t.Fatalf("crypto-only package row: %#v %v", emptyRow, err)
	}
	record.DatabaseID = uuid.New()
	if err := c.ApplyCryptoRepair(ctx, record); err == nil {
		t.Fatal("foreign journal was accepted")
	}
}
