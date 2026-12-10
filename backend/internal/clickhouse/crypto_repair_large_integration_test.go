package clickhouse

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func TestCryptoRepairLargeSnapshotIntegration(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()
	id := uuid.New()
	dbID, err := c.CryptoRepairDatabaseID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	p := models.SBOMPackages{SBOMID: id, IngestedAt: now, SourceFile: "large-test"}
	for i := 0; i < 6000; i++ {
		name := fmt.Sprintf("lib-%05d-%s", i, strings.Repeat("x", 80))
		p.PackageSPDXIDs = append(p.PackageSPDXIDs, name)
		p.PackageNames = append(p.PackageNames, name)
		p.PackageVersions = append(p.PackageVersions, "1.0.0")
		p.PackagePURLs = append(p.PackagePURLs, "pkg:generic/"+name+"@1.0.0")
		p.PackageLicenses = append(p.PackageLicenses, "MIT")
		p.PackageDepths = append(p.PackageDepths, 1)
	}
	if err := c.InsertSBOMPackages(ctx, &p); err != nil {
		t.Fatal(err)
	}
	r := CryptoRepairRecord{RepairID: uuid.New(), DatabaseID: dbID, SBOMID: id, Packages: p}
	if err := c.ApplyCryptoRepair(ctx, r); err != nil {
		t.Fatal(err)
	}
	var count uint64
	if err := c.Conn.QueryRow(ctx, "SELECT length(package_names) FROM sbom_packages FINAL WHERE sbom_id = ?", id).Scan(&count); err != nil || count != 6000 {
		t.Fatalf("repaired large snapshot: %d %v", count, err)
	}
}
