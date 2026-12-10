package main

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/internal/config"
	"github.com/seebom-labs/bomhort/backend/internal/docstore"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func TestCryptoRepairVerifiedSourceIntegration(t *testing.T) {
	host := os.Getenv("CLICKHOUSE_HOST")
	if host == "" {
		t.Skip("CLICKHOUSE_HOST not set")
	}
	port, err := strconv.Atoi(os.Getenv("CLICKHOUSE_PORT"))
	if err != nil {
		t.Fatal(err)
	}
	dbName := os.Getenv("CLICKHOUSE_DATABASE")
	if dbName == "" {
		dbName = "bomhort"
	}
	cfg := &config.Config{ClickHouseHost: host, ClickHousePort: port, ClickHouseDatabase: dbName,
		ClickHouseUser: os.Getenv("CLICKHOUSE_USER"), ClickHousePassword: os.Getenv("CLICKHOUSE_PASSWORD"), SBOMDir: t.TempDir()}
	c, err := clickhouse.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := context.Background()
	raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"application","bom-ref":"root","name":"app"}},"components":[{"type":"library","bom-ref":"lib","name":"lib","version":"1","purl":"pkg:generic/lib@1"},{"type":"cryptographic-asset","bom-ref":"rsa","name":"RSA","cryptoProperties":{"assetType":"algorithm"}}],"dependencies":[{"ref":"root","dependsOn":["lib"]}]}`)
	if err := os.WriteFile(filepath.Join(cfg.SBOMDir, "source.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	now := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Second)
	p := &models.SBOMPackages{SBOMID: id, IngestedAt: now, SourceFile: "source.json",
		PackageSPDXIDs: []string{"lib", "rsa"}, PackageNames: []string{"lib", "RSA"},
		PackageVersions: []string{"1", ""}, PackagePURLs: []string{"pkg:generic/lib@1", ""},
		PackageLicenses: []string{"MIT", "NOASSERTION"}, Cluster: "c", Project: "p"}
	if err := c.InsertSBOMPackages(ctx, p); err != nil {
		t.Fatal(err)
	}
	if err := c.InsertSBOM(ctx, &models.SBOM{SBOMID: id, IngestedAt: now, CreationDate: now, SourceFile: "source.json",
		SPDXVersion: "CycloneDX-1.6", SHA256Hash: docstore.SHA256Hex(raw), CreatorTools: []string{}, Tags: []string{}}); err != nil {
		t.Fatal(err)
	}
	if err := c.InsertLicenseCompliance(ctx, []models.LicenseCompliance{
		{SBOMID: id, LicenseID: "NOASSERTION", Category: "unknown", PackageCount: 1, NonCompliantPackages: []string{"RSA"}},
		{SBOMID: id, LicenseID: "MIT", Category: "permissive", PackageCount: 1},
	}); err != nil {
		t.Fatal(err)
	}
	if err := c.InsertVulnerabilities(ctx, []models.Vulnerability{{SBOMID: id, DiscoveredAt: now, PURL: "pkg:generic/lib@1", VulnID: "CVE-2025-2222", DependencyDepth: 3}}); err != nil {
		t.Fatal(err)
	}
	journalDir := t.TempDir()
	if err := runCryptoRepair(ctx, c, cfg, nil, nil, journalDir); err != nil {
		t.Fatal(err)
	}
	var qualityFlags []string
	if err := c.Conn.QueryRow(ctx, "SELECT quality_flags FROM sboms FINAL WHERE sbom_id = ?", id).Scan(&qualityFlags); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(qualityFlags, "future-timestamp") {
		t.Fatalf("repair invented a future timestamp: %v", qualityFlags)
	}
	repaired, err := c.CryptoBackfillPackages(ctx, id)
	if err != nil || len(repaired.PackageNames) != 1 || repaired.PackageNames[0] != "lib" ||
		repaired.PackageLicenses[0] != "MIT" || repaired.PackageDepths[0] != 1 || repaired.Project != "p" {
		t.Fatalf("repaired packages: %#v %v", repaired, err)
	}
	licenses, err := c.CryptoBackfillLicenses(ctx, id)
	if err != nil || len(licenses) != 1 || licenses[0].LicenseID != "MIT" {
		t.Fatalf("repaired licenses: %#v %v", licenses, err)
	}
	findings, err := c.CryptoBackfillVulnerabilities(ctx, id)
	if err != nil || len(findings) != 1 || findings[0].Depth != 1 {
		t.Fatalf("repaired findings: %#v %v", findings, err)
	}
	if err := runCryptoRepair(ctx, c, cfg, nil, nil, journalDir); err != nil {
		t.Fatalf("second scan should be a no-op: %v", err)
	}
}
