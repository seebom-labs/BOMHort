package clickhouse

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/internal/cryptolibrary"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func TestCryptoLibrariesIntegration(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()
	name := "crypto-library-" + uuid.NewString()
	now := time.Now().UTC()
	purl := "pkg:deb/debian/libssl3@3.0.11-1?arch=amd64"
	add := func(version, cluster, tag string) uuid.UUID {
		id := uuid.New()
		if err := c.InsertSBOM(ctx, &models.SBOM{
			SBOMID: id, IngestedAt: now, SourceFile: id.String(), SPDXVersion: "SPDX-2.3",
			DocumentName: name, DocumentVersion: version, Project: name, Cluster: cluster, Namespace: cluster + "-ns", Tags: []string{tag},
			CreationDate: now, SHA256Hash: uuid.NewString(),
		}); err != nil {
			t.Fatal(err)
		}
		if err := c.InsertSBOMPackages(ctx, &models.SBOMPackages{
			SBOMID: id, IngestedAt: now, SourceFile: id.String(),
			PackageSPDXIDs: []string{"a", "b"}, PackageNames: []string{"libssl3", "openssl-helper"},
			PackageVersions: []string{"3.0.11-1", "1"}, PackagePURLs: []string{purl, "pkg:deb/debian/openssl-helper@1"},
			PackageLicenses: []string{"Apache-2.0", "MIT"},
		}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	add("1.0", "stage", "cncf")
	id := add("2.0", "prod", "sandbox")
	if err := c.InsertVulnerabilities(ctx, []models.Vulnerability{
		{DiscoveredAt: now, SBOMID: id, PURL: purl, VulnID: "GHSA-test-alias", Aliases: []string{"CVE-2099-1111"}, Severity: "HIGH"},
		{DiscoveredAt: now, SBOMID: id, PURL: purl, VulnID: "CVE-2099-2222", Severity: "MEDIUM"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := c.Conn.Exec(ctx, `INSERT INTO vex_statements (ingested_at, vex_id, document_id, source_file, product_purl,
		vuln_id, status, justification, vex_timestamp, sbom_id)
		VALUES (?, ?, 'fixture', 'fixture.json', ?, 'CVE-2099-1111', 'not_affected', '', ?, ?)`,
		now, uuid.New(), purl, now, id); err != nil {
		t.Fatal(err)
	}
	catalog, err := cryptolibrary.Default()
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.QueryCryptoLibraries(ctx, catalog, CryptoLibraryFilters{Project: name}, 1, 50)
	if err != nil || got.Total != 1 || len(got.Data) != 1 {
		t.Fatalf("latest: %+v, %v", got, err)
	}
	if got.Data[0].SBOMID != id.String() || got.Data[0].OpenVulnerabilities != 1 || got.Data[0].PQCCapability != "unknown" {
		t.Fatalf("latest result: %+v", got.Data[0])
	}
	got, err = c.QueryCryptoLibraries(ctx, catalog, CryptoLibraryFilters{Project: name, Historical: true}, 1, 1)
	if err != nil || got.Total != 2 || len(got.Data) != 1 {
		t.Fatalf("history: %+v, %v", got, err)
	}
	groups, err := c.QueryCryptoLibrarySummary(ctx, catalog, CryptoLibraryFilters{Project: name, Historical: true}, 1, 50)
	if err != nil || groups.Total != 1 || len(groups.Data) != 1 || groups.Data[0].ProjectCount != 1 || groups.Data[0].DocumentCount != 2 || groups.Data[0].OpenVulnerabilities != 1 {
		t.Fatalf("grouped history with VEX: %+v, %v", groups, err)
	}
	got, err = c.QueryCryptoLibraries(ctx, catalog, CryptoLibraryFilters{Project: name, Version: "1.0"}, 1, 50)
	if err != nil || got.Total != 1 || got.Data[0].Version != "1.0" {
		t.Fatalf("selected version: %+v, %v", got, err)
	}
	got, err = c.QueryCryptoLibraries(ctx, catalog, CryptoLibraryFilters{Project: name, Cluster: "stage", Namespace: "stage-ns", Tag: "cncf"}, 1, 50)
	if err != nil || got.Total != 1 || got.Data[0].Version != "1.0" {
		t.Fatalf("filtered latest: %+v, %v", got, err)
	}
	got, err = c.QueryCryptoLibraries(ctx, catalog, CryptoLibraryFilters{Project: name, Cluster: "stage", Tag: "sandbox"}, 1, 50)
	if err != nil || got.Total != 0 {
		t.Fatalf("ownership/tag intersection: %+v, %v", got, err)
	}
	got, err = c.QueryCryptoLibraries(ctx, catalog, CryptoLibraryFilters{Project: name, Cluster: "stage", Namespace: "prod-ns", Tag: "cncf"}, 1, 50)
	if err != nil || got.Total != 0 {
		t.Fatalf("namespace intersection: %+v, %v", got, err)
	}
}

func TestCryptoLibrariesLargeDocumentIntegration(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()
	now, id, project := time.Now().UTC(), uuid.New(), "crypto-large-"+uuid.NewString()
	if err := c.InsertSBOM(ctx, &models.SBOM{
		SBOMID: id, IngestedAt: now, SourceFile: id.String(), SPDXVersion: "SPDX-2.3",
		DocumentName: project, DocumentVersion: "1", Project: project, CreationDate: now, SHA256Hash: uuid.NewString(),
	}); err != nil {
		t.Fatal(err)
	}
	const size = 4000
	ids, names, versions, purls, licenses := make([]string, size), make([]string, size), make([]string, size), make([]string, size), make([]string, size)
	for i := range ids {
		ids[i], names[i], versions[i], purls[i], licenses[i] = fmt.Sprint(i), "other", "1", "pkg:generic/"+strings.Repeat("x", 160), "MIT"
	}
	names[size-1], purls[size-1] = "ring", "pkg:cargo/ring@1"
	if err := c.InsertSBOMPackages(ctx, &models.SBOMPackages{
		SBOMID: id, IngestedAt: now, SourceFile: id.String(),
		PackageSPDXIDs: ids, PackageNames: names, PackageVersions: versions, PackagePURLs: purls, PackageLicenses: licenses,
	}); err != nil {
		t.Fatal(err)
	}
	catalog, err := cryptolibrary.Default()
	if err != nil {
		t.Fatal(err)
	}
	filters := CryptoLibraryFilters{Project: project, Version: "1"}
	got, err := c.QueryCryptoLibraries(ctx, catalog, filters, 1, 50)
	if err != nil || got.Total != 1 || len(got.Data) != 1 || got.Data[0].PackageName != "ring" {
		t.Fatalf("large document: %+v, %v", got, err)
	}
	groups, err := c.QueryCryptoLibrarySummary(ctx, catalog, filters, 1, 50)
	if err != nil || groups.Total != 1 || len(groups.Data) != 1 || groups.Data[0].DocumentCount != 1 {
		t.Fatalf("large document groups: %+v, %v", groups, err)
	}
}

func TestCryptoLibraryProjectCountsIntegration(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()
	key := "pkg:cargo/test-" + uuid.NewString()
	catalog, err := cryptolibrary.Parse([]byte(fmt.Sprintf(`[{"match":%q,"name":"test"}]`, key)))
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	project := uuid.NewString()
	for i, name := range []string{project, project, project + "-other"} {
		id := uuid.New()
		if err := c.InsertSBOM(ctx, &models.SBOM{
			SBOMID: id, IngestedAt: now, SourceFile: id.String(), SPDXVersion: "SPDX-2.3",
			DocumentName: name, DocumentVersion: "1", Project: name, Cluster: "test",
			CreationDate: now, SHA256Hash: uuid.NewString(),
		}); err != nil {
			t.Fatal(err)
		}
		purls := []string{key + "@1.0.0"}
		ids, names, versions, licenses := []string{"x"}, []string{"test"}, []string{"1.0.0"}, []string{"MIT"}
		if i == 0 {
			purls = append(purls, purls[0])
			ids, names, versions, licenses = append(ids, "y"), append(names, "test"), append(versions, "1.0.0"), append(licenses, "MIT")
		} else if i == 1 {
			purls[0] += "?arch=amd64"
		}
		if err := c.InsertSBOMPackages(ctx, &models.SBOMPackages{
			SBOMID: id, IngestedAt: now, SourceFile: id.String(),
			PackageSPDXIDs: ids, PackageNames: names,
			PackageVersions: versions, PackagePURLs: purls, PackageLicenses: licenses,
		}); err != nil {
			t.Fatal(err)
		}
		if err := c.InsertVulnerabilities(ctx, []models.Vulnerability{{
			DiscoveredAt: now, SBOMID: id, PURL: purls[0], VulnID: "GHSA-summary-test",
			Aliases: []string{"CVE-2099-3333"}, Severity: "HIGH",
		}}); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			if err := c.Conn.Exec(ctx, `INSERT INTO vex_statements (ingested_at, vex_id, document_id, source_file,
				product_purl, vuln_id, status, justification, vex_timestamp, sbom_id)
				VALUES (?, ?, 'fixture', 'fixture.json', '*', 'CVE-2099-3333', 'not_affected', '', ?, ?)`,
				now, uuid.New(), now, id); err != nil {
				t.Fatal(err)
			}
		}
	}
	got, err := c.QueryCryptoLibraries(ctx, catalog, CryptoLibraryFilters{Cluster: "test"}, 1, 1)
	if err != nil || got.Total != 4 || len(got.Data) != 1 || got.Data[0].ProjectCount != 2 {
		t.Fatalf("fleet count before pagination: %+v, %v", got, err)
	}
	got, err = c.QueryCryptoLibraries(ctx, catalog, CryptoLibraryFilters{Project: project}, 1, 1)
	if err != nil || got.Total != 3 || got.Data[0].ProjectCount != 1 {
		t.Fatalf("project-filtered count: %+v, %v", got, err)
	}
	groups, err := c.QueryCryptoLibrarySummary(ctx, catalog, CryptoLibraryFilters{Cluster: "test"}, 1, 50)
	if err != nil || groups.Total != 1 || len(groups.Data) != 1 || groups.Data[0].ProjectCount != 2 || groups.Data[0].DocumentCount != 3 || groups.Data[0].OpenVulnerabilities != 2 || groups.Data[0].Reason != "multiple PURLs in group; inspect individual declarations" {
		t.Fatalf("grouped fleet: %+v, %v", groups, err)
	}
}

func TestCryptoLibrarySummaryPagingIntegration(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()
	key := "pkg:cargo/test-" + uuid.NewString()
	catalog, err := cryptolibrary.Parse([]byte(fmt.Sprintf(`[{"match":%q,"name":"test","pqc_from":"2.0.0","pqc_source":"reviewed"}]`, key)))
	if err != nil {
		t.Fatal(err)
	}
	now, id, project := time.Now().UTC(), uuid.New(), uuid.NewString()
	if err := c.InsertSBOM(ctx, &models.SBOM{
		SBOMID: id, IngestedAt: now, SourceFile: id.String(), SPDXVersion: "SPDX-2.3",
		DocumentName: project, DocumentVersion: "1", Project: project, CreationDate: now, SHA256Hash: uuid.NewString(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := c.InsertSBOMPackages(ctx, &models.SBOMPackages{
		SBOMID: id, IngestedAt: now, SourceFile: id.String(),
		PackageSPDXIDs: []string{"a", "b"}, PackageNames: []string{"test", "test"},
		PackageVersions: []string{"1.0.0", "2.0.0"}, PackagePURLs: []string{key + "@1.0.0", key + "@2.0.0"},
		PackageLicenses: []string{"MIT", "MIT"},
	}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		page    uint64
		version string
		status  string
	}{
		{1, "1.0.0", "unknown"},
		{2, "2.0.0", "catalogued_capability"},
	} {
		got, err := c.QueryCryptoLibrarySummary(ctx, catalog, CryptoLibraryFilters{Project: project}, tc.page, 1)
		if err != nil || got.Total != 2 || len(got.Data) != 1 || got.Data[0].PackageVersion != tc.version || got.Data[0].PQCCapability != tc.status {
			t.Fatalf("page %d: %+v, %v", tc.page, got, err)
		}
	}
}
