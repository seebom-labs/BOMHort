package clickhouse

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

// TestLookalikeColdCacheVisibleInTree verifies that when an SBOM is ingested
// with a cold cache (empty lookalike_of in sbom_packages), the subsequent
// population of lookalike_cache makes the lookalike visible when querying the
// dependency tree (#531).
func TestLookalikeColdCacheVisibleInTree(t *testing.T) {
	c := testClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	sbomID := uuid.New()
	pkgName := "crossenv-" + uuid.NewString()[:8]
	purl := "pkg:npm/" + pkgName + "@1.0.0"
	project := "cold-cache-project-" + uuid.NewString()[:8]
	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanCancel()
		for _, table := range []string{"sboms", "sbom_packages"} {
			_ = c.Conn.Exec(cleanCtx, "ALTER TABLE "+table+" DELETE WHERE sbom_id = ? SETTINGS mutations_sync = 1", sbomID)
		}
		_ = c.Conn.Exec(cleanCtx, "ALTER TABLE lookalike_cache DELETE WHERE package = ? SETTINGS mutations_sync = 1", pkgName)
	})

	if err := c.InsertSBOM(ctx, &models.SBOM{
		IngestedAt:   time.Now(),
		SBOMID:       sbomID,
		SourceFile:   "cold-cache-test.spdx.json",
		SPDXVersion:  "SPDX-2.3",
		DocumentName: project,
		Project:      project,
		SHA256Hash:   uuid.NewString(),
		CreationDate: time.Now(),
	}); err != nil {
		t.Fatalf("InsertSBOM: %v", err)
	}

	if err := c.InsertSBOMPackages(ctx, &models.SBOMPackages{
		IngestedAt:       time.Now(),
		SBOMID:           sbomID,
		SourceFile:       "cold-cache-test.spdx.json",
		Project:          project,
		PackageSPDXIDs:   []string{"SPDXRef-1"},
		PackageNames:     []string{pkgName},
		PackageVersions:  []string{"1.0.0"},
		PackagePURLs:     []string{purl},
		PackageLicenses:  []string{"MIT"},
		RelSourceIndices: []uint32{},
		RelTargetIndices: []uint32{},
		RelTypes:         []string{},
		PackageDepths:    []uint16{0},
		LookalikeOf:      []string{""},
	}); err != nil {
		t.Fatalf("InsertSBOMPackages: %v", err)
	}

	// 1. Before cache is populated: tree node has no lookalikes.
	nodes, err := c.QuerySBOMDependencies(ctx, sbomID.String())
	if err != nil {
		t.Fatalf("QuerySBOMDependencies: %v", err)
	}
	if len(nodes) != 1 || len(nodes[0].LookalikeOf) != 0 {
		t.Fatalf("expected 1 node with empty LookalikeOf on cold cache, got %+v", nodes)
	}

	// 2. Background lookup completes and writes to lookalike_cache.
	wantLookalikes := []string{"cross-env"}
	if err := c.InsertLookalikeCache(ctx, map[string][]string{
		"npm:" + pkgName: wantLookalikes,
	}); err != nil {
		t.Fatalf("InsertLookalikeCache: %v", err)
	}

	// 3. Querying the dependency tree now reads from cache and shows the lookalike.
	nodesAfter, err := c.QuerySBOMDependencies(ctx, sbomID.String())
	if err != nil {
		t.Fatalf("QuerySBOMDependencies after cache: %v", err)
	}
	if len(nodesAfter) != 1 || !reflect.DeepEqual(nodesAfter[0].LookalikeOf, wantLookalikes) {
		t.Fatalf("LookalikeOf in tree = %+v, want %v", nodesAfter, wantLookalikes)
	}

	// 4. QueryProjectPackages also surfaces LookalikeOf for the package.
	projPkgs, err := c.QueryProjectPackages(ctx, project, 1, 10, "")
	if err != nil {
		t.Fatalf("QueryProjectPackages: %v", err)
	}
	if len(projPkgs.Data) != 1 || !reflect.DeepEqual(projPkgs.Data[0].LookalikeOf, wantLookalikes) {
		t.Fatalf("QueryProjectPackages LookalikeOf = %+v, want %v", projPkgs.Data, wantLookalikes)
	}
}

// TestPackageDetailEcosystemAmbiguity verifies ecosystem disambiguation when
// multiple ecosystems store the same package name in lookalike_cache (#531).
func TestPackageDetailEcosystemAmbiguity(t *testing.T) {
	c := testClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	pkgName := "ambig-" + uuid.NewString()[:8]
	unambigPkg := "unambig-" + uuid.NewString()[:8]
	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanCancel()
		_ = c.Conn.Exec(cleanCtx,
			"ALTER TABLE lookalike_cache DELETE WHERE package IN (?, ?) SETTINGS mutations_sync = 1",
			pkgName, unambigPkg)
	})

	npmLookalikes := []string{"npm-target"}
	pypiLookalikes := []string{"pypi-target"}
	if err := c.InsertLookalikeCache(ctx, map[string][]string{
		"npm:" + pkgName:  npmLookalikes,
		"pypi:" + pkgName: pypiLookalikes,
	}); err != nil {
		t.Fatalf("InsertLookalikeCache: %v", err)
	}

	detailNPM, err := c.QueryPackageDetail(ctx, pkgName, "npm", 1, 10)
	if err != nil {
		t.Fatalf("QueryPackageDetail npm: %v", err)
	}
	if !reflect.DeepEqual(detailNPM.LookalikeOf, npmLookalikes) {
		t.Fatalf("npm lookalike = %v, want %v", detailNPM.LookalikeOf, npmLookalikes)
	}

	detailPyPI, err := c.QueryPackageDetail(ctx, pkgName, "pypi", 1, 10)
	if err != nil {
		t.Fatalf("QueryPackageDetail pypi: %v", err)
	}
	if !reflect.DeepEqual(detailPyPI.LookalikeOf, pypiLookalikes) {
		t.Fatalf("pypi lookalike = %v, want %v", detailPyPI.LookalikeOf, pypiLookalikes)
	}

	detailAmbig, err := c.QueryPackageDetail(ctx, pkgName, "", 1, 10)
	if err != nil {
		t.Fatalf("QueryPackageDetail ambiguous: %v", err)
	}
	if len(detailAmbig.LookalikeOf) != 0 {
		t.Fatalf("expected empty lookalikes for ambiguous package, got %v", detailAmbig.LookalikeOf)
	}

	unambigLookalikes := []string{"unambig-target"}
	if err := c.InsertLookalikeCache(ctx, map[string][]string{
		"npm:" + unambigPkg: unambigLookalikes,
	}); err != nil {
		t.Fatalf("InsertLookalikeCache: %v", err)
	}

	detailUnambig, err := c.QueryPackageDetail(ctx, unambigPkg, "", 1, 10)
	if err != nil {
		t.Fatalf("QueryPackageDetail unambig: %v", err)
	}
	if !reflect.DeepEqual(detailUnambig.LookalikeOf, unambigLookalikes) {
		t.Fatalf("unambig lookalike = %v, want %v", detailUnambig.LookalikeOf, unambigLookalikes)
	}
}

// TestMaliciousFindingsOrderVEXAndFilter checks MAL-* sorting, dashboard
// compromised count, kind filtering, and wildcard VEX immunity (#531).
func TestMaliciousFindingsOrderVEXAndFilter(t *testing.T) {
	c := testClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	sbomID := uuid.New()
	project := "mal-proj-" + uuid.NewString()[:8]
	malPURL := "pkg:npm/evil-" + uuid.NewString()[:6] + "@1.0.0"
	vulnPURL := "pkg:npm/norm-" + uuid.NewString()[:6] + "@1.0.0"
	malID := "MAL-2026-" + uuid.NewString()[:6]
	cveID := "CVE-2026-9910"
	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanCancel()
		for _, table := range []string{"sboms", "sbom_packages", "vulnerabilities", "vex_statements"} {
			_ = c.Conn.Exec(cleanCtx, "ALTER TABLE "+table+" DELETE WHERE sbom_id = ? SETTINGS mutations_sync = 1", sbomID)
		}
	})

	now := time.Now().UTC().Truncate(time.Second)
	if err := c.InsertSBOM(ctx, &models.SBOM{
		IngestedAt: now, SBOMID: sbomID, SourceFile: "mal.cdx.json",
		SPDXVersion: "CycloneDX-1.5", DocumentName: project, Project: project,
		SHA256Hash: uuid.NewString(), CreationDate: now,
	}); err != nil {
		t.Fatalf("InsertSBOM: %v", err)
	}
	if err := c.InsertSBOMPackages(ctx, &models.SBOMPackages{
		IngestedAt: now, SBOMID: sbomID, SourceFile: "mal.cdx.json", Project: project,
		PackageSPDXIDs: []string{"1", "2"}, PackageNames: []string{"evil", "norm"},
		PackageVersions: []string{"1.0.0", "1.0.0"}, PackagePURLs: []string{malPURL, vulnPURL},
		PackageLicenses: []string{"MIT", "MIT"}, PackageDepths: []uint16{1, 1},
	}); err != nil {
		t.Fatalf("InsertSBOMPackages: %v", err)
	}
	if err := c.InsertVulnerabilities(ctx, []models.Vulnerability{
		{
			DiscoveredAt: now, SBOMID: sbomID, Project: project, PURL: vulnPURL,
			VulnID: cveID, Severity: "CRITICAL", CVSSScore: 9.8, Summary: "normal critical vuln",
		},
		{
			DiscoveredAt: now.Add(-time.Hour), SBOMID: sbomID, Project: project, PURL: malPURL,
			VulnID: malID, Aliases: []string{"GHSA-mal-0001"}, Severity: "CRITICAL", Summary: "malicious package",
			FindingKind: models.FindingKindMalicious,
		},
	}); err != nil {
		t.Fatalf("InsertVulnerabilities: %v", err)
	}
	// Global wildcard VEX must NOT suppress malicious finding, even by alias.
	if err := c.InsertVEXStatements(ctx, []models.VEXStatement{{
		IngestedAt: now, VEXID: uuid.New(), DocumentID: "wild-vex-" + uuid.NewString(),
		SBOMID: sbomID.String(), Project: project, VulnID: "GHSA-mal-0001", ProductPURL: "*",
		Status: "not_affected", Justification: "component_not_present", VEXTimestamp: now,
	}}); err != nil {
		t.Fatalf("InsertVEXStatements: %v", err)
	}

	stats, err := c.QueryDashboardStats(ctx, VulnFilter{Projects: []string{project}})
	if err != nil {
		t.Fatalf("QueryDashboardStats: %v", err)
	}
	if stats.CompromisedPackages != 1 {
		t.Fatalf("CompromisedPackages = %d, want 1", stats.CompromisedPackages)
	}

	// Malicious finding sorts before normal CRITICAL CVE and ignores wildcard VEX.
	sbomItems, err := c.QuerySBOMVulnerabilitiesWithOptions(ctx, sbomID.String(), "", "", "", VulnListOptions{})
	if err != nil {
		t.Fatalf("QuerySBOMVulnerabilitiesWithOptions: %v", err)
	}
	if len(sbomItems) != 2 || sbomItems[0].VulnID != malID || sbomItems[0].FindingKind != models.FindingKindMalicious || sbomItems[0].VEXStatus != "" {
		t.Fatalf("unexpected SBOM items (malicious should be first with empty VEX): %+v", sbomItems)
	}

	// Kind filter returns only malicious findings across SBOM, project, and corpus endpoints.
	malOnlySBOM, err := c.QuerySBOMVulnerabilitiesWithOptions(ctx, sbomID.String(), "", "", "", VulnListOptions{Kind: models.FindingKindMalicious})
	if err != nil {
		t.Fatalf("QuerySBOMVulnerabilitiesWithOptions(kind=malicious): %v", err)
	}
	if len(malOnlySBOM) != 1 || malOnlySBOM[0].VulnID != malID {
		t.Fatalf("got %+v, want [%s]", malOnlySBOM, malID)
	}

	projItems, err := c.QueryProjectVulnerabilitiesWithOptions(ctx, project, "", VulnListOptions{Kind: models.FindingKindMalicious})
	if err != nil {
		t.Fatalf("QueryProjectVulnerabilitiesWithOptions(kind=malicious): %v", err)
	}
	if len(projItems) != 1 || projItems[0].VulnID != malID || projItems[0].VEXStatus != "" {
		t.Fatalf("got projItems %+v, want single unsuppressed %s", projItems, malID)
	}

	corpus, err := c.QueryVulnerabilities(ctx, 1, 10, "", VulnFilter{Projects: []string{project}, Kind: models.FindingKindMalicious})
	if err != nil {
		t.Fatalf("QueryVulnerabilities(kind=malicious): %v", err)
	}
	if corpus.Total != 1 || len(corpus.Data) != 1 || corpus.Data[0].VulnID != malID {
		t.Fatalf("got corpus %+v", corpus)
	}

	// QueryAffectedProjectsByCVE accessed via alias ignores wildcard VEX for malicious findings.
	affected, err := c.QueryAffectedProjectsByCVE(ctx, "GHSA-mal-0001", VulnFilter{Projects: []string{project}})
	if err != nil {
		t.Fatalf("QueryAffectedProjectsByCVE(alias): %v", err)
	}
	if len(affected) != 1 || affected[0].VEXStatus != "" {
		t.Fatalf("affected via alias = %+v, want VEXStatus empty", affected)
	}
}
