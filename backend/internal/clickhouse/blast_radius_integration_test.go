package clickhouse

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/seebom-labs/bomhort/backend/internal/depgraph"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

// TestBlastRadiusSeeded exercises QueryBlastRadius against a real ClickHouse
// instance. Skipped unless CLICKHOUSE_HOST is set.
func TestBlastRadiusSeeded(t *testing.T) {
	c := testClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	tag := strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	pkgName := "it/blast-" + tag
	purlOld := "pkg:golang/" + pkgName + "@v0.17.0"
	purlMid := "pkg:golang/" + pkgName + "@v0.20.0"
	purlNew := "pkg:golang/" + pkgName + "@v0.33.0"
	projA := "it-blast-a-" + tag
	projB := "it-blast-b-" + tag
	projC := "it-blast-c-" + tag
	sbomA := uuid.New()
	sbomB := uuid.New()
	sbomC := uuid.New()
	sbomMid := uuid.New()

	t.Cleanup(func() {
		ids := []uuid.UUID{sbomA, sbomB, sbomC, sbomMid}
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cleanCancel()
		for _, table := range []string{"sbom_packages", "vulnerabilities"} {
			_ = c.Conn.Exec(cleanCtx, "ALTER TABLE "+table+" DELETE WHERE sbom_id IN (?) SETTINGS mutations_sync = 1", ids)
		}
	})

	insert := func(id uuid.UUID, proj, ver, p string, depth uint16, at time.Time) {
		t.Helper()
		if err := c.InsertSBOMPackages(ctx, &models.SBOMPackages{
			IngestedAt:      at,
			SBOMID:          id,
			SourceFile:      "integration-test/" + proj + ".spdx.json",
			Project:         proj,
			PackageSPDXIDs:  []string{"SPDXRef-1"},
			PackageNames:    []string{pkgName},
			PackageVersions: []string{ver},
			PackagePURLs:    []string{p},
			PackageLicenses: []string{"BSD-3-Clause"},
			PackageDepths:   []uint16{depth},
		}); err != nil {
			t.Fatalf("InsertSBOMPackages(%s): %v", proj, err)
		}
	}
	base := time.Now().UTC().Truncate(time.Second)
	insert(sbomA, projA, "v0.17.0", purlOld, 1, base)
	insert(sbomB, projB, "v0.33.0", purlNew, 2, base)
	// Insert a rescan replacement for sbomC (v1.0.0 replaced by v2.0.0); FINAL must hide the old row.
	insert(sbomC, projC, "v1.0.0", "pkg:golang/"+pkgName+"@v1.0.0", 1, base)
	insert(sbomC, projC, "v2.0.0", "pkg:golang/"+pkgName+"@v2.0.0", 1, base.Add(2*time.Second))

	// Also seed a matching version without CVE so we verify per-project CVE scoping.
	insert(sbomMid, "it-blast-mid-"+tag, "v0.20.0", purlMid, 2, base)

	if err := c.InsertVulnerabilities(ctx, []models.Vulnerability{{
		DiscoveredAt:    base,
		SBOMID:          sbomA,
		SourceFile:      "integration-test/" + projA + ".spdx.json",
		Project:         projA,
		PURL:            purlOld,
		VulnID:          "GO-2024-9999",
		Aliases:         []string{"CVE-2024-45338"},
		Severity:        "HIGH",
		Summary:         "test vuln",
		FixedVersion:    "v0.33.0",
		DependencyDepth: 1,
	}}); err != nil {
		t.Fatalf("InsertVulnerabilities: %v", err)
	}

	constraint, err := ParseVersionConstraint("<0.23.0")
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.QueryBlastRadius(ctx, pkgName, "", constraint, 1, 50, false)
	if err != nil {
		t.Fatalf("QueryBlastRadius: %v", err)
	}
	if res.TotalAffectedProjects != 2 || res.TotalAffectedSBOMs != 2 {
		t.Fatalf("got projects=%d sboms=%d (%+v), want 2/2", res.TotalAffectedProjects, res.TotalAffectedSBOMs, res.Projects)
	}
	if res.Projects[0].ProjectName != projA || res.Projects[0].DependencyScope != depgraph.ScopeDirect {
		t.Errorf("unexpected projA: %+v", res.Projects[0])
	}
	if len(res.Projects[0].KnownVulnerabilities) != 1 || res.Projects[0].KnownVulnerabilities[0] != "CVE-2024-45338" {
		t.Errorf("expected CVE-2024-45338 on projA, got %+v", res.Projects[0].KnownVulnerabilities)
	}
	if len(res.Projects[1].KnownVulnerabilities) != 0 {
		t.Errorf("expected no CVEs on mid project, got %+v", res.Projects[1].KnownVulnerabilities)
	}
	if res.SeverityDistribution.High != 1 || len(res.KnownVulnerabilities) != 1 {
		t.Errorf("unexpected vulnerabilities: dist=%+v list=%+v", res.SeverityDistribution, res.KnownVulnerabilities)
	}

	// Rescan replacement for sbomC (v1.0.0 -> v2.0.0) must not match <1.5.0.
	rescan, err := ParseVersionConstraint("<1.5.0")
	if err != nil {
		t.Fatal(err)
	}
	rescanRes, err := c.QueryBlastRadius(ctx, pkgName, "", rescan, 1, 50, false)
	if err != nil {
		t.Fatalf("QueryBlastRadius(rescan): %v", err)
	}
	for _, p := range rescanRes.Projects {
		if p.ProjectName == projC {
			t.Errorf("stale unmerged row for %s returned under <1.5.0: %+v", projC, p)
		}
	}

	allRes, err := c.QueryBlastRadius(ctx, pkgName, "", VersionConstraint{}, 1, 50, false)
	if err != nil {
		t.Fatalf("QueryBlastRadius(unfiltered): %v", err)
	}
	if allRes.TotalAffectedProjects != 4 {
		t.Errorf("unfiltered TotalAffectedProjects = %d, want 4", allRes.TotalAffectedProjects)
	}
}
