package clickhouse

// Integration test verifying CVSS insert column mapping, min_cvss filtering,
// cvss_score sorting (instance-wide, per-SBOM, per-project, and CSV stream),
// and the CVSS backfill query against a real ClickHouse instance.
// Skipped without CLICKHOUSE_HOST like the other query tests.

import (
	"context"
	"fmt"
	"math/rand"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/seebom-labs/bomhort/backend/pkg/dto"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

func TestCVSSRoundTripFilterSortStreamAndBackfill(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()

	n := rand.Intn(900000) + 100000
	project := fmt.Sprintf("cvss-proj-%d", n)
	cluster := fmt.Sprintf("cvss-cluster-%d", n)
	namespace := fmt.Sprintf("cvss-ns-%d", n)
	sbomID := uuid.New()
	sourceFile := fmt.Sprintf("%s.spdx.json", project)

	now := time.Now().UTC().Truncate(time.Second)
	if err := c.InsertSBOM(ctx, &models.SBOM{
		SBOMID:       sbomID,
		SourceFile:   sourceFile,
		SHA256Hash:   fmt.Sprintf("hash-cvss-%d", n),
		DocumentName: project,
		SPDXVersion:  "SPDX-2.3",
		CreationDate: now,
		CreatorTools: []string{},
		Tags:         []string{},
		Cluster:      cluster,
		Namespace:    namespace,
		Project:      project,
		IngestedAt:   now,
	}); err != nil {
		t.Fatalf("InsertSBOM: %v", err)
	}

	v31CritVec := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	v40HighVec := "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"
	v31HighVec := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
	v31MedVec := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
	v40UnscoredVec := "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" // 8.6 HIGH
	evidenceTime := time.Now().UTC().Add(-30 * time.Minute).Truncate(time.Second)

	// Make the lower-CVSS HIGH finding strictly newer than the higher-CVSS HIGH
	// finding so default ordering (severity ASC, discovered_at DESC) puts 7.5
	// before 8.7, whereas sort=cvss_score MUST put 8.7 before 7.5.
	older := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	newer := time.Now().UTC().Add(-1 * time.Hour).Truncate(time.Second)

	idCrit := fmt.Sprintf("CVE-2099-%d1", n)
	idV4High := fmt.Sprintf("CVE-2099-%d2", n)
	idV3High := fmt.Sprintf("CVE-2099-%d3", n)
	idMed := fmt.Sprintf("CVE-2099-%d4", n)
	idUnscored := fmt.Sprintf("CVE-2099-%d5", n)

	vulns := []models.Vulnerability{
		{
			DiscoveredAt: older, SBOMID: sbomID, SourceFile: sourceFile,
			PURL: "pkg:golang/cvss/crit@v1.0.0", VulnID: idCrit,
			Severity: "CRITICAL", CVSSScore: 9.8, CVSSVector: v31CritVec, CVSSVersion: "3.1",
			Summary: "crit", AffectedVersions: []string{}, FixedVersion: "v1.0.1",
			Aliases: []string{}, CWEIDs: []string{}, DependencyDepth: 1,
			Cluster: cluster, Namespace: namespace, Project: project,
		},
		{
			DiscoveredAt: older, SBOMID: sbomID, SourceFile: sourceFile,
			PURL: "pkg:golang/cvss/v4high@v1.0.0", VulnID: idV4High,
			Severity: "HIGH", CVSSScore: 8.7, CVSSVector: v40HighVec, CVSSVersion: "4.0",
			Summary: "v4 high", AffectedVersions: []string{}, FixedVersion: "v1.0.1",
			Aliases: []string{}, CWEIDs: []string{}, DependencyDepth: 1,
			Cluster: cluster, Namespace: namespace, Project: project,
		},
		{
			DiscoveredAt: newer, SBOMID: sbomID, SourceFile: sourceFile,
			PURL: "pkg:golang/cvss/v3high@v1.0.0", VulnID: idV3High,
			Severity: "HIGH", CVSSScore: 7.5, CVSSVector: v31HighVec, CVSSVersion: "3.1",
			Summary: "v3 high newer", AffectedVersions: []string{}, FixedVersion: "v1.0.1",
			Aliases: []string{}, CWEIDs: []string{}, DependencyDepth: 1,
			Cluster: cluster, Namespace: namespace, Project: project,
		},
		{
			DiscoveredAt: newer, SBOMID: sbomID, SourceFile: sourceFile,
			PURL: "pkg:golang/cvss/med@v1.0.0", VulnID: idMed,
			Severity: "MEDIUM", CVSSScore: 5.3, CVSSVector: v31MedVec, CVSSVersion: "3.1",
			Summary: "med", AffectedVersions: []string{}, FixedVersion: "v1.0.1",
			Aliases: []string{}, CWEIDs: []string{}, DependencyDepth: 1,
			Cluster: cluster, Namespace: namespace, Project: project,
		},
		{
			DiscoveredAt: older, SBOMID: sbomID, SourceFile: sourceFile,
			PURL: "pkg:golang/cvss/unscored@v1.0.0", VulnID: idUnscored,
			Severity: "CRITICAL", CVSSScore: 0, CVSSVector: v40UnscoredVec, CVSSVersion: "4.0",
			Summary: "unbackfilled v4", AffectedVersions: []string{}, FixedVersion: "v1.0.1",
			OSVJSON: `{"id":"` + idUnscored + `","severity":[{"type":"CVSS_V3","score":"` + v31CritVec + `"},{"type":"CVSS_V4","score":"` + v40UnscoredVec + `"}]}`,
			Aliases: []string{"CVE-2099-999999"}, CWEIDs: []string{"CWE-79"}, DependencyDepth: 1,
			Cluster: cluster, Namespace: namespace, Project: project,
			Reachability: models.ReachabilityReachable, EvidenceSource: "govulncheck v1.1.3",
			EvidenceRef: "build-77", EvidenceAt: evidenceTime,
		},
	}
	if err := c.InsertVulnerabilities(ctx, vulns); err != nil {
		t.Fatalf("InsertVulnerabilities: %v", err)
	}

	assertFilteredSorted := func(t *testing.T, label string, items []dto.VulnerabilityListItem) {
		t.Helper()
		if len(items) != 3 {
			t.Fatalf("%s: len = %d, want 3 (min_cvss=7.5 must drop 5.3 and 0): %+v", label, len(items), items)
		}
		wantOrder := []struct {
			id    string
			score float32
			vec   string
			ver   string
		}{
			{idCrit, 9.8, v31CritVec, "3.1"},
			{idV4High, 8.7, v40HighVec, "4.0"},
			{idV3High, 7.5, v31HighVec, "3.1"},
		}
		for i, w := range wantOrder {
			got := items[i]
			if got.VulnID != w.id || got.CVSSScore != w.score || got.CVSSVector != w.vec || got.CVSSVersion != w.ver {
				t.Errorf("%s[%d] = (%s, %v, %q, %q), want (%s, %v, %q, %q)",
					label, i, got.VulnID, got.CVSSScore, got.CVSSVector, got.CVSSVersion,
					w.id, w.score, w.vec, w.ver)
			}
		}
	}

	min := float32(7.5)

	// 1. Instance-wide listing (QueryVulnerabilities).
	resp, err := c.QueryVulnerabilities(ctx, 1, 50, "", VulnFilter{
		Projects: []string{project},
		MinCVSS:  &min,
		Sort:     "cvss_score",
	})
	if err != nil {
		t.Fatalf("QueryVulnerabilities: %v", err)
	}
	assertFilteredSorted(t, "QueryVulnerabilities", resp.Data)

	// 2. Per-SBOM listing (QuerySBOMVulnerabilitiesWithOptions).
	sbomItems, err := c.QuerySBOMVulnerabilitiesWithOptions(ctx, sbomID.String(), "", "", "", VulnListOptions{
		MinCVSS: &min,
		Sort:    "cvss_score",
	})
	if err != nil {
		t.Fatalf("QuerySBOMVulnerabilitiesWithOptions: %v", err)
	}
	assertFilteredSorted(t, "QuerySBOMVulnerabilitiesWithOptions", sbomItems)

	// 3. Per-project listing (QueryProjectVulnerabilitiesWithOptions).
	projItems, err := c.QueryProjectVulnerabilitiesWithOptions(ctx, project, "", VulnListOptions{
		MinCVSS: &min,
		Sort:    "cvss_score",
	})
	if err != nil {
		t.Fatalf("QueryProjectVulnerabilitiesWithOptions: %v", err)
	}
	assertFilteredSorted(t, "QueryProjectVulnerabilitiesWithOptions", projItems)

	// 4. CSV streaming query (StreamVulnerabilities).
	cur, err := c.StreamVulnerabilities(ctx, "", VulnFilter{
		Projects: []string{project},
		MinCVSS:  &min,
		Sort:     "cvss_score",
	})
	if err != nil {
		t.Fatalf("StreamVulnerabilities: %v", err)
	}
	var streamed []dto.VulnerabilityListItem
	for cur.Next() {
		streamed = append(streamed, cur.Item())
	}
	if err := cur.Err(); err != nil {
		_ = cur.Close()
		t.Fatalf("StreamVulnerabilities cursor err: %v", err)
	}
	_ = cur.Close()
	assertFilteredSorted(t, "StreamVulnerabilities", streamed)

	// 5. Keyset-paged backfill query locates the cvss_score = 0 v4.0 row with
	//    full metadata (including reachability evidence), and re-inserting with
	//    updated CVSSScore + Severity preserves evidence and updates sort rank.
	var (
		cursor *CVSSBackfillCursor
		target *models.Vulnerability
	)
	for {
		page, err := c.QueryVulnerabilitiesNeedingCVSSBackfillPage(ctx, cursor, 2)
		if err != nil {
			t.Fatalf("QueryVulnerabilitiesNeedingCVSSBackfillPage: %v", err)
		}
		if len(page) == 0 {
			break
		}
		for i := range page {
			if page[i].SBOMID == sbomID && page[i].VulnID == idUnscored {
				cp := page[i]
				target = &cp
			}
		}
		if target != nil || len(page) < 2 {
			break
		}
		last := page[len(page)-1]
		cursor = &CVSSBackfillCursor{SBOMID: last.SBOMID, VulnID: last.VulnID, PURL: last.PURL}
	}
	if target == nil {
		t.Fatalf("unbackfilled row %s not returned by QueryVulnerabilitiesNeedingCVSSBackfillPage", idUnscored)
	}
	if target.CVSSVector != v40UnscoredVec || target.CVSSVersion != "4.0" || target.Project != project || target.Cluster != cluster ||
		target.Reachability != models.ReachabilityReachable || target.EvidenceSource != "govulncheck v1.1.3" ||
		target.EvidenceRef != "build-77" || !target.EvidenceAt.Equal(evidenceTime) {
		t.Errorf("backfill candidate metadata mismatch: %+v", target)
	}
	target.CVSSScore = 8.6
	target.Severity = "HIGH"
	if err := c.InsertVulnerabilities(ctx, []models.Vulnerability{*target}); err != nil {
		t.Fatalf("InsertVulnerabilities backfill write: %v", err)
	}
	afterBackfill, err := c.QuerySBOMVulnerabilitiesWithOptions(ctx, sbomID.String(), "", "", "", VulnListOptions{
		MinCVSS: &min,
		Sort:    "cvss_score",
	})
	if err != nil {
		t.Fatalf("QuerySBOMVulnerabilitiesWithOptions after backfill: %v", err)
	}
	if len(afterBackfill) != 4 || afterBackfill[2].VulnID != idUnscored ||
		afterBackfill[2].CVSSScore != 8.6 || afterBackfill[2].Severity != "HIGH" ||
		afterBackfill[2].Reachability != models.ReachabilityReachable ||
		afterBackfill[2].EvidenceSource != "govulncheck v1.1.3" ||
		afterBackfill[2].EvidenceRef != "build-77" ||
		afterBackfill[2].EvidenceAt != evidenceTime.Format(time.RFC3339) {
		t.Errorf("after backfill expected %s at rank 2 with score 8.6, severity HIGH, and preserved evidence, got %+v", idUnscored, afterBackfill)
	}

	markerName := fmt.Sprintf("test_cvss_marker_%d", n)
	if done, err := c.HasDataMigration(ctx, markerName); err != nil || done {
		t.Fatalf("HasDataMigration before Record = (%v, %v), want (false, nil)", done, err)
	}
	if err := c.RecordDataMigration(ctx, markerName); err != nil {
		t.Fatalf("RecordDataMigration: %v", err)
	}
	if done, err := c.HasDataMigration(ctx, markerName); err != nil || !done {
		t.Fatalf("HasDataMigration after Record = (%v, %v), want (true, nil)", done, err)
	}
}
