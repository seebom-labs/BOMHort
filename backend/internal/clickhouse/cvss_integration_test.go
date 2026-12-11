package clickhouse

// Integration test verifying CVSS insert column mapping, min_cvss filtering,
// cvss_score sorting (instance-wide, per-SBOM, per-project, and CSV stream),
// and the two-phase CVSS backfill queries (keys-first pagination + rows-by-key
// tuple lookup) against a real ClickHouse instance.
// Skipped without CLICKHOUSE_HOST like the other query tests.

import (
	"context"
	"fmt"
	"math/rand"
	"slices"
	"strings"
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

	// 5. Two-phase backfill queries locate the cvss_score = 0 / cvss_version = '4.0'
	//    keys for this SBOM, fetch full rows by primary-key tuple IN (...), and
	//    re-insert updated CVSSScore + Severity while preserving reachability evidence.
	keys, err := c.QueryCVSSBackfillKeysPage(ctx, &CVSSBackfillKey{SBOMID: sbomID}, 2)
	if err != nil {
		t.Fatalf("QueryCVSSBackfillKeysPage: %v", err)
	}
	// Only idV4High (cvss_version = '4.0') and idUnscored (cvss_score = 0, cvss_version = '4.0')
	// in this SBOM match (cvss_score = 0 OR cvss_version = '4.0'); the three scored v3.1 rows do not.
	wantKeys := []CVSSBackfillKey{
		{SBOMID: sbomID, VulnID: idV4High, PURL: "pkg:golang/cvss/v4high@v1.0.0"},
		{SBOMID: sbomID, VulnID: idUnscored, PURL: "pkg:golang/cvss/unscored@v1.0.0"},
	}
	if !slices.Equal(keys, wantKeys) {
		t.Fatalf("QueryCVSSBackfillKeysPage for sbom = %+v, want %+v", keys, wantKeys)
	}

	fetched, err := c.QueryVulnerabilitiesByKeys(ctx, keys)
	if err != nil {
		t.Fatalf("QueryVulnerabilitiesByKeys: %v", err)
	}
	// idV4High had empty OSVJSON above, so `AND osv_json != ''` leaves only idUnscored.
	if len(fetched) != 1 || fetched[0].VulnID != idUnscored {
		t.Fatalf("QueryVulnerabilitiesByKeys = %+v, want [%s]", fetched, idUnscored)
	}
	target := &fetched[0]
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

// TestCVSSBackfillKeysPagingCursorOrderAndLimit verifies against a live
// ClickHouse instance that QueryCVSSBackfillKeysPage enforces ORDER BY
// (sbom_id, vuln_id, purl) across separate MergeTree parts inserted out of
// order, honors LIMIT on both the initial (nil cursor) and keyset-cursor
// queries, advances strictly past the cursor (`>` rather than `>=`), and pairs
// cleanly with QueryVulnerabilitiesByKeys (`IN (?) AND osv_json != ”`).
func TestCVSSBackfillKeysPagingCursorOrderAndLimit(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()

	sbomID := uuid.New()
	now := time.Now().UTC().Truncate(time.Second)

	// Insert 6 matching rows in 6 separate InsertVulnerabilities calls (6
	// separate MergeTree parts) in deliberately scrambled (vuln_id, purl) order,
	// plus 1 already-scored v3.1 row that must NOT match the filter.
	separateParts := []models.Vulnerability{
		{
			DiscoveredAt: now, SBOMID: sbomID, SourceFile: "order.spdx.json",
			VulnID: "CVE-2099-Z6", PURL: "pkg:golang/example.com/z@v1.0.0",
			Severity: "HIGH", CVSSScore: 0, OSVJSON: `{"id":"CVE-2099-Z6"}`,
			AffectedVersions: []string{}, Aliases: []string{}, CWEIDs: []string{},
		},
		{
			// Empty osv_json: included in keys page (no osv_json filter), excluded by QueryVulnerabilitiesByKeys.
			DiscoveredAt: now, SBOMID: sbomID, SourceFile: "order.spdx.json",
			VulnID: "CVE-2099-D5", PURL: "pkg:golang/example.com/d@v1.0.0",
			Severity: "MEDIUM", CVSSScore: 0, OSVJSON: "",
			AffectedVersions: []string{}, Aliases: []string{}, CWEIDs: []string{},
		},
		{
			// Already-scored v3.1 row: must NOT appear in QueryCVSSBackfillKeysPage.
			DiscoveredAt: now, SBOMID: sbomID, SourceFile: "order.spdx.json",
			VulnID: "CVE-2099-C3-SCORED-V3", PURL: "pkg:golang/example.com/v3@v1.0.0",
			Severity: "HIGH", CVSSScore: 7.5, CVSSVersion: "3.1", OSVJSON: `{"id":"CVE-2099-C3-SCORED-V3"}`,
			AffectedVersions: []string{}, Aliases: []string{}, CWEIDs: []string{},
		},
		{
			// Non-zero score with cvss_version = '4.0': MUST appear via `OR cvss_version = '4.0'`.
			DiscoveredAt: now, SBOMID: sbomID, SourceFile: "order.spdx.json",
			VulnID: "CVE-2099-C4", PURL: "pkg:golang/example.com/c@v1.0.0",
			Severity: "CRITICAL", CVSSScore: 8.6, CVSSVersion: "4.0", OSVJSON: `{"id":"CVE-2099-C4"}`,
			AffectedVersions: []string{}, Aliases: []string{}, CWEIDs: []string{},
		},
		{
			// Same vuln_id ("CVE-2099-B2"), higher purl inserted BEFORE lower purl.
			DiscoveredAt: now, SBOMID: sbomID, SourceFile: "order.spdx.json",
			VulnID: "CVE-2099-B2", PURL: "pkg:golang/example.com/z-second@v1.0.0",
			Severity: "HIGH", CVSSScore: 0, OSVJSON: `{"id":"CVE-2099-B2"}`,
			AffectedVersions: []string{}, Aliases: []string{}, CWEIDs: []string{},
		},
		{
			DiscoveredAt: now, SBOMID: sbomID, SourceFile: "order.spdx.json",
			VulnID: "CVE-2099-A1", PURL: "pkg:golang/example.com/a@v1.0.0",
			Severity: "HIGH", CVSSScore: 0, OSVJSON: `{"id":"CVE-2099-A1"}`,
			AffectedVersions: []string{}, Aliases: []string{}, CWEIDs: []string{},
		},
		{
			// Same vuln_id ("CVE-2099-B2"), lower purl inserted LAST.
			DiscoveredAt: now, SBOMID: sbomID, SourceFile: "order.spdx.json",
			VulnID: "CVE-2099-B2", PURL: "pkg:golang/example.com/a-first@v1.0.0",
			Severity: "HIGH", CVSSScore: 0, OSVJSON: `{"id":"CVE-2099-B2"}`,
			AffectedVersions: []string{}, Aliases: []string{}, CWEIDs: []string{},
		},
	}
	for i, row := range separateParts {
		if err := c.InsertVulnerabilities(ctx, []models.Vulnerability{row}); err != nil {
			t.Fatalf("InsertVulnerabilities part %d: %v", i, err)
		}
	}

	// 1. Initial (nil-cursor) query must honor LIMIT=2 and connect cleanly into
	//    the cursor branch without repeating nilPage[1].
	nilPage, err := c.QueryCVSSBackfillKeysPage(ctx, nil, 2)
	if err != nil {
		t.Fatalf("QueryCVSSBackfillKeysPage(nil, 2): %v", err)
	}
	if len(nilPage) != 2 {
		t.Fatalf("QueryCVSSBackfillKeysPage(nil, 2) returned %d keys, want 2 (LIMIT ignored?)", len(nilPage))
	}
	afterNilPage, err := c.QueryCVSSBackfillKeysPage(ctx, &nilPage[1], 2)
	if err != nil {
		t.Fatalf("QueryCVSSBackfillKeysPage(&nilPage[1], 2): %v", err)
	}
	if len(afterNilPage) == 0 || afterNilPage[0] == nilPage[1] {
		t.Fatalf("cursor query after nilPage[1]=%+v returned %+v (cursor used >= instead of >?)", nilPage[1], afterNilPage)
	}

	// 2. Page through this SBOM's 6 matching keys 2 at a time:
	//    Page 1 -> [A1, B2/a-first]
	//    Page 2 -> [B2/z-second, C4]   (same vuln_id across page boundary!)
	//    Page 3 -> [D5, Z6]
	p1, err := c.QueryCVSSBackfillKeysPage(ctx, &CVSSBackfillKey{SBOMID: sbomID}, 2)
	if err != nil {
		t.Fatalf("page 1: %v", err)
	}
	wantP1 := []CVSSBackfillKey{
		{SBOMID: sbomID, VulnID: "CVE-2099-A1", PURL: "pkg:golang/example.com/a@v1.0.0"},
		{SBOMID: sbomID, VulnID: "CVE-2099-B2", PURL: "pkg:golang/example.com/a-first@v1.0.0"},
	}
	if !slices.Equal(p1, wantP1) {
		t.Fatalf("page 1 = %+v, want %+v", p1, wantP1)
	}

	p2, err := c.QueryCVSSBackfillKeysPage(ctx, &p1[1], 2)
	if err != nil {
		t.Fatalf("page 2: %v", err)
	}
	wantP2 := []CVSSBackfillKey{
		{SBOMID: sbomID, VulnID: "CVE-2099-B2", PURL: "pkg:golang/example.com/z-second@v1.0.0"},
		{SBOMID: sbomID, VulnID: "CVE-2099-C4", PURL: "pkg:golang/example.com/c@v1.0.0"},
	}
	if !slices.Equal(p2, wantP2) {
		t.Fatalf("page 2 = %+v, want %+v", p2, wantP2)
	}

	p3, err := c.QueryCVSSBackfillKeysPage(ctx, &p2[1], 2)
	if err != nil {
		t.Fatalf("page 3: %v", err)
	}
	wantP3 := []CVSSBackfillKey{
		{SBOMID: sbomID, VulnID: "CVE-2099-D5", PURL: "pkg:golang/example.com/d@v1.0.0"},
		{SBOMID: sbomID, VulnID: "CVE-2099-Z6", PURL: "pkg:golang/example.com/z@v1.0.0"},
	}
	if !slices.Equal(p3, wantP3) {
		t.Fatalf("page 3 = %+v, want %+v", p3, wantP3)
	}

	// Next key after Z6 must not belong to sbomID anymore.
	p4, err := c.QueryCVSSBackfillKeysPage(ctx, &p3[1], 2)
	if err != nil {
		t.Fatalf("page 4: %v", err)
	}
	for _, k := range p4 {
		if k.SBOMID == sbomID {
			t.Fatalf("unexpected extra key for sbomID after Z6: %+v", k)
		}
	}

	// 3. QueryVulnerabilitiesByKeys fetches full rows for those 6 keys while
	//    filtering out D5 (`osv_json = ''`), yielding 5 rows.
	all6 := slices.Concat(p1, p2, p3)
	rows, err := c.QueryVulnerabilitiesByKeys(ctx, all6)
	if err != nil {
		t.Fatalf("QueryVulnerabilitiesByKeys: %v", err)
	}
	if len(rows) != 5 {
		t.Fatalf("QueryVulnerabilitiesByKeys returned %d rows, want 5 (D5 has empty osv_json): %+v", len(rows), rows)
	}
	for _, r := range rows {
		if r.VulnID == "CVE-2099-D5" {
			t.Errorf("QueryVulnerabilitiesByKeys returned empty-osv_json row D5")
		}
	}
}

// TestCVSSBackfillQueryVulnerabilitiesByKeysLongPURLBatchSplit verifies against
// a live ClickHouse instance that QueryVulnerabilitiesByKeys splits large tuple
// lists at maxCVSSKeyBatchSQLBytes and fetches every batch. Eight ~40 KB PURLs
// exceed ClickHouse's default 256 KiB max_query_size (~320 KB unsplit) if
// batching is removed, and return fewer than 8 rows if only the first batch is
// read.
func TestCVSSBackfillQueryVulnerabilitiesByKeysLongPURLBatchSplit(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()

	sbomID := uuid.New()
	now := time.Now().UTC().Truncate(time.Second)
	const numRows = 8

	vulns := make([]models.Vulnerability, numRows)
	keys := make([]CVSSBackfillKey, numRows)
	wantByID := make(map[string]string, numRows)
	for i := range numRows {
		vulnID := fmt.Sprintf("CVE-2099-LONG-%02d", i)
		purl := fmt.Sprintf("pkg:golang/example.com/%s-%02d'\\@v1.0.0", strings.Repeat("p", 40000), i)
		vulns[i] = models.Vulnerability{
			DiscoveredAt:     now,
			SBOMID:           sbomID,
			SourceFile:       "long-purl.spdx.json",
			PURL:             purl,
			VulnID:           vulnID,
			Severity:         "HIGH",
			CVSSScore:        0,
			OSVJSON:          `{"id":"` + vulnID + `"}`,
			AffectedVersions: []string{},
			Aliases:          []string{},
			CWEIDs:           []string{},
		}
		keys[i] = CVSSBackfillKey{SBOMID: sbomID, VulnID: vulnID, PURL: purl}
		wantByID[vulnID] = purl
	}
	t.Cleanup(func() {
		_ = c.Conn.Exec(context.Background(),
			"ALTER TABLE vulnerabilities DELETE WHERE sbom_id = ? SETTINGS mutations_sync = 1", sbomID)
	})
	if err := c.InsertVulnerabilities(ctx, vulns); err != nil {
		t.Fatalf("InsertVulnerabilities: %v", err)
	}

	got, err := c.QueryVulnerabilitiesByKeys(ctx, keys)
	if err != nil {
		t.Fatalf("QueryVulnerabilitiesByKeys with %d long PURLs: %v", numRows, err)
	}
	if len(got) != numRows {
		t.Fatalf("QueryVulnerabilitiesByKeys returned %d rows, want %d (did batching stop after first batch?)", len(got), numRows)
	}
	seen := make(map[string]bool, numRows)
	for _, r := range got {
		wantPURL, ok := wantByID[r.VulnID]
		if !ok {
			t.Errorf("unexpected vuln %s", r.VulnID)
			continue
		}
		if r.PURL != wantPURL {
			t.Errorf("vuln %s PURL mismatch (len %d != %d)", r.VulnID, len(r.PURL), len(wantPURL))
		}
		seen[r.VulnID] = true
	}
	if len(seen) != numRows {
		t.Fatalf("saw %d distinct vuln IDs, want %d", len(seen), numRows)
	}
}
