package clickhouse

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/seebom-labs/bomhort/backend/internal/remediation"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

// TestRemediationSLASeeded verifies query-time SLA evaluation, ?status=overdue
// filtering, SBOM/project listing SLA fields, and distinct overdue / due-within-7d
// counters under both default and non-default policies.
//
// Writes to sboms, vulnerabilities, and vex_statements, so run only against a
// disposable database. Skipped unless CLICKHOUSE_HOST is set.
func TestRemediationSLASeeded(t *testing.T) {
	c := testClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	origPolicy := remediation.GetPolicy()
	remediation.SetPolicy(remediation.DefaultPolicy())
	t.Cleanup(func() { remediation.SetPolicy(origPolicy) })

	sbomID := uuid.New()
	project := "sla-it-" + sbomID.String()[:8]
	source := "integration-test/" + project + ".spdx.json"
	now := time.Now().UTC().Truncate(time.Second)

	t.Cleanup(func() {
		for _, table := range []string{"sboms", "vulnerabilities"} {
			_ = c.Conn.Exec(context.Background(),
				"ALTER TABLE "+table+" DELETE WHERE sbom_id = ? SETTINGS mutations_sync = 1", sbomID)
		}
		_ = c.Conn.Exec(context.Background(),
			"ALTER TABLE vex_statements DELETE WHERE sbom_id = ? SETTINGS mutations_sync = 1", sbomID.String())
	})

	if err := c.InsertSBOM(ctx, &models.SBOM{
		IngestedAt:   now,
		SBOMID:       sbomID,
		SourceFile:   source,
		SPDXVersion:  "SPDX-2.3",
		DocumentName: project,
		Project:      project,
		SHA256Hash:   uuid.NewString(),
		CreationDate: now,
	}); err != nil {
		t.Fatalf("InsertSBOM: %v", err)
	}

	// Seed distinct counts: 2 overdue, 1 due within 7d, 1 VEX not_affected (not overdue).
	// 1) Overdue CRITICAL (discovered 20d ago, SLA 14d -> -6d)
	// 2) Overdue HIGH (discovered 45d ago, SLA 30d -> -15d)
	// 3) Due within 7d CRITICAL (discovered 10d ago, SLA 14d -> +4d)
	// 4) VEX not_affected CRITICAL (discovered 40d ago -> not_affected, never overdue)
	vulns := []models.Vulnerability{
		{
			DiscoveredAt: now.AddDate(0, 0, -20),
			SBOMID:       sbomID,
			SourceFile:   source,
			Project:      project,
			VulnID:       "CVE-2026-99001",
			Severity:     "CRITICAL",
			PURL:         "pkg:golang/example.com/a@v1.0.0",
			Summary:      "overdue critical",
		},
		{
			DiscoveredAt: now.AddDate(0, 0, -45),
			SBOMID:       sbomID,
			SourceFile:   source,
			Project:      project,
			VulnID:       "CVE-2026-99004",
			Severity:     "HIGH",
			PURL:         "pkg:golang/example.com/d@v1.0.0",
			Summary:      "overdue high",
		},
		{
			DiscoveredAt: now.AddDate(0, 0, -10),
			SBOMID:       sbomID,
			SourceFile:   source,
			Project:      project,
			VulnID:       "CVE-2026-99002",
			Severity:     "CRITICAL",
			PURL:         "pkg:golang/example.com/b@v1.0.0",
			Summary:      "due soon critical",
		},
		{
			DiscoveredAt: now.AddDate(0, 0, -40),
			SBOMID:       sbomID,
			SourceFile:   source,
			Project:      project,
			VulnID:       "CVE-2026-99003",
			Severity:     "CRITICAL",
			PURL:         "pkg:golang/example.com/c@v1.0.0",
			Summary:      "suppressed critical",
		},
	}
	if err := c.InsertVulnerabilities(ctx, vulns); err != nil {
		t.Fatalf("InsertVulnerabilities: %v", err)
	}

	if err := c.InsertVEXStatements(ctx, []models.VEXStatement{{
		IngestedAt:   now,
		VEXID:        uuid.New(),
		DocumentID:   "doc-" + project,
		SourceFile:   source + ".openvex.json",
		SBOMID:       sbomID.String(),
		Project:      project,
		ProductPURL:  "pkg:golang/example.com/c@v1.0.0",
		VulnID:       "CVE-2026-99003",
		Status:       "not_affected",
		VEXTimestamp: now,
	}}); err != nil {
		t.Fatalf("InsertVEXStatements: %v", err)
	}

	// Verify ?status=overdue filters down to the 2 overdue findings.
	overdueResp, err := c.QueryVulnerabilities(ctx, 1, 50, "", VulnFilter{
		Projects: []string{project},
		Status:   remediation.StatusOverdue,
	})
	if err != nil {
		t.Fatalf("QueryVulnerabilities(overdue): %v", err)
	}
	if overdueResp.Total != 2 || len(overdueResp.Data) != 2 {
		t.Fatalf("overdueResp = total:%d data:%+v, want 2 overdue findings", overdueResp.Total, overdueResp.Data)
	}
	for _, it := range overdueResp.Data {
		if it.SLAStatus != remediation.StatusOverdue || it.DueDate == "" || it.DaysRemaining == nil || *it.DaysRemaining >= 0 {
			t.Errorf("unexpected overdue item fields: %+v", it)
		}
	}

	// Verify remediation fields on SBOM and project vulnerability lists.
	sbomVulns, err := c.QuerySBOMVulnerabilities(ctx, sbomID.String(), "", "", "")
	if err != nil {
		t.Fatalf("QuerySBOMVulnerabilities: %v", err)
	}
	if len(sbomVulns) != 4 {
		t.Fatalf("QuerySBOMVulnerabilities returned %d items, want 4", len(sbomVulns))
	}
	for _, it := range sbomVulns {
		if it.SLAStatus == "" {
			t.Errorf("SBOM vuln %s missing SLAStatus", it.VulnID)
		}
		if it.VulnID == "CVE-2026-99001" && (it.SLAStatus != remediation.StatusOverdue || it.DueDate == "" || it.DaysRemaining == nil) {
			t.Errorf("SBOM vuln CVE-2026-99001 unexpected SLA fields: %+v", it)
		}
	}

	projVulns, err := c.QueryProjectVulnerabilities(ctx, project, "")
	if err != nil {
		t.Fatalf("QueryProjectVulnerabilities: %v", err)
	}
	if len(projVulns) != 4 {
		t.Fatalf("QueryProjectVulnerabilities returned %d items, want 4", len(projVulns))
	}
	for _, it := range projVulns {
		if it.SLAStatus == "" {
			t.Errorf("project vuln %s missing SLAStatus", it.VulnID)
		}
		if it.VulnID == "CVE-2026-99002" && (it.SLAStatus != remediation.StatusOpen || it.DueDate == "" || it.DaysRemaining == nil || *it.DaysRemaining <= 0) {
			t.Errorf("project vuln CVE-2026-99002 unexpected SLA fields: %+v", it)
		}
	}

	// Verify dashboard SLA counters (distinct: 2 overdue, 1 due within 7d).
	stats, err := c.QueryDashboardStats(ctx, VulnFilter{Projects: []string{project}})
	if err != nil {
		t.Fatalf("QueryDashboardStats: %v", err)
	}
	if stats.OverdueCount != 2 || stats.DueWithin7DCount != 1 {
		t.Errorf("dashboard SLA counts = overdue:%d due7d:%d, want 2 and 1", stats.OverdueCount, stats.DueWithin7DCount)
	}

	// Verify project detail SLA counters (distinct: 2 overdue, 1 due within 7d).
	detail, err := c.QueryProjectDetail(ctx, project)
	if err != nil {
		t.Fatalf("QueryProjectDetail: %v", err)
	}
	if detail.OverdueCount != 2 || detail.DueWithin7DCount != 1 {
		t.Errorf("project detail SLA counts = overdue:%d due7d:%d, want 2 and 1", detail.OverdueCount, detail.DueWithin7DCount)
	}

	// Verify KPI counts still agree with ?status=overdue under a non-default
	// policy where paused_by_vex_status is empty: not_affected must still NOT be
	// counted as overdue.
	noPause := remediation.DefaultPolicy()
	noPause.PausedByVEXStatus = []string{}
	remediation.SetPolicy(noPause)

	statsNoPause, err := c.QueryDashboardStats(ctx, VulnFilter{Projects: []string{project}})
	if err != nil {
		t.Fatalf("QueryDashboardStats(noPause): %v", err)
	}
	detailNoPause, err := c.QueryProjectDetail(ctx, project)
	if err != nil {
		t.Fatalf("QueryProjectDetail(noPause): %v", err)
	}
	listNoPause, err := c.QueryVulnerabilities(ctx, 1, 50, "", VulnFilter{
		Projects: []string{project},
		Status:   remediation.StatusOverdue,
	})
	if err != nil {
		t.Fatalf("QueryVulnerabilities(noPause): %v", err)
	}
	if statsNoPause.OverdueCount != 2 || detailNoPause.OverdueCount != 2 || listNoPause.Total != 2 {
		t.Errorf("non-default policy mismatch: dashboard=%d project=%d list=%d, want all 2",
			statsNoPause.OverdueCount, detailNoPause.OverdueCount, listNoPause.Total)
	}

	// Verify multi-SBOM project clock consistency: re-ingesting the same
	// (vuln_id, purl) in a newer SBOM discovered today keeps min(discovered_at)
	// in both QueryProjectDetail and QueryProjectVulnerabilities, and a finding
	// due in 7d + 6h (days_remaining == 7) is included in due_within_7d_count.
	remediation.SetPolicy(remediation.DefaultPolicy())
	sbomID2 := uuid.New()
	source2 := "integration-test/" + project + "-v2.spdx.json"
	t.Cleanup(func() {
		for _, table := range []string{"sboms", "vulnerabilities"} {
			_ = c.Conn.Exec(context.Background(),
				"ALTER TABLE "+table+" DELETE WHERE sbom_id = ? SETTINGS mutations_sync = 1", sbomID2)
		}
	})
	if err := c.InsertSBOM(ctx, &models.SBOM{
		IngestedAt:   now.Add(time.Minute),
		SBOMID:       sbomID2,
		SourceFile:   source2,
		SPDXVersion:  "SPDX-2.3",
		DocumentName: project,
		Project:      project,
		SHA256Hash:   uuid.NewString(),
		CreationDate: now.Add(time.Minute),
	}); err != nil {
		t.Fatalf("InsertSBOM(v2): %v", err)
	}
	if err := c.InsertVulnerabilities(ctx, []models.Vulnerability{
		{
			// Same (vuln_id, purl) as CVE-2026-99001 from 20d ago, now re-discovered today.
			DiscoveredAt: now,
			SBOMID:       sbomID2,
			SourceFile:   source2,
			Project:      project,
			VulnID:       "CVE-2026-99001",
			Severity:     "CRITICAL",
			PURL:         "pkg:golang/example.com/a@v1.0.0",
			Summary:      "overdue critical in newer SBOM",
		},
		{
			// CRITICAL discovered 6d18h ago -> due in 7d6h -> math.Floor = 7 days left.
			DiscoveredAt: now.Add(-6*24*time.Hour - 18*time.Hour),
			SBOMID:       sbomID2,
			SourceFile:   source2,
			Project:      project,
			VulnID:       "CVE-2026-99005",
			Severity:     "CRITICAL",
			PURL:         "pkg:golang/example.com/e@v1.0.0",
			Summary:      "due in 7 whole days",
		},
	}); err != nil {
		t.Fatalf("InsertVulnerabilities(v2): %v", err)
	}

	detailV2, err := c.QueryProjectDetail(ctx, project)
	if err != nil {
		t.Fatalf("QueryProjectDetail(v2): %v", err)
	}
	if detailV2.OverdueCount != 2 || detailV2.DueWithin7DCount != 2 {
		t.Errorf("project detail v2 counts = overdue:%d due7d:%d, want 2 and 2", detailV2.OverdueCount, detailV2.DueWithin7DCount)
	}
	projVulnsV2, err := c.QueryProjectVulnerabilities(ctx, project, "")
	if err != nil {
		t.Fatalf("QueryProjectVulnerabilities(v2): %v", err)
	}
	var got99001Overdue bool
	for _, it := range projVulnsV2 {
		if it.VulnID == "CVE-2026-99001" {
			got99001Overdue = it.SLAStatus == remediation.StatusOverdue
			if !got99001Overdue {
				t.Errorf("CVE-2026-99001 in QueryProjectVulnerabilities = %+v, want overdue from earliest SBOM discovery", it)
			}
		}
	}
	if !got99001Overdue {
		t.Errorf("CVE-2026-99001 not found as overdue in QueryProjectVulnerabilities")
	}
}

// TestRemediationSLAStatusBranchesAndDashboardFilter verifies every branch of
// remediationStatusSQL (grace days, affected with/without action statement,
// under_investigation, paused_by_vex_status) and that QueryDashboardStats
// honours project filters. Skipped unless CLICKHOUSE_HOST is set.
func TestRemediationSLAStatusBranchesAndDashboardFilter(t *testing.T) {
	c := testClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	origPolicy := remediation.GetPolicy()
	remediation.SetPolicy(remediation.DefaultPolicy())
	t.Cleanup(func() { remediation.SetPolicy(origPolicy) })

	sbomA := uuid.New()
	sbomB := uuid.New()
	projA := "sla-branch-a-" + sbomA.String()[:8]
	projB := "sla-branch-b-" + sbomB.String()[:8]
	now := time.Now().UTC().Truncate(time.Second)

	t.Cleanup(func() {
		for _, id := range []uuid.UUID{sbomA, sbomB} {
			for _, table := range []string{"sboms", "vulnerabilities"} {
				_ = c.Conn.Exec(context.Background(),
					"ALTER TABLE "+table+" DELETE WHERE sbom_id = ? SETTINGS mutations_sync = 1", id)
			}
			_ = c.Conn.Exec(context.Background(),
				"ALTER TABLE vex_statements DELETE WHERE sbom_id = ? SETTINGS mutations_sync = 1", id.String())
		}
	})

	for _, s := range []struct {
		id   uuid.UUID
		proj string
	}{{sbomA, projA}, {sbomB, projB}} {
		if err := c.InsertSBOM(ctx, &models.SBOM{
			IngestedAt:   now,
			SBOMID:       s.id,
			SourceFile:   "integration-test/" + s.proj + ".spdx.json",
			SPDXVersion:  "SPDX-2.3",
			DocumentName: s.proj,
			Project:      s.proj,
			SHA256Hash:   uuid.NewString(),
			CreationDate: now,
		}); err != nil {
			t.Fatalf("InsertSBOM(%s): %v", s.proj, err)
		}
	}

	// Project A seeds:
	// 1) under_investigation CRITICAL discovered 18d ago (base 14d + 7d grace = 21d -> in_progress, NOT overdue)
	// 2) affected WITHOUT action_statement CRITICAL discovered 5d ago -> open (NOT in_progress)
	// 3) affected WITH action_statement CRITICAL discovered 5d ago -> in_progress
	// 4) fixed CRITICAL discovered 40d ago -> fixed (paused)
	// Project B seeds:
	// 5) overdue CRITICAL discovered 30d ago (must NOT leak into Project A dashboard counts)
	if err := c.InsertVulnerabilities(ctx, []models.Vulnerability{
		{
			DiscoveredAt: now.AddDate(0, 0, -18),
			SBOMID:       sbomA,
			SourceFile:   "integration-test/" + projA + ".spdx.json",
			Project:      projA,
			VulnID:       "CVE-2026-98101",
			Severity:     "CRITICAL",
			PURL:         "pkg:golang/example.com/grace@v1.0.0",
			Summary:      "under investigation within grace",
		},
		{
			DiscoveredAt: now.AddDate(0, 0, -5),
			SBOMID:       sbomA,
			SourceFile:   "integration-test/" + projA + ".spdx.json",
			Project:      projA,
			VulnID:       "CVE-2026-98102",
			Severity:     "CRITICAL",
			PURL:         "pkg:golang/example.com/aff-no-action@v1.0.0",
			Summary:      "affected without action statement",
		},
		{
			DiscoveredAt: now.AddDate(0, 0, -5),
			SBOMID:       sbomA,
			SourceFile:   "integration-test/" + projA + ".spdx.json",
			Project:      projA,
			VulnID:       "CVE-2026-98103",
			Severity:     "CRITICAL",
			PURL:         "pkg:golang/example.com/aff-with-action@v1.0.0",
			Summary:      "affected with action statement",
		},
		{
			DiscoveredAt: now.AddDate(0, 0, -40),
			SBOMID:       sbomA,
			SourceFile:   "integration-test/" + projA + ".spdx.json",
			Project:      projA,
			VulnID:       "CVE-2026-98104",
			Severity:     "CRITICAL",
			PURL:         "pkg:golang/example.com/fixed@v1.0.0",
			Summary:      "fixed finding",
		},
		{
			DiscoveredAt: now.AddDate(0, 0, -30),
			SBOMID:       sbomB,
			SourceFile:   "integration-test/" + projB + ".spdx.json",
			Project:      projB,
			VulnID:       "CVE-2026-98199",
			Severity:     "CRITICAL",
			PURL:         "pkg:golang/example.com/other-project@v1.0.0",
			Summary:      "overdue in project B",
		},
	}); err != nil {
		t.Fatalf("InsertVulnerabilities: %v", err)
	}

	if err := c.InsertVEXStatements(ctx, []models.VEXStatement{
		{
			IngestedAt:   now,
			VEXID:        uuid.New(),
			DocumentID:   "doc-" + projA,
			SourceFile:   "integration-test/" + projA + ".openvex.json",
			SBOMID:       sbomA.String(),
			Project:      projA,
			ProductPURL:  "pkg:golang/example.com/grace@v1.0.0",
			VulnID:       "CVE-2026-98101",
			Status:       "under_investigation",
			VEXTimestamp: now,
		},
		{
			IngestedAt:      now,
			VEXID:           uuid.New(),
			DocumentID:      "doc-" + projA,
			SourceFile:      "integration-test/" + projA + ".openvex.json",
			SBOMID:          sbomA.String(),
			Project:         projA,
			ProductPURL:     "pkg:golang/example.com/aff-no-action@v1.0.0",
			VulnID:          "CVE-2026-98102",
			Status:          "affected",
			ActionStatement: "",
			VEXTimestamp:    now,
		},
		{
			IngestedAt:      now,
			VEXID:           uuid.New(),
			DocumentID:      "doc-" + projA,
			SourceFile:      "integration-test/" + projA + ".openvex.json",
			SBOMID:          sbomA.String(),
			Project:         projA,
			ProductPURL:     "pkg:golang/example.com/aff-with-action@v1.0.0",
			VulnID:          "CVE-2026-98103",
			Status:          "affected",
			ActionStatement: "Upgrade to v1.0.1 in next sprint",
			VEXTimestamp:    now,
		},
		{
			IngestedAt:   now,
			VEXID:        uuid.New(),
			DocumentID:   "doc-" + projA,
			SourceFile:   "integration-test/" + projA + ".openvex.json",
			SBOMID:       sbomA.String(),
			Project:      projA,
			ProductPURL:  "pkg:golang/example.com/fixed@v1.0.0",
			VulnID:       "CVE-2026-98104",
			Status:       "fixed",
			VEXTimestamp: now,
		},
	}); err != nil {
		t.Fatalf("InsertVEXStatements: %v", err)
	}

	assertStatus := func(status string, wantIDs ...string) {
		t.Helper()
		resp, err := c.QueryVulnerabilities(ctx, 1, 50, "", VulnFilter{
			Projects: []string{projA},
			Status:   status,
		})
		if err != nil {
			t.Fatalf("QueryVulnerabilities(status=%s): %v", status, err)
		}
		got := make(map[string]bool, len(resp.Data))
		for _, it := range resp.Data {
			got[it.VulnID] = true
		}
		if len(got) != len(wantIDs) {
			t.Errorf("status=%s returned %v (total=%d), want %v", status, got, resp.Total, wantIDs)
			return
		}
		for _, id := range wantIDs {
			if !got[id] {
				t.Errorf("status=%s missing %s (got %v)", status, id, got)
			}
		}
	}

	// Default policy (7d grace): 98101 is in_progress (grace prevents overdue),
	// 98102 is open (affected without action), 98103 is in_progress, 98104 is fixed.
	assertStatus(remediation.StatusOverdue)
	assertStatus(remediation.StatusOpen, "CVE-2026-98102")
	assertStatus(remediation.StatusInProgress, "CVE-2026-98101", "CVE-2026-98103")
	assertStatus(remediation.StatusFixed, "CVE-2026-98104")

	// Dashboard counts must honour Projects filter: projA has 0 overdue (projB's overdue must not leak).
	statsA, err := c.QueryDashboardStats(ctx, VulnFilter{Projects: []string{projA}})
	if err != nil {
		t.Fatalf("QueryDashboardStats(projA): %v", err)
	}
	if statsA.OverdueCount != 0 {
		t.Errorf("projA OverdueCount = %d, want 0 (projB leaked?)", statsA.OverdueCount)
	}
	statsB, err := c.QueryDashboardStats(ctx, VulnFilter{Projects: []string{projB}})
	if err != nil {
		t.Fatalf("QueryDashboardStats(projB): %v", err)
	}
	if statsB.OverdueCount != 1 {
		t.Errorf("projB OverdueCount = %d, want 1", statsB.OverdueCount)
	}

	// Dropping grace days to 0 turns 98101 (18d > 14d) into overdue unless paused_by_vex_status pauses under_investigation.
	noGrace := remediation.DefaultPolicy()
	noGrace.UnderInvestigationGraceDays = 0
	remediation.SetPolicy(noGrace)
	assertStatus(remediation.StatusOverdue, "CVE-2026-98101")

	pauseUI := noGrace
	pauseUI.PausedByVEXStatus = []string{"not_affected", "fixed", "under_investigation"}
	remediation.SetPolicy(pauseUI)
	assertStatus(remediation.StatusOverdue)
	assertStatus(remediation.StatusInProgress, "CVE-2026-98101", "CVE-2026-98103")
}
