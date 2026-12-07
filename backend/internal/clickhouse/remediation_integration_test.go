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
// filtering, and overdue/due-within-7d counters on dashboard and project detail.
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

	// 1) Overdue CRITICAL (discovered 20d ago, SLA 14d -> -6d)
	// 2) Due within 7d CRITICAL (discovered 10d ago, SLA 14d -> +4d)
	// 3) Paused by VEX not_affected CRITICAL (discovered 40d ago -> not overdue)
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

	// Verify ?status=overdue filters down to only CVE-2026-99001.
	overdueResp, err := c.QueryVulnerabilities(ctx, 1, 50, "", VulnFilter{
		Projects: []string{project},
		Status:   remediation.StatusOverdue,
	})
	if err != nil {
		t.Fatalf("QueryVulnerabilities(overdue): %v", err)
	}
	if overdueResp.Total != 1 || len(overdueResp.Data) != 1 || overdueResp.Data[0].VulnID != "CVE-2026-99001" {
		t.Fatalf("overdueResp = total:%d data:%+v, want only CVE-2026-99001", overdueResp.Total, overdueResp.Data)
	}
	if overdueResp.Data[0].RemediationStatus != remediation.StatusOverdue || overdueResp.Data[0].DaysRemaining == nil || *overdueResp.Data[0].DaysRemaining >= 0 {
		t.Errorf("unexpected overdue item fields: %+v", overdueResp.Data[0])
	}

	// Verify dashboard SLA counters for this project scope.
	stats, err := c.QueryDashboardStats(ctx, VulnFilter{Projects: []string{project}})
	if err != nil {
		t.Fatalf("QueryDashboardStats: %v", err)
	}
	if stats.OverdueCount != 1 || stats.DueWithin7DCount != 1 {
		t.Errorf("dashboard SLA counts = overdue:%d due7d:%d, want 1 and 1", stats.OverdueCount, stats.DueWithin7DCount)
	}

	// Verify project detail SLA counters.
	detail, err := c.QueryProjectDetail(ctx, project)
	if err != nil {
		t.Fatalf("QueryProjectDetail: %v", err)
	}
	if detail.OverdueCount != 1 || detail.DueWithin7DCount != 1 {
		t.Errorf("project detail SLA counts = overdue:%d due7d:%d, want 1 and 1", detail.OverdueCount, detail.DueWithin7DCount)
	}
}
